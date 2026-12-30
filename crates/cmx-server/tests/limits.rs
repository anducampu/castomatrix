//! Limits per address and for everybody, the deny list and the lists of a mount, over real sockets.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{ReloadRequest, Server};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

struct Srv {
    /// In the order of the config.
    ports: Vec<SocketAddr>,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
    _run: JoinHandle<()>,
}

async fn start(config: &str) -> Srv {
    let server = Server::bind_with_env(Config::parse(config).unwrap(), |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap()
    .limit_loopback();
    let ports = server.local_addresses();
    let ports = ports.iter().filter_map(|a| match a {
        ListenAddress::Tcp(a) => Some(*a),
        ListenAddress::Unix(_) => None,
    });
    let ports = ports.collect();
    let (stop, rx) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    let run = server.run_with_reload(
        async move {
            let _ = rx.await;
        },
        reloads,
    );
    Srv {
        ports,
        reload,
        _stop: stop,
        _run: tokio::spawn(run),
    }
}

const PUBLIC: &str = "[[listen]]\naddress = \"127.0.0.1:0\"\nroles = [\"listeners\", \"api\"]\n";
const INTERNAL: &str =
    "[[listen]]\naddress = \"127.0.0.2:0\"\nroles = [\"sources\", \"metrics\"]\n";
const LIVE: &str = "[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\n";

async fn connect(from: &str, to: SocketAddr) -> TcpStream {
    let s = TcpSocket::new_v4().unwrap();
    s.bind(format!("{from}:0").parse().unwrap()).unwrap();
    s.connect(to).await.unwrap()
}

/// Sends `request`, and gives the first part of the answer: empty if there is none.
async fn first<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, request: &str) -> String {
    let _ = s.write_all(request.as_bytes()).await;
    let mut buf = vec![0; 8192];
    let n = timeout(Duration::from_secs(5), s.read(&mut buf)).await;
    let n = n.expect("neither an answer nor the end").unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn get(path: &str, more: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\n{more}\r\n")
}

/// `HTTP/1.1 200 OK` → 200; closed without an answer → 0.
fn status(answer: &str) -> u16 {
    answer.get(9..12).map_or(0, |s| s.parse().unwrap())
}

impl Srv {
    async fn ask(&self, from: &str, path: &str) -> u16 {
        let mut s = connect(from, self.ports[0]).await;
        status(&first(&mut s, &get(path, "")).await)
    }

    async fn metric(&self, name: &str) -> f64 {
        let mut s = connect("127.0.0.250", self.ports[1]).await;
        s.write_all(get("/metrics", "").as_bytes()).await.unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).await.unwrap();
        let line = text.lines().find_map(|l| l.strip_prefix(name));
        line.unwrap_or_else(|| panic!("no {name}"))
            .trim()
            .parse()
            .unwrap()
    }

    async fn source(&self, from: &str) -> JoinHandle<()> {
        let mut s = connect(from, self.ports[1]).await;
        let put =
            format!("PUT /live HTTP/1.1\r\nHost: x\r\n{AUTH}Content-Type: audio/mpeg\r\n\r\n");
        assert_eq!(status(&first(&mut s, &put).await), 200);
        let sends = tokio::spawn(async move {
            let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
            frame.resize(417, 0x55);
            while s.write_all(&frame).await.is_ok() {
                sleep(Duration::from_millis(20)).await;
            }
        });
        let connected = "castomatrix_source_connected{mount=\"/live\"}";
        let end = Instant::now() + Duration::from_secs(5);
        while self.metric(connected).await < 1.0 {
            assert!(Instant::now() < end, "not on air");
            sleep(Duration::from_millis(20)).await;
        }
        // Its first chunk.
        sleep(Duration::from_millis(400)).await;
        sends
    }

    async fn reload(&self, config: &str) {
        let (reply, answer) = oneshot::channel();
        let config = Config::parse(config).unwrap();
        let _ = self.reload.send(ReloadRequest { config, reply }).await;
        answer.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn one_address_cannot_take_all_places() {
    let srv = start(&format!(
        "[limits]\nmax_listeners = 100\nmax_connections = 100\nmax_connections_per_ip = 20\n{PUBLIC}{INTERNAL}{LIVE}"
    ))
    .await;
    let source = srv.source("127.0.0.9").await;
    sleep(Duration::from_millis(300)).await;
    // Half of them listen, the others say nothing.
    let mut held = Vec::new();
    for n in 0..300 {
        let mut s = connect("127.0.0.5", srv.ports[0]).await;
        if n < 10 {
            assert_eq!(status(&first(&mut s, &get("/live", "")).await), 200);
        }
        held.push(s);
    }
    let refused = "castomatrix_connections_refused_total{reason=\"per_ip\"}";
    let end = Instant::now() + Duration::from_secs(5);
    while srv.metric(refused).await < 280.0 {
        assert!(Instant::now() < end, "{}", srv.metric(refused).await);
    }
    assert_eq!(srv.metric(refused).await, 280.0);
    assert_eq!(srv.ask("127.0.0.5", "/status-json.xsl").await, 0);
    // Somebody else listens without noticing, and the same address gets on air.
    let mut other = connect("127.0.0.6", srv.ports[0]).await;
    assert_eq!(status(&first(&mut other, &get("/live", "")).await), 200);
    let mut audio = [0; 4096];
    for _ in 0..5 {
        let read = timeout(Duration::from_secs(1), other.read_exact(&mut audio)).await;
        read.expect("a gap").unwrap();
    }
    source.abort();
    let _ = source.await;
    sleep(Duration::from_millis(200)).await;
    let _again = srv.source("127.0.0.5").await;

    // They go, in every way there is, and take nothing along.
    drop(held);
    for round in 0..15 {
        let mut s = connect("127.0.0.5", srv.ports[0]).await;
        match round % 5 {
            0 => assert_eq!(status(&first(&mut s, "nonsense\r\n\r\n").await), 400),
            1 => assert_eq!(status(&first(&mut s, &get("/none", "")).await), 404),
            2 => assert_eq!(status(&first(&mut s, &get("/live", "")).await), 200),
            3 => {
                let events = get("/live/metadata", "Accept: text/event-stream\r\n");
                assert_eq!(status(&first(&mut s, &events).await), 200);
            }
            _ => {}
        }
    }
    sleep(Duration::from_millis(300)).await;
    let mut held = Vec::new();
    for _ in 0..20 {
        let mut s = connect("127.0.0.5", srv.ports[0]).await;
        assert_eq!(status(&first(&mut s, &get("/live", "")).await), 200);
        held.push(s);
    }
    assert_eq!(srv.ask("127.0.0.5", "/live").await, 0);
}

#[tokio::test]
async fn new_connections_of_one_address_have_a_rate() {
    let srv = start(&format!(
        "[limits]\nmax_connections_per_ip = 10\nmax_new_connections_per_ip = 10\n{PUBLIC}{INTERNAL}{LIVE}"
    ))
    .await;
    let start = Instant::now();
    let (mut ok, mut refused) = (0.0, 0.0);
    while start.elapsed() < Duration::from_secs(2) {
        match srv.ask("127.0.0.5", "/status-json.xsl").await {
            200 => ok += 1.0,
            0 => refused += 1.0,
            other => panic!("{other}"),
        }
    }
    // Ten at once, then ten a second.
    assert!((25.0..=32.0).contains(&ok), "{ok}");
    assert!(refused > ok, "{refused}");
    let counted = "castomatrix_connections_refused_total{reason=\"per_ip_rate\"}";
    assert_eq!(srv.metric(counted).await, refused);
}

/// Clients behind a proxy count, the proxy doesn't.
#[tokio::test]
async fn behind_a_proxy_each_client_has_its_own_count() {
    let socket = std::env::temp_dir().join(format!("cmx-limits-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let srv = start(&format!(
        "[server]\ntrusted_proxies = [\"127.0.0.1\"]\n[limits]\nmax_connections_per_ip = 3\ndeny_cidrs = [\"203.0.113.7\"]\n\
         {PUBLIC}{INTERNAL}[[listen]]\naddress = \"127.0.0.3:0\"\nproxy_protocol = \"v1\"\n[[listen]]\naddress = \"unix:{}\"\ntrusted_proxies = [\"unix\"]\n{LIVE}",
        socket.display()
    ))
    .await;
    let _source = srv.source("127.0.0.9").await;
    sleep(Duration::from_millis(300)).await;
    let mut held: Vec<Box<dyn Send>> = Vec::new();
    // The way in alternates: it is the client that counts.
    let mut n = 0;
    for client in ["192.0.2.1", "192.0.2.2", "2001:db8::1"] {
        for round in 0..5 {
            n += 1;
            let by_header = get("/live", &format!("X-Forwarded-For: {client}\r\n"));
            let full = [200, 429][usize::from(round >= 3)];
            let answer = match n % 3 {
                0 => {
                    let mut s = connect("127.0.0.1", srv.ports[0]).await;
                    let answer = first(&mut s, &by_header).await;
                    held.push(Box::new(s));
                    answer
                }
                1 => {
                    let mut s = UnixStream::connect(&socket).await.unwrap();
                    let answer = first(&mut s, &by_header).await;
                    held.push(Box::new(s));
                    answer
                }
                _ => {
                    let mut s = connect("127.0.0.1", srv.ports[2]).await;
                    let family = if client.contains(':') {
                        "TCP6 "
                    } else {
                        "TCP4 "
                    };
                    let us = if client.contains(':') {
                        "::1"
                    } else {
                        "127.0.0.1"
                    };
                    let named = format!(
                        "PROXY {family}{client} {us} 1000 80\r\n{}",
                        get("/live", "")
                    );
                    let answer = first(&mut s, &named).await;
                    held.push(Box::new(s));
                    // Refused before its request, and before TLS if there is any.
                    let full = [200, 0][usize::from(round >= 3)];
                    assert_eq!(status(&answer), full, "{client} {round}");
                    continue;
                }
            };
            assert_eq!(status(&answer), full, "{client} {round}: {answer}");
            if full == 429 {
                assert!(answer.contains("\r\nRetry-After: "), "{answer}");
            }
        }
    }
    let mut s = connect("127.0.0.1", srv.ports[0]).await;
    let denied = get("/status-json.xsl", "X-Forwarded-For: 203.0.113.7\r\n");
    assert_eq!(status(&first(&mut s, &denied).await), 403);
    // Its own requests are not counted, however many.
    for _ in 0..20 {
        assert_eq!(srv.ask("127.0.0.1", "/status-json.xsl").await, 200);
    }
    // Somebody who isn't trusted can't speak for others.
    for (n, client) in ["192.0.2.50", "192.0.2.51", "192.0.2.52"]
        .iter()
        .enumerate()
    {
        let mut s = connect("127.0.0.30", srv.ports[0]).await;
        let claim = get("/live", &format!("X-Forwarded-For: {client}\r\n"));
        assert_eq!(status(&first(&mut s, &claim).await), 200, "{n}");
        held.push(Box::new(s));
    }
    assert_eq!(srv.ask("127.0.0.30", "/live").await, 0);
    let _ = std::fs::remove_file(&socket);
}

#[tokio::test]
async fn everybody_together_waits_and_sources_do_not() {
    let srv = start(&format!(
        "[limits]\nmax_new_connections = 10\n{PUBLIC}{INTERNAL}{LIVE}"
    ))
    .await;
    let start = Instant::now();
    let asks = (0..40).map(|n| {
        let to = srv.ports[0];
        tokio::spawn(async move {
            let mut s = connect(&format!("127.0.1.{n}"), to).await;
            status(&first(&mut s, &get("/status-json.xsl", "")).await)
        })
    });
    let asks: Vec<_> = asks.collect();
    sleep(Duration::from_millis(100)).await;
    let _source = srv.source("127.0.0.9").await;
    assert!(
        start.elapsed() < Duration::from_millis(2500),
        "{:?}",
        start.elapsed()
    );
    for a in asks {
        assert_eq!(a.await.unwrap(), 200);
    }
    // 10 at once, 30 at 10 a second.
    let took = start.elapsed();
    assert!((2.8..8.0).contains(&took.as_secs_f64()), "{took:?}");
}

#[tokio::test]
async fn lists_say_who_may_listen() {
    let dir = std::env::temp_dir().join(format!("cmx-lists-{}", std::process::id()));
    let _ = std::fs::create_dir(&dir);
    let file: PathBuf = dir.join("deny.txt");
    std::fs::write(&file, "127.0.0.66\n").unwrap();
    let config = |mount: &str| {
        format!(
            "[limits]\ndeny_cidrs_file = {file:?}\n[defaults.mount]\ndeny_cidrs = [\"127.0.0.7\"]\n{PUBLIC}{INTERNAL}{LIVE}\
             allow_cidrs = [\"127.0.0.0/28\"]\n[[mount]]\npath = \"/open\"\nfallback = \"/live\"\n{mount}"
        )
    };
    let srv = start(&config("")).await;
    let _source = srv.source("127.0.0.200").await;
    sleep(Duration::from_millis(300)).await;
    let all = ["/live", "/live/metadata", "/api/v1/mounts/live/history"];
    for (from, expected) in [("127.0.0.5", 200), ("127.0.0.7", 403), ("127.0.0.16", 403)] {
        for path in all {
            assert_eq!(srv.ask(from, path).await, expected, "{from} {path}");
        }
        // The lists of mounts say nothing about one that is not for this address.
        for (path, here) in [
            ("/status-json.xsl", "/live\""),
            ("/", "data-mount=\"/live\""),
        ] {
            let mut s = connect(from, srv.ports[0]).await;
            let _ = s.write_all(get(path, "").as_bytes()).await;
            let mut all = String::new();
            let read = timeout(Duration::from_secs(5), s.read_to_string(&mut all)).await;
            read.expect("the server closes").unwrap();
            assert_eq!(status(&all), 200);
            assert_eq!(all.contains(here), expected == 200, "{from} {path}: {all}");
        }
    }
    // The mount that was asked for counts, not the one that plays.
    assert_eq!(srv.ask("127.0.0.16", "/open").await, 200);
    assert_eq!(srv.ask("127.0.0.7", "/open").await, 403);
    // A web page is allowed to read why.
    let mut s = connect("127.0.0.16", srv.ports[0]).await;
    let page = get("/live/metadata", "Origin: https://a.example\r\n");
    let answer = first(&mut s, &page).await.to_ascii_lowercase();
    assert!(
        answer.contains("access-control-allow-origin: *"),
        "{answer}"
    );
    // For the whole server: no answer at all.
    assert_eq!(srv.ask("127.0.0.66", "/status-json.xsl").await, 0);
    assert_eq!(
        srv.metric("castomatrix_connections_refused_total{reason=\"denied\"}")
            .await,
        1.0
    );
    assert_eq!(
        srv.metric("castomatrix_connections_refused_total{reason=\"mount\"}")
            .await,
        8.0
    );

    // A reload reads the file also if nothing else changed; who listens goes on listening.
    let mut listener = connect("127.0.0.5", srv.ports[0]).await;
    assert_eq!(status(&first(&mut listener, &get("/live", "")).await), 200);
    std::fs::write(&file, "127.0.0.5\n").unwrap();
    srv.reload(&config("")).await;
    assert_eq!(srv.ask("127.0.0.66", "/status-json.xsl").await, 200);
    assert_eq!(srv.ask("127.0.0.5", "/status-json.xsl").await, 0);
    let mut audio = [0; 4096];
    listener.read_exact(&mut audio).await.unwrap();
    srv.reload(&config("deny_cidrs = []\n")).await;
    assert_eq!(srv.ask("127.0.0.7", "/open").await, 200);
    assert_eq!(srv.ask("127.0.0.7", "/live").await, 403);
    // A file that can't be used changes nothing.
    std::fs::write(&file, "nonsense\n").unwrap();
    let (reply, answer) = oneshot::channel();
    let bad = Config::parse(&config("")).unwrap();
    let _ = srv.reload.send(ReloadRequest { config: bad, reply }).await;
    let why = answer.await.unwrap().unwrap_err();
    assert!(why.contains("deny_cidrs_file"), "{why}");
    assert_eq!(srv.ask("127.0.0.5", "/status-json.xsl").await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}
