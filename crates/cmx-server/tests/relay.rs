//! Relay pull over real sockets, from scripted servers.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, ReloadRequest, Server};
use common::free_port;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
const OK: &str = "HTTP/1.0 200 OK\r\nContent-Type: audio/mpeg\r\n\r\n";
const PASSWORD: &str = "relay-password";
/// `me:relay-password`
const LOGIN: &str = "\r\nAuthorization: Basic bWU6cmVsYXktcGFzc3dvcmQ=\r\n";
const FRAME: Duration = Duration::from_millis(26);

struct Relay {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
}

impl Relay {
    async fn start(config: &str) -> Self {
        Self::trusting(config, None).await
    }

    async fn trusting(config: &str, root: Option<CertificateDer<'static>>) -> Self {
        let server = Server::bind_with_env(parse(config), |v| match v {
            "PW" => Some("a-long-source-password".into()),
            "RELAY" => Some(PASSWORD.into()),
            _ => None,
        })
        .await
        .unwrap();
        let server = match root {
            Some(root) => server.trust_for_relays(root),
            None => server,
        }
        .relays_linger(Duration::from_secs(1));
        let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
            panic!("tcp expected");
        };
        let mounts = server.mounts();
        let (stop, stopped) = oneshot::channel::<()>();
        let (reload, reloads) = mpsc::channel(1);
        tokio::spawn(server.run_with_reload(
            async move {
                let _ = stopped.await;
            },
            reloads,
        ));
        Self {
            addr,
            mounts,
            reload,
            _stop: stop,
        }
    }

    async fn reload(&self, config: &str) {
        let (reply, answer) = oneshot::channel();
        let config = parse(config);
        self.reload
            .send(ReloadRequest { config, reply })
            .await
            .unwrap();
        answer.await.unwrap().unwrap();
    }

    fn live(&self, mount: &str) -> bool {
        self.mounts.stats(mount).unwrap().content_type.is_some()
    }

    async fn wait_live(&self, mount: &str, live: bool) {
        until(&format!("{mount} live: {live}"), || {
            self.live(mount) == live
        })
        .await;
    }

    async fn listen(&self, mount: &str) -> Player {
        let (stream, head) = get(self.addr, mount, "").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        Player { stream, head }
    }
}

struct Player {
    stream: TcpStream,
    head: String,
}

impl Player {
    /// Reads until `n` frames filled with `fill` have arrived.
    async fn hears(&mut self, fill: u8, n: usize) {
        let mut found = 0;
        let mut b = [0u8; 4096];
        let wait = timeout(Duration::from_secs(10), async {
            while found < n * 400 {
                let got = self.stream.read(&mut b).await.unwrap();
                assert!(got > 0, "disconnected before it heard {fill}");
                found += b[..got].iter().filter(|b| **b == fill).count();
            }
        });
        wait.await.unwrap_or_else(|_| panic!("never heard {fill}"));
    }
}

fn parse(config: &str) -> Config {
    let listen = "[[listen]]\naddress = \"127.0.0.1:0\"\nroles = [\"listeners\", \"sources\", \"admin\", \"api\", \"metrics\"]";
    Config::parse(&format!("{listen}\n{config}")).unwrap()
}

/// A mount `/r` relaying `upstream`'s `/s`.
fn relayed(upstream: SocketAddr, more: &str) -> String {
    format!(
        "[[mount]]\npath = \"/r\"\nburst = \"0s\"\nsource_password_env = \"PW\"\n\
         [mount.relay]\nurl = \"http://{upstream}/s?token=hunter2\"\n{more}\n"
    )
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        sleep(Duration::from_millis(10)).await;
    }
}

/// A request and the head of its answer.
async fn get(addr: SocketAddr, mount: &str, headers: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {mount} HTTP/1.1\r\n{headers}\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    (s, head)
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let b = timeout(Duration::from_secs(10), s.read_u8())
            .await
            .unwrap()
            .unwrap();
        head.push(b);
    }
    String::from_utf8(head).unwrap()
}

/// MPEG-1 Layer III 128 kbps 44.1 kHz frame, filled with `fill`.
fn frame(fill: u8) -> Vec<u8> {
    let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
    f.resize(417, fill);
    f
}

fn frames(fill: u8, n: usize) -> Vec<u8> {
    frame(fill).repeat(n)
}

/// Sends frames in real time until the connection breaks.
async fn play<S: AsyncWrite + Unpin>(mut s: S, fill: u8) {
    while s.write_all(&frame(fill)).await.is_ok() {
        sleep(FRAME).await;
    }
}

fn encoder(addr: SocketAddr, mount: &'static str, fill: u8) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("PUT {mount} HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
            .await
            .unwrap();
        let head = read_head(&mut s).await;
        assert!(head.contains("200"), "{head}");
        play(s, fill).await;
    })
}

async fn listener() -> (TcpListener, SocketAddr) {
    // Some tests bind it again.
    let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let l = TcpListener::bind(addr).await.unwrap();
    (l, addr)
}

/// A server that answers every request with `answer`, then plays `fill` if there is one.
/// Counts its connections.
fn serve(l: TcpListener, answer: Vec<u8>, fill: Option<u8>) -> (JoinHandle<()>, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    let task = tokio::spawn(async move {
        // Ends its connections with it.
        let mut open = tokio::task::JoinSet::new();
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            open.spawn(async move {
                read_head(&mut s).await;
                if s.write_all(&answer).await.is_err() {
                    return;
                }
                match fill {
                    Some(fill) => play(s, fill).await,
                    None => std::future::pending().await,
                }
            });
        }
    });
    (task, count)
}

/// Interleaves `blocks` into `audio`, one after every `metaint` bytes.
fn with_blocks(audio: &[u8], metaint: usize, blocks: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut blocks = blocks.iter();
    for part in audio.chunks(metaint) {
        out.extend_from_slice(part);
        if part.len() == metaint {
            let text = blocks.next().unwrap_or(&"").as_bytes();
            let len = text.len().div_ceil(16);
            out.push(len as u8);
            out.extend_from_slice(text);
            out.resize(out.len() + len * 16 - text.len(), 0);
        }
    }
    out
}

#[tokio::test]
async fn audio_and_titles_from_an_icy_server() {
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let request = read_head(&mut s).await;
        s.write_all(
            b"ICY 200 OK\r\nicy-name:Old Radio\r\nicy-genre:Jazz\r\nicy-pub:1\r\nicy-br:128\r\nicy-metaint:1000\r\n\r\n",
        )
        .await
        .unwrap();
        let mut audio = Vec::new();
        for i in 0..200 {
            audio.extend(frame(i as u8 % 100 + 1));
        }
        // It starts in the middle of a frame, as Icecast does.
        let first = "StreamTitle='';";
        let second = "StreamTitle='A';B - One &#537;';StreamUrl='http://x.invalid/';";
        let sent = with_blocks(&audio[100..], 1000, &[first, second]);
        for part in sent.chunks(701) {
            s.write_all(part).await.unwrap();
            sleep(Duration::from_millis(2)).await;
        }
        std::future::pending::<()>().await;
        drop(request);
    });
    let r = Relay::start(&relayed(addr, "").replace("burst = \"0s\"", "burst = \"2s\"")).await;
    until("the title", || {
        r.mounts.current_title("/r").as_deref() == Some("A';B - One ș")
    })
    .await;
    let p = r.listen("/r").await;
    for h in [
        "icy-name:Old Radio",
        "icy-genre:Jazz",
        "icy-br:128",
        "icy-pub:0",
    ] {
        assert!(p.head.contains(h), "{h}: {}", p.head);
    }
    until("all the audio", || {
        r.mounts.stats("/r").unwrap().ring.media_time >= Duration::from_secs(5)
    })
    .await;
    let titles = r.mounts.metadata_history("/r").unwrap();
    assert_eq!(
        titles.len(),
        1,
        "the empty first block is no news: {titles:?}"
    );
    assert_eq!(titles[0].origin.as_str(), "inband");
    // It reaches listeners both ways: SSE and ICY (where `';` would end the title early).
    let sse = ("/r/metadata", "Accept: text/event-stream\r\n", "One ș");
    for (path, header, want) in [
        sse,
        ("/r", "Icy-MetaData: 1\r\n", "StreamTitle='A’;B - One ș';"),
    ] {
        let (mut s, _) = get(r.addr, path, header).await;
        let (mut got, mut buf) = (Vec::new(), [0; 4096]);
        while !String::from_utf8_lossy(&got).contains(want) {
            let read = timeout(Duration::from_secs(5), s.read(&mut buf)).await;
            let Ok(n) = read else {
                let titles = String::from_utf8_lossy(&got);
                let at = titles.find("StreamTitle").unwrap_or(0);
                let title: String = titles[at..].chars().take(80).collect();
                panic!("{path}: {} bytes, {title:?}", got.len());
            };
            let n = n.unwrap();
            assert_ne!(n, 0, "{path} closed");
            got.extend_from_slice(&buf[..n]);
        }
    }
    server.abort();
}

#[tokio::test]
async fn the_request_names_no_station_and_audio_is_not_altered() {
    let (l, addr) = listener().await;
    let audio: Vec<u8> = (0..300).flat_map(|i| frame(i as u8 % 100 + 1)).collect();
    let sent = audio.clone();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let request = read_head(&mut s).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: audio/mpeg\r\n\r\n",
        )
        .await
        .unwrap();
        let mut pieces = sent.chunks(1777);
        for n in 0.. {
            // The listener below connects after the first frames.
            if n == 2 {
                sleep(Duration::from_millis(500)).await;
            }
            let Some(p) = pieces.next() else { break };
            s.write_all(format!("{:x}\r\n", p.len()).as_bytes())
                .await
                .unwrap();
            s.write_all(p).await.unwrap();
            s.write_all(b"\r\n").await.unwrap();
        }
        sleep(Duration::from_secs(5)).await;
        request
    });
    let config = relayed(addr, "").replace("burst = \"0s\"", "burst = \"10s\"\nbuffer = \"10s\"");
    let r = Relay::start(&config).await;
    r.wait_live("/r", true).await;
    let mut p = r.listen("/r").await;
    let mut heard = vec![0; audio.len() - 4 * 417];
    timeout(Duration::from_secs(4), p.stream.read_exact(&mut heard))
        .await
        .unwrap()
        .unwrap();
    assert!(audio.starts_with(&heard));
    let request = server.await.unwrap();
    assert!(
        request.starts_with("GET /s?token=hunter2 HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains(&format!("\r\nHost: {addr}\r\n")),
        "{request}"
    );
    assert!(request.contains("\r\nIcy-MetaData: 1\r\n"), "{request}");
    assert!(
        request.contains("\r\nUser-Agent: Castomatrix/"),
        "{request}"
    );
}

#[tokio::test]
async fn metrics_of_a_relay() {
    let (l, addr) = listener().await;
    let (server, _) = serve(l, OK.into(), Some(1));
    let config = "[[mount]]\npath = \"/plain\"\n".to_owned() + &relayed(addr, "");
    let r = Relay::start(&config).await;
    r.wait_live("/r", true).await;
    server.abort();
    sleep(Duration::from_millis(300)).await;
    let l = TcpListener::bind(addr).await.unwrap();
    let _server = serve(l, "HTTP/1.0 403 No\r\n\r\n".into(), None);
    sleep(Duration::from_millis(1500)).await;
    let (mut s, _) = get(r.addr, "/metrics", "Connection: close\r\n").await;
    let mut text = String::new();
    s.read_to_string(&mut text).await.unwrap();
    let value = |name: &str| {
        let line = text.lines().find(|l| l.starts_with(name));
        line.unwrap_or_else(|| panic!("{name}: {text}"))
            .rsplit(' ')
            .next()
            .unwrap()
            .parse::<u32>()
            .unwrap()
    };
    assert_eq!(value("castomatrix_relay_on_air{mount=\"/r\"}"), 0);
    assert_eq!(value("castomatrix_relay_streams_total{mount=\"/r\"}"), 1);
    let failures = |why: &str| {
        value(&format!(
            "castomatrix_relay_failures_total{{mount=\"/r\",reason=\"{why}\"}}"
        ))
    };
    assert_eq!(failures("ended"), 1);
    assert!(failures("refused") >= 1);
    assert!(!text.contains("castomatrix_relay_on_air{mount=\"/plain\"}"));
    assert!(!text.contains("hunter2"));
}

#[tokio::test]
async fn a_short_break_drops_nobody() {
    let (l, addr) = listener().await;
    let (server, _) = serve(l, OK.into(), Some(1));
    let r = Relay::start(&relayed(addr, "")).await;
    r.wait_live("/r", true).await;
    let mut p = r.listen("/r").await;
    p.hears(1, 5).await;
    server.abort();
    sleep(Duration::from_secs(3)).await;
    assert!(r.live("/r"), "within the grace");
    let l = TcpListener::bind(addr).await.unwrap();
    let _server = serve(l, OK.into(), Some(2));
    p.hears(2, 5).await;
}

#[tokio::test]
async fn a_long_break_moves_listeners_to_the_fallback_and_back() {
    let (l, addr) = listener().await;
    let (server, _) = serve(l, OK.into(), Some(1));
    let config = relayed(addr, "reconnect_grace = \"1s\"")
        .replace("burst =", "fallback = \"/auto\"\nburst =")
        + "[[mount]]\npath = \"/auto\"\nsource_password_env = \"PW\"\n";
    let r = Relay::start(&config).await;
    let _auto = encoder(r.addr, "/auto", 9);
    r.wait_live("/r", true).await;
    r.wait_live("/auto", true).await;
    let mut p = r.listen("/r").await;
    p.hears(1, 5).await;
    server.abort();
    let broke = Instant::now();
    r.wait_live("/r", false).await;
    let after = broke.elapsed();
    assert!(
        after > Duration::from_millis(900) && after < Duration::from_secs(3),
        "{after:?}"
    );
    p.hears(9, 5).await;
    let l = TcpListener::bind(addr).await.unwrap();
    let _server = serve(l, OK.into(), Some(2));
    p.hears(2, 5).await;
}

#[tokio::test]
async fn an_encoder_takes_the_mount_and_gives_it_back() {
    let (l, addr) = listener().await;
    let (_server, count) = serve(l, OK.into(), Some(1));
    // `takeover` is off: that is about encoders.
    let r = Relay::start(&relayed(addr, "")).await;
    r.wait_live("/r", true).await;
    let mut p = r.listen("/r").await;
    p.hears(1, 5).await;
    let dj = encoder(r.addr, "/r", 5);
    p.hears(5, 5).await;
    let (_s, head) = {
        let mut s = TcpStream::connect(r.addr).await.unwrap();
        s.write_all(format!("PUT /r HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
            .await
            .unwrap();
        let head = read_head(&mut s).await;
        (s, head)
    };
    assert!(head.starts_with("HTTP/1.0 403"), "a second encoder: {head}");
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "it waits while the encoder is there"
    );
    dj.abort();
    p.hears(1, 5).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    // Again, and this time the relay has nothing to go back to.
    let dj = encoder(r.addr, "/r", 6);
    p.hears(6, 5).await;
    r.reload("[[mount]]\npath = \"/r\"\nsource_password_env = \"PW\"\n")
        .await;
    p.hears(6, 5).await;
    dj.abort();
    r.wait_live("/r", false).await;
}

#[tokio::test]
async fn an_encoder_leaves_a_mount_whose_relay_is_down() {
    let (l, addr) = listener().await;
    drop(l);
    let r = Relay::start(&relayed(addr, "reconnect_grace = \"1s\"")).await;
    let dj = encoder(r.addr, "/r", 5);
    r.wait_live("/r", true).await;
    dj.abort();
    sleep(Duration::from_millis(500)).await;
    assert!(r.live("/r"), "within the grace");
    r.wait_live("/r", false).await;
    until("a free mount", || {
        !r.mounts.stats("/r").unwrap().source_connected
    })
    .await;
}

#[tokio::test]
async fn a_reload_starts_changes_and_stops_relays() {
    let (l1, a1) = listener().await;
    let (l2, a2) = listener().await;
    let (_s1, count) = serve(l1, OK.into(), Some(1));
    let _s2 = serve(l2, OK.into(), Some(2));
    let none = "[[mount]]\npath = \"/r\"\nburst = \"0s\"\nsource_password_env = \"PW\"\n";
    let r = Relay::start(none).await;
    r.reload(&relayed(a1, "")).await;
    r.wait_live("/r", true).await;
    let mut p = r.listen("/r").await;
    p.hears(1, 5).await;
    // A setting of the mount is not the relay's.
    r.reload(&relayed(a1, "").replace("burst", "icy_name = \"X\"\nburst"))
        .await;
    p.hears(1, 20).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    r.reload(&relayed(a2, "")).await;
    p.hears(2, 5).await;
    r.reload(none).await;
    r.wait_live("/r", false).await;
    r.reload(&relayed(a1, "")).await;
    r.wait_live("/r", true).await;
    r.reload("[[mount]]\npath = \"/other\"\n").await;
    assert!(r.mounts.stats("/r").is_none());
}

/// What is no stream never puts the mount on air, is tried again, and harms nobody else.
#[tokio::test]
async fn hostile_and_useless_answers() {
    let endless_head = [b"HTTP/1.0 200 OK\r\nx: ".to_vec(), vec![b'x'; 1 << 20]].concat();
    let cases: Vec<(&str, Vec<u8>, Option<u8>)> = vec![
        ("an endless head", endless_head, None),
        ("not HTTP", b"SSH-2.0-OpenSSH\r\n\r\n".to_vec(), None),
        (
            "404",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            None,
        ),
        (
            "a web page",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=x\r\n\r\n<html>".to_vec(),
            None,
        ),
        (
            "a playlist",
            b"HTTP/1.1 200 OK\r\nContent-Type: audio/x-mpegurl\r\n\r\nhttp://x/".to_vec(),
            None,
        ),
        (
            "a bad metaint",
            b"ICY 200 OK\r\nicy-metaint: lots\r\n\r\n".to_vec(),
            Some(1),
        ),
        ("junk", [OK.as_bytes(), &vec![0u8; 1 << 20]].concat(), None),
        (
            "bad chunks",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_vec(),
            None,
        ),
        (
            "an empty body",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            None,
        ),
    ];
    let mut config = String::new();
    let mut servers = Vec::new();
    for (i, (what, answer, fill)) in cases.into_iter().enumerate() {
        let (l, addr) = listener().await;
        config += &relayed(addr, "").replace("\"/r\"", &format!("\"/r{i}\""));
        servers.push((what, serve(l, answer, fill)));
    }
    let (l, addr) = listener().await;
    config += &relayed(addr, "");
    let _good = serve(l, OK.into(), Some(1));
    let r = Relay::start(&config).await;
    r.wait_live("/r", true).await;
    let mut p = r.listen("/r").await;
    for (what, (_, count)) in &servers {
        until(what, || count.load(Ordering::SeqCst) >= 2).await;
    }
    p.hears(1, 20).await;
    for (i, (what, _)) in servers.iter().enumerate() {
        assert!(!r.live(&format!("/r{i}")), "{what}");
    }
}

/// A server that answers and then sends nothing can't keep the mount on air, silent.
#[tokio::test]
async fn silence_ends_with_the_grace() {
    let (l, addr) = listener().await;
    let (server, _) = serve(l, OK.into(), Some(1));
    let r = Relay::start(&relayed(addr, "reconnect_grace = \"2s\"")).await;
    r.wait_live("/r", true).await;
    server.abort();
    sleep(Duration::from_millis(100)).await;
    let l = TcpListener::bind(addr).await.unwrap();
    let (_server, count) = serve(l, OK.into(), None);
    until("the reconnect", || count.load(Ordering::SeqCst) >= 1).await;
    assert!(r.live("/r"));
    let connected = Instant::now();
    r.wait_live("/r", false).await;
    // Not after `source_idle_timeout`.
    assert!(connected.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn a_title_from_the_api_holds_until_the_relay_reconnects() {
    let (l, addr) = listener().await;
    let block = |t: &str| format!("StreamTitle='{t}';");
    let head = "HTTP/1.0 200 OK\r\nContent-Type: audio/mpeg\r\nicy-metaint:4170\r\n\r\n";
    let (go, mut wait) = mpsc::channel::<()>(1);
    let server = tokio::spawn(async move {
        for titles in [["One", "Two"], ["", "Three"], ["Four", ""]] {
            let (mut s, _) = l.accept().await.unwrap();
            read_head(&mut s).await;
            s.write_all(head.as_bytes()).await.unwrap();
            for t in titles {
                s.write_all(&with_blocks(&frames(1, 10), 4170, &[&block(t)]))
                    .await
                    .unwrap();
                wait.recv().await;
            }
        }
        std::future::pending::<()>().await;
    });
    let config = relayed(addr, "").replace("burst =", "metadata_rate_limit = \"0s\"\nburst =");
    let r = Relay::start(&config).await;
    let title = |t: &'static str| {
        let r = &r;
        async move { until(t, || r.mounts.current_title("/r").as_deref() == Some(t)).await }
    };
    title("One").await;
    r.mounts
        .update_metadata("/r", cmx_meta::Metadata::from_song("Live"));
    go.send(()).await.unwrap();
    sleep(Duration::from_millis(200)).await;
    title("Live").await;
    go.send(()).await.unwrap(); // the connection ends
    // It starts with an empty title, as Icecast does: that is no news.
    sleep(Duration::from_millis(1500)).await;
    title("Live").await;
    go.send(()).await.unwrap();
    title("Three").await;
    go.send(()).await.unwrap();
    title("Four").await;
    // Later it is.
    go.send(()).await.unwrap();
    title("").await;
    server.abort();
}

/// Answers one request after another, each on a connection of its own, and returns the requests.
fn answer(l: TcpListener, answers: Vec<String>) -> JoinHandle<Vec<String>> {
    tokio::spawn(async move {
        let mut requests = Vec::new();
        for a in answers {
            let (mut s, _) = l.accept().await.unwrap();
            requests.push(read_head(&mut s).await);
            s.write_all(a.as_bytes()).await.unwrap();
            if a.contains(" 200 ") {
                tokio::spawn(play(s, 1));
            }
        }
        requests
    })
}

fn moved(to: &str) -> String {
    format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
}

const WITH_LOGIN: &str = "username = \"me\"\npassword_env = \"RELAY\"";

#[tokio::test]
async fn the_login_goes_only_to_its_own_server() {
    let (own, own_addr) = listener().await;
    let (other, other_addr) = listener().await;
    let own = answer(
        own,
        vec![moved("/t?a=1"), moved(&format!("http://{other_addr}/u"))],
    );
    let other = answer(other, vec![OK.into()]);
    let r = Relay::start(&relayed(own_addr, WITH_LOGIN)).await;
    r.wait_live("/r", true).await;
    let own = own.await.unwrap();
    assert!(own[0].contains(LOGIN), "{own:?}");
    assert!(
        own[1].starts_with("GET /t?a=1 ") && own[1].contains(LOGIN),
        "{own:?}"
    );
    let other = other.await.unwrap();
    assert!(
        other[0].starts_with("GET /u ") && !other[0].contains("Authorization"),
        "{other:?}"
    );
}

#[tokio::test]
async fn redirects_end() {
    let (l, addr) = listener().await;
    let (_s, count) = serve(l, moved("/again").into(), None);
    let r = Relay::start(&relayed(addr, "")).await;
    // Three redirects make four requests; then it waits.
    until("a round", || count.load(Ordering::SeqCst) >= 4).await;
    sleep(Duration::from_millis(200)).await;
    assert_eq!(count.load(Ordering::SeqCst), 4);
    assert!(!r.live("/r"));
}

struct Tls {
    acceptor: tokio_rustls::TlsAcceptor,
    root: CertificateDer<'static>,
}

fn tls(name: &str) -> Tls {
    let made = rcgen::generate_simple_self_signed([name.to_owned()]).unwrap();
    let root = made.cert.der().clone();
    let key = PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(cmx_server::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![root.clone()], key)
        .unwrap();
    Tls {
        acceptor: Arc::new(config).into(),
        root,
    }
}

/// Serves over HTTPS. Counts handshakes that worked, and those that didn't.
fn serve_tls(l: TcpListener, t: &Tls, answer: String) -> [Arc<AtomicUsize>; 2] {
    let counts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    let (counted, acceptor) = (counts.clone(), t.acceptor.clone());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let Ok(mut s) = acceptor.accept(s).await else {
                counted[1].fetch_add(1, Ordering::SeqCst);
                continue;
            };
            counted[0].fetch_add(1, Ordering::SeqCst);
            let request = read_head(&mut s).await;
            assert!(request.contains(LOGIN), "{request}");
            s.write_all(answer.as_bytes()).await.unwrap();
            tokio::spawn(play(s, 1));
        }
    });
    counts
}

fn https(addr: SocketAddr, host: &str) -> String {
    relayed(addr, WITH_LOGIN).replace(
        &format!("http://{addr}"),
        &format!("https://{host}:{}", addr.port()),
    )
}

#[tokio::test]
async fn https_with_a_certificate_that_is_checked() {
    let t = tls("localhost");
    let (l, addr) = listener().await;
    serve_tls(l, &t, OK.into());
    let r = Relay::trusting(&https(addr, "localhost"), Some(t.root.clone())).await;
    r.wait_live("/r", true).await;
    r.listen("/r").await.hears(1, 5).await;

    // Another name than the certificate's, and a certificate nobody vouches for.
    let (l, addr) = listener().await;
    let [good, bad] = serve_tls(l, &t, OK.into());
    let wrong_name = Relay::trusting(&https(addr, "127.0.0.1"), Some(t.root.clone())).await;
    until("a refusal", || bad.load(Ordering::SeqCst) >= 1).await;
    let unknown = Relay::start(&https(addr, "localhost")).await;
    until("more refusals", || bad.load(Ordering::SeqCst) >= 4).await;
    assert_eq!(good.load(Ordering::SeqCst), 0);
    assert!(!wrong_name.live("/r") && !unknown.live("/r"));
}

#[tokio::test]
async fn https_never_becomes_http() {
    // A server that doesn't speak TLS sees a handshake, not a request.
    let (l, addr) = listener().await;
    let first = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0u8; 2048];
        let n = s.read(&mut b).await.unwrap();
        b[..n].to_vec()
    });
    let _r = Relay::start(&https(addr, "localhost")).await;
    let first = first.await.unwrap();
    assert_eq!(first[0], 22, "a TLS handshake record");
    assert!(!String::from_utf8_lossy(&first).contains("GET"));

    let t = tls("localhost");
    let (plain, plain_addr) = listener().await;
    let (_s, asked) = serve(plain, OK.into(), Some(1));
    let (l, addr) = listener().await;
    let [good, _] = serve_tls(l, &t, moved(&format!("http://{plain_addr}/")));
    let r = Relay::trusting(&https(addr, "localhost"), Some(t.root.clone())).await;
    until("two tries", || good.load(Ordering::SeqCst) >= 2).await;
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    assert!(!r.live("/r"));
}

#[tokio::test]
async fn on_demand_only_while_somebody_listens() {
    let (l, addr) = listener().await;
    let (_s, count) = serve(l, OK.into(), Some(1));
    let r = Relay::start(&relayed(addr, "on_demand = true")).await;
    // Looking is not listening.
    let _sse = get(r.addr, "/r/metadata", "").await;
    let _status = get(r.addr, "/status-json.xsl", "").await;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(count.load(Ordering::SeqCst), 0);

    let start = Instant::now();
    let mut p = r.listen("/r").await;
    p.hears(1, 1).await;
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    sleep(Duration::from_millis(2500)).await;
    p.hears(1, 5).await;
    let mut second = r.listen("/r").await;
    drop(p);
    sleep(Duration::from_millis(2500)).await;
    second.hears(1, 5).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    drop(second);
    r.wait_live("/r", false).await;
    until("a free mount", || {
        !r.mounts.stats("/r").unwrap().source_connected
    })
    .await;
    // And again.
    r.listen("/r").await.hears(1, 5).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);

    // An encoder on a mount nobody listens to is left alone, and after it nothing starts.
    r.wait_live("/r", false).await;
    let dj = encoder(r.addr, "/r", 5);
    r.wait_live("/r", true).await;
    r.listen("/r").await.hears(5, 5).await;
    sleep(Duration::from_millis(1500)).await;
    assert!(r.live("/r"));
    dj.abort();
    r.wait_live("/r", false).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn on_demand_without_a_stream_gives_the_fallback_or_404() {
    let (l, addr) = listener().await;
    drop(l);
    let alone = relayed(addr, "on_demand = true").replace("/r\"", "/alone\"");
    let config = relayed(addr, "on_demand = true")
        .replace("burst =", "fallback = \"/auto\"\nburst =")
        + &alone
        + "[[mount]]\npath = \"/auto\"\nsource_password_env = \"PW\"\n";
    let r = Relay::start(&config).await;
    let _auto = encoder(r.addr, "/auto", 9);
    r.wait_live("/auto", true).await;
    let start = Instant::now();
    let ((_a, alone), mut p) = tokio::join!(
        async {
            let mut s = TcpStream::connect(r.addr).await.unwrap();
            s.write_all(b"GET /alone HTTP/1.1\r\n\r\n").await.unwrap();
            let head = timeout(Duration::from_secs(15), read_slow_head(&mut s))
                .await
                .unwrap();
            (s, head)
        },
        async {
            let mut s = TcpStream::connect(r.addr).await.unwrap();
            s.write_all(b"GET /r HTTP/1.1\r\n\r\n").await.unwrap();
            let head = timeout(Duration::from_secs(15), read_slow_head(&mut s))
                .await
                .unwrap();
            Player { stream: s, head }
        }
    );
    assert!(start.elapsed() > Duration::from_secs(9));
    assert!(alone.contains(" 404 "), "{alone}");
    p.hears(9, 5).await;
    // It keeps trying while somebody waits on the fallback.
    let l = TcpListener::bind(addr).await.unwrap();
    let _s = serve(l, OK.into(), Some(1));
    timeout(Duration::from_secs(25), async {
        while !r.live("/r") {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    p.hears(1, 5).await;
}

async fn read_slow_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

#[tokio::test]
async fn an_idle_relay_on_demand_takes_new_settings() {
    let (l1, a1) = listener().await;
    let (l2, a2) = listener().await;
    let (_s1, old) = serve(l1, OK.into(), Some(1));
    let (_s2, new) = serve(l2, OK.into(), Some(2));
    let r = Relay::start(&relayed(a1, "on_demand = true")).await;
    sleep(Duration::from_millis(100)).await;
    r.reload(&relayed(a2, "on_demand = true")).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(new.load(Ordering::SeqCst), 0, "still nobody listens");
    r.listen("/r").await.hears(2, 5).await;
    assert_eq!(old.load(Ordering::SeqCst), 0);
}
