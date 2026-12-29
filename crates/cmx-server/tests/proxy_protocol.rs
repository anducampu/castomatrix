//! PROXY protocol over real sockets: 127.0.0.2 plays the load balancer,
//! 127.0.0.1 a client that connects around it.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{ReloadRequest, Server};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// `source:wrong-password-here`
const BAD: &str = "Authorization: Basic c291cmNlOndyb25nLXBhc3N3b3JkLWhlcmU=\r\n";
const BALANCER: &str = "127.0.0.2";
const DIRECT: &str = "127.0.0.1";
const HEALTH: &str = "GET /healthz HTTP/1.1\r\n\r\n";
const STATUS: &str = "GET /status-json.xsl HTTP/1.1\r\nHost: radio.example\r\n";
const HEADER_TIMEOUT: Duration = Duration::from_secs(1);

struct Srv {
    v1: SocketAddr,
    v2: SocketAddr,
    /// v2, `allow_cidrs = ["203.0.113.0/24"]`.
    limited: SocketAddr,
    /// No PROXY protocol; serves the metrics.
    plain: SocketAddr,
    /// v2.
    unix: PathBuf,
    config: String,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
}

async fn start() -> Srv {
    let unix = std::env::temp_dir().join(format!(
        "cmx-proxy-protocol-{}-{:?}.sock",
        std::process::id(),
        std::thread::current().id()
    ));
    let config = format!(
        r#"
[server]
trusted_proxies = ["{BALANCER}", "10.0.0.0/8"]
[limits]
auth_max_failures = 2
header_timeout = "1s"
[[listen]]
address = "127.0.0.1:0"
proxy_protocol = "v1"
[[listen]]
address = "127.0.0.3:0"
proxy_protocol = "v2"
[[listen]]
address = "127.0.0.4:0"
proxy_protocol = "v2"
allow_cidrs = ["203.0.113.0/24"]
[[listen]]
address = "127.0.0.5:0"
roles = ["listeners", "api", "metrics"]
[[listen]]
address = "unix:{}"
proxy_protocol = "v2"
trusted_proxies = ["unix"]
[[mount]]
path = "/live"
source_password_env = "PW"
"#,
        unix.display()
    );
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (v1, v2, limited, plain) = (tcp(0), tcp(1), tcp(2), tcp(3));
    let (stop, stopped) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    tokio::spawn(server.run_with_reload(
        async move {
            let _ = stopped.await;
        },
        reloads,
    ));
    Srv {
        v1,
        v2,
        limited,
        plain,
        unix,
        config,
        reload,
        _stop: stop,
    }
}

/// A v1 header for this client.
fn v1(client: &str) -> Vec<u8> {
    format!("PROXY TCP4 {client} 192.0.2.1 12345 8080\r\n").into_bytes()
}

/// A v2 header with this command and family.
fn v2_raw(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
    let mut h = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    h.extend([command, family]);
    h.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
    h.extend(body);
    h
}

fn v2_with(client: &str, fields: &[u8]) -> Vec<u8> {
    let ip = client.parse::<Ipv4Addr>().unwrap().octets();
    let rest = [192, 0, 2, 1, 0x30, 0x39, 0x1F, 0x90];
    v2_raw(0x21, 0x11, &[&ip[..], &rest, fields].concat())
}

fn v2(client: &str) -> Vec<u8> {
    v2_with(client, &[])
}

async fn connect(to: SocketAddr, from: &str) -> TcpStream {
    let sock = TcpSocket::new_v4().unwrap();
    sock.bind(format!("{from}:0").parse().unwrap()).unwrap();
    sock.connect(to).await.unwrap()
}

/// Reads until `n` bytes, the end of the stream, or 5 s without any.
async fn read_some<S: AsyncRead + Unpin>(s: &mut S, n: usize) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while got.len() < n {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(k)) if k > 0 => got.extend_from_slice(&buf[..k]),
            _ => break,
        }
    }
    got
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    header: &[u8],
    request: &str,
) -> String {
    let _ = s.write_all(&[header, request.as_bytes()].concat()).await;
    String::from_utf8_lossy(&read_some(&mut s, usize::MAX).await).into_owned()
}

/// `request` behind `header`, from the balancer.
async fn ask(to: SocketAddr, header: &[u8], request: &str) -> String {
    exchange(connect(to, BALANCER).await, header, request).await
}

fn status(r: &str) -> &str {
    r.split(' ').nth(1).unwrap_or("closed")
}

fn put(auth: &str) -> String {
    format!("PUT /live HTTP/1.1\r\n{auth}\r\n")
}

fn frames(n: usize) -> Vec<u8> {
    let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
    f.resize(417, 0x55);
    f.repeat(n)
}

/// A live source on /live, connected through the v1 listener.
async fn source(srv: &Srv) -> TcpStream {
    let mut s = connect(srv.v1, BALANCER).await;
    s.write_all(&[v1("203.0.113.50"), put(AUTH).into_bytes()].concat())
        .await
        .unwrap();
    let r = read_some(&mut s, 12).await;
    assert!(r.starts_with(b"HTTP/1.0 200"), "{r:?}");
    s.write_all(&frames(60)).await.unwrap();
    for _ in 0..200 {
        if ask(srv.v2, &v2("203.0.113.1"), &format!("{STATUS}\r\n"))
            .await
            .contains("listenurl")
        {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not live");
}

async fn errors(srv: &Srv) -> u64 {
    let r = exchange(
        connect(srv.plain, DIRECT).await,
        &[],
        "GET /metrics HTTP/1.1\r\n\r\n",
    )
    .await;
    r.lines()
        .find_map(|l| l.strip_prefix("castomatrix_proxy_header_errors_total "))
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn sources_listeners_and_sse_behind_a_header() {
    let srv = start().await;
    let _source = source(&srv).await;
    let listen = "GET /live HTTP/1.1\r\n\r\n";
    let sse = "GET /live/metadata HTTP/1.1\r\n\r\n";
    for (request, want) in [(listen, "audio/mpeg"), (sse, "text/event-stream")] {
        // In one packet.
        for (to, header) in [(srv.v1, v1("203.0.113.1")), (srv.v2, v2("203.0.113.1"))] {
            let mut s = connect(to, BALANCER).await;
            s.write_all(&[&header, request.as_bytes()].concat())
                .await
                .unwrap();
            let r = String::from_utf8_lossy(&read_some(&mut s, 200).await).into_owned();
            assert_eq!(status(&r), "200", "{r}");
            assert!(r.contains(want), "{r}");
            // Byte by byte.
            let mut s = connect(to, BALANCER).await;
            s.set_nodelay(true).unwrap();
            for b in [&header, request.as_bytes()].concat() {
                s.write_all(&[b]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let r = String::from_utf8_lossy(&read_some(&mut s, 200).await).into_owned();
            assert_eq!(status(&r), "200", "{r}");
        }
        let mut s = UnixStream::connect(&srv.unix).await.unwrap();
        s.write_all(&[&v2("203.0.113.1"), request.as_bytes()].concat())
            .await
            .unwrap();
        let r = String::from_utf8_lossy(&read_some(&mut s, 200).await).into_owned();
        assert_eq!(status(&r), "200", "{r}");
    }
    assert_eq!(errors(&srv).await, 0);
}

#[tokio::test]
async fn the_lockout_counts_the_named_client() {
    let srv = start().await;
    for _ in 0..2 {
        assert_eq!(
            status(&ask(srv.v2, &v2("203.0.113.7"), &put(BAD)).await),
            "401"
        );
    }
    // Locked out, whichever way it comes in; the balancer's other clients are not.
    assert_eq!(
        status(&ask(srv.v2, &v2("203.0.113.7"), &put(AUTH)).await),
        "429"
    );
    assert_eq!(
        status(&ask(srv.v1, &v1("203.0.113.7"), &put(AUTH)).await),
        "429"
    );
    let unix = UnixStream::connect(&srv.unix).await.unwrap();
    let r = exchange(unix, &v2("203.0.113.7"), &put(AUTH)).await;
    assert_eq!(status(&r), "429");
    assert_eq!(
        status(&ask(srv.v2, &v2("203.0.113.8"), &put(AUTH)).await),
        "200"
    );
}

#[tokio::test]
async fn others_are_closed_without_an_answer() {
    let srv = start().await;
    // Not from the balancer, whatever it sends. Not counted: it may be anyone.
    for request in [HEALTH, "nonsense"] {
        for header in [v2("203.0.113.7"), Vec::new()] {
            let s = connect(srv.v2, DIRECT).await;
            assert_eq!(exchange(s, &header, request).await, "");
        }
    }
    assert_eq!(errors(&srv).await, 0);
    // From the balancer: no header, the other version, a broken one, one cut short.
    assert_eq!(ask(srv.v1, &[], HEALTH).await, "");
    assert_eq!(ask(srv.v2, &[], HEALTH).await, "");
    assert_eq!(ask(srv.v1, &v2("203.0.113.7"), HEALTH).await, "");
    assert_eq!(ask(srv.v2, &v1("203.0.113.7"), HEALTH).await, "");
    assert_eq!(ask(srv.v2, &v2_with("203.0.113.7", &[9]), HEALTH).await, "");
    let mut s = connect(srv.v2, BALANCER).await;
    s.write_all(&v2("203.0.113.7")[..20]).await.unwrap();
    s.shutdown().await.unwrap();
    assert_eq!(read_some(&mut s, 1).await, b"");
    assert_eq!(errors(&srv).await, 6);
    // A TCP check that connects and leaves is no mistake.
    drop(connect(srv.v2, BALANCER).await);
    let s = connect(srv.v2, BALANCER).await;
    s.set_zero_linger().unwrap(); // resets the connection
    drop(s);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(errors(&srv).await, 6);
    // A header where none is expected is refused as the odd request line it looks like.
    let r = ask(srv.plain, &v1("203.0.113.7"), HEALTH).await;
    assert_eq!(status(&r), "505", "{r}");
}

#[tokio::test]
async fn header_and_request_share_one_timeout() {
    let srv = start().await;
    let wait = |first: Vec<u8>, second: Vec<u8>| {
        let to = srv.v2;
        async move {
            let started = Instant::now();
            let mut s = connect(to, BALANCER).await;
            s.write_all(&first).await.unwrap();
            tokio::time::sleep(HEADER_TIMEOUT * 7 / 10).await;
            s.write_all(&second).await.unwrap();
            let r = String::from_utf8_lossy(&read_some(&mut s, usize::MAX).await).into_owned();
            (r, started.elapsed())
        }
    };
    let header = v2("203.0.113.7");
    let (a, b) = header.split_at(14);
    // The header never ends; it ends late, and then the request doesn't.
    let ((r1, t1), (r2, t2)) = tokio::join!(
        wait(a.to_vec(), b[..3].to_vec()),
        wait(a.to_vec(), [b, b"GET / HT"].concat()),
    );
    assert_eq!(r1, "");
    assert_eq!(status(&r2), "408", "{r2}");
    for t in [t1, t2] {
        assert!(t >= HEADER_TIMEOUT * 9 / 10, "{t:?}");
        assert!(t < HEADER_TIMEOUT * 3 / 2, "a second timeout began: {t:?}");
    }
}

#[tokio::test]
async fn allow_cidrs_is_about_the_client() {
    let srv = start().await;
    let get = |header: Vec<u8>| async move {
        status(&ask(srv.limited, &header, HEALTH).await).to_owned()
    };
    assert_eq!(get(v2("203.0.113.7")).await, "200");
    assert_eq!(get(v2("198.51.100.7")).await, "closed");
    // The balancer's own check may come in; a client it can't name may not.
    assert_eq!(get(v2_raw(0x20, 0x00, &[])).await, "200");
    assert_eq!(get(v2_raw(0x21, 0x00, &[])).await, "closed");
}

/// Which of the balancer's connections may speak for others in `X-Forwarded-For`.
#[tokio::test]
async fn forwarding_headers_count_only_from_a_named_proxy() {
    let srv = start().await;
    let as_other =
        |auth: &str| format!("PUT /live HTTP/1.1\r\n{auth}X-Forwarded-For: 203.0.113.9\r\n\r\n");
    let own = |header: Vec<u8>, request: String| async move {
        status(&ask(srv.v2, &header, &request).await).to_owned()
    };
    // A client, and one the balancer can't name, claim to be 203.0.113.9: not believed, the
    // failures are their own (the balancer's, for the second).
    for header in [v2("198.51.100.1"), v2_raw(0x21, 0x00, &[])] {
        for _ in 0..2 {
            assert_eq!(own(header.clone(), as_other(BAD)).await, "401");
        }
        assert_eq!(own(header, put(AUTH)).await, "429");
    }
    // A trusted proxy between the balancer and us (10.0.0.0/8) is believed: now it is 203.0.113.9.
    for _ in 0..2 {
        assert_eq!(own(v2("10.0.0.5"), as_other(BAD)).await, "401");
    }
    assert_eq!(own(v2("203.0.113.9"), put(AUTH)).await, "429");
    assert_eq!(own(v2("10.0.0.5"), put(AUTH)).await, "200");
}

#[tokio::test]
async fn https_is_known_from_the_header() {
    let srv = start().await;
    let _source = source(&srv).await;
    // The TLS field: flags, and the result of checking a client certificate.
    let field = |flags: u8| [0x20, 0, 5, flags, 0, 0, 0, 0];
    let forwarded = "X-Forwarded-Proto: https\r\n";
    for (header, extra, https) in [
        (v2_with("203.0.113.1", &field(1)), "", true),
        (v2_with("203.0.113.1", &field(0)), "", false),
        (v2("203.0.113.1"), "", false),
        (v2("203.0.113.1"), forwarded, false),
        (v2_raw(0x21, 0x00, &[]), forwarded, false),
        (v2("10.0.0.5"), forwarded, true),
    ] {
        let r = ask(srv.v2, &header, &format!("{STATUS}{extra}\r\n")).await;
        let scheme = if https { "https" } else { "http" };
        assert!(
            r.contains(&format!("\"listenurl\":\"{scheme}://radio.example/live\"")),
            "{header:?} {extra:?}: {r}"
        );
    }
}

#[tokio::test]
async fn a_reload_switches_it() {
    let srv = start().await;
    let source = source(&srv).await;
    let reload = async |config: String| {
        let (reply, answer) = oneshot::channel();
        let config = Config::parse(&config).unwrap();
        srv.reload
            .send(ReloadRequest { config, reply })
            .await
            .unwrap();
        answer.await.unwrap().unwrap()
    };
    // The first listener (v1) goes without.
    let off = srv
        .config
        .replace("proxy_protocol = \"v1\"", "proxy_protocol = \"off\"");
    let changes = reload(off).await;
    assert!(
        changes
            .iter()
            .any(|c| c.applied && c.what.ends_with("proxy_protocol")),
        "{changes:?}"
    );
    assert_eq!(status(&ask(srv.v1, &[], HEALTH).await), "200");
    let s = connect(srv.v1, DIRECT).await;
    assert_eq!(status(&exchange(s, &[], HEALTH).await), "200");
    reload(srv.config.clone()).await;
    assert_eq!(ask(srv.v1, &[], HEALTH).await, "");
    assert_eq!(
        status(&ask(srv.v1, &v1("203.0.113.7"), HEALTH).await),
        "200"
    );
    // The source that came in before is still there.
    drop(source);
}
