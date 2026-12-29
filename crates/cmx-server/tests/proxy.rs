//! Trusted reverse proxies over real sockets (spec "Deploying behind Cloudflare and
//! reverse proxies"): 127.0.0.2 plays the proxy, 127.0.0.1 a client connecting directly.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, UnixStream};
use tokio::sync::oneshot;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// `source:wrong-password-here`
const BAD: &str = "Authorization: Basic c291cmNlOndyb25nLXBhc3N3b3JkLWhlcmU=\r\n";
const PROXY: &str = "127.0.0.2";
const DIRECT: &str = "127.0.0.1";

struct Srv {
    /// Inherits `[server] trusted_proxies`.
    open: SocketAddr,
    /// `require_trusted_proxy = true`.
    strict: SocketAddr,
    unix: PathBuf,
    _stop: oneshot::Sender<()>,
}

async fn start() -> Srv {
    let unix = std::env::temp_dir().join(format!(
        "cmx-proxy-test-{}-{:?}.sock",
        std::process::id(),
        std::thread::current().id()
    ));
    let cfg = Config::parse(&format!(
        r#"
[server]
trusted_proxies = ["{PROXY}"]
[limits]
auth_max_failures = 2
max_push_per_ip = 1
[[listen]]
address = "127.0.0.1:0"
[[listen]]
address = "127.0.0.3:0"
require_trusted_proxy = true
[[listen]]
address = "unix:{}"
trusted_proxies = ["unix"]
[[mount]]
path = "/live"
source_password_env = "PW"
"#,
        unix.display()
    ))
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (open, strict) = (tcp(0), tcp(1));
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        open,
        strict,
        unix,
        _stop: tx,
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    request: &str,
    keep: bool,
) -> (String, Option<S>) {
    s.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .unwrap()
        {
            Ok(1) => head.push(b[0]),
            _ => break, // closed (e.g. refused)
        }
    }
    let head = String::from_utf8(head).unwrap();
    if keep {
        return (head, Some(s));
    }
    let mut rest = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_string(&mut rest)).await;
    (head + &rest, None)
}

async fn from(addr: SocketAddr, local: &str, request: &str) -> String {
    let sock = TcpSocket::new_v4().unwrap();
    sock.bind(format!("{local}:0").parse().unwrap()).unwrap();
    let s = sock.connect(addr).await.unwrap();
    exchange(s, request, false).await.0
}

fn status(r: &str) -> &str {
    r.split(' ').nth(1).unwrap_or("")
}

fn source(auth: &str, xff: &str) -> String {
    format!("PUT /live HTTP/1.1\r\n{auth}X-Forwarded-For: {xff}\r\n\r\n")
}

#[tokio::test]
async fn the_lockout_keys_on_the_real_client() {
    let srv = start().await;
    // Through the proxy, client 203.0.113.7 guesses wrong twice: it is locked out...
    for _ in 0..2 {
        assert_eq!(
            status(&from(srv.open, PROXY, &source(BAD, "203.0.113.7")).await),
            "401"
        );
    }
    assert_eq!(
        status(&from(srv.open, PROXY, &source(AUTH, "203.0.113.7")).await),
        "429"
    );
    // ...but the proxy and its other clients are not.
    let r = from(srv.open, PROXY, &source(AUTH, "203.0.113.8")).await;
    assert_eq!(status(&r), "200", "{r}");
}

#[tokio::test]
async fn forwarding_headers_from_others_are_ignored() {
    let srv = start().await;
    // A direct client claiming to be someone else locks out itself, not the one it names.
    for _ in 0..2 {
        from(srv.open, DIRECT, &source(BAD, "203.0.113.9")).await;
    }
    assert_eq!(
        status(&from(srv.open, DIRECT, &source(AUTH, "198.51.100.1")).await),
        "429"
    );
    let r = from(srv.open, PROXY, &source(AUTH, "203.0.113.9")).await;
    assert_eq!(status(&r), "200", "the named client is not locked out: {r}");
}

#[tokio::test]
async fn require_trusted_proxy_refuses_direct_connections() {
    let srv = start().await;
    let r = from(srv.strict, DIRECT, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(r.is_empty(), "closed without an answer: {r:?}");
    let r = from(srv.strict, PROXY, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert_eq!(status(&r), "200", "{r}");
}

#[tokio::test]
async fn https_listenurl_from_a_trusted_proxy_only() {
    let srv = start().await;
    let (_, src) = {
        let sock = TcpSocket::new_v4().unwrap();
        sock.bind(format!("{DIRECT}:0").parse().unwrap()).unwrap();
        let s = sock.connect(srv.open).await.unwrap();
        exchange(s, &format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n"), true).await
    };
    let mut src = src.unwrap();
    let mut frames = Vec::new();
    for _ in 0..10 {
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.resize(417, 0x55);
        frames.extend(f);
    }
    src.write_all(&frames).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let req =
        "GET /status-json.xsl HTTP/1.1\r\nHost: radio.example\r\nX-Forwarded-Proto: https\r\n\r\n";
    let via_proxy = from(srv.open, PROXY, req).await;
    assert!(
        via_proxy.contains("\"listenurl\":\"https://radio.example/live\""),
        "{via_proxy}"
    );
    let direct = from(srv.open, DIRECT, req).await;
    assert!(
        direct.contains("\"listenurl\":\"http://radio.example/live\""),
        "{direct}"
    );
}

#[tokio::test]
async fn the_sse_cap_counts_real_clients() {
    let srv = start().await;
    let sse = |xff: &str| format!("GET /live/metadata HTTP/1.1\r\nX-Forwarded-For: {xff}\r\n\r\n");
    let open = |xff: String| async move {
        let sock = TcpSocket::new_v4().unwrap();
        sock.bind(format!("{PROXY}:0").parse().unwrap()).unwrap();
        let s = sock.connect(srv.open).await.unwrap();
        exchange(s, &xff, true).await
    };
    let (h1, _a) = open(sse("203.0.113.1")).await;
    assert_eq!(status(&h1), "200");
    let (h2, _b) = open(sse("203.0.113.1")).await;
    assert_eq!(
        status(&h2),
        "503",
        "same client again: over max_push_per_ip = 1"
    );
    let (h3, _c) = open(sse("203.0.113.2")).await;
    assert_eq!(status(&h3), "200", "another client behind the same proxy");
}

#[tokio::test]
async fn unix_socket_peers_when_trusted() {
    let srv = start().await;
    let send = |r: String| {
        let path = srv.unix.clone();
        async move {
            exchange(UnixStream::connect(path).await.unwrap(), &r, false)
                .await
                .0
        }
    };
    for _ in 0..2 {
        assert_eq!(status(&send(source(BAD, "203.0.113.7")).await), "401");
    }
    assert_eq!(status(&send(source(AUTH, "203.0.113.7")).await), "429");
    // Other clients of the local proxy are not locked out (no shared "unix" count).
    assert_eq!(status(&send(source(AUTH, "203.0.113.8")).await), "200");
}
