//! Front-end behaviour over real sockets: limits, timeouts, path safety, roles.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

struct Running {
    addrs: Vec<ListenAddress>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Running {
    fn tcp(&self, i: usize) -> SocketAddr {
        match &self.addrs[i] {
            ListenAddress::Tcp(a) => *a,
            other => panic!("listener {i} is {other}"),
        }
    }

    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("server did not stop")
            .unwrap();
    }
}

async fn start(config: &str) -> Running {
    let cfg = Config::parse(config).unwrap();
    let server = Server::bind(cfg).await.unwrap();
    let addrs = server.local_addresses();
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Running {
        addrs,
        stop: Some(tx),
        task,
    }
}

const BASIC: &str = r#"
[limits]
header_timeout = "300ms"

[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "api"]

[[listen]]
address = "127.0.0.2:0"
roles = ["sources", "admin"]

[[mount]]
path = "/live"
"#;

/// Sends `request`, then reads until the server closes (or 5 s pass).
async fn exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request).await.unwrap();
    read_all(&mut s).await
}

/// Reads until the server closes. A reset counts as closed: the kernel sends one when the
/// server closes a connection whose request bytes it never read (a refused peer).
async fn read_all<S: AsyncReadExt + Unpin>(s: &mut S) -> String {
    let mut out = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("server did not close the connection");
    match res {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("read failed: {e}"),
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn status(resp: &str) -> &str {
    resp.lines().next().unwrap_or("")
}

#[tokio::test]
async fn status_codes_for_bad_requests() {
    let srv = start(BASIC).await;
    let a = srv.tcp(0);
    for (req, expected) in [
        (&b"HELLO\r\n\r\n"[..], "HTTP/1.1 400 Bad Request"),
        (
            b"BREW /pot HTTP/1.1\r\n\r\n",
            "HTTP/1.1 501 Not Implemented",
        ),
        (
            b"GET / HTTP/2.0\r\n\r\n",
            "HTTP/1.1 505 HTTP Version Not Supported",
        ),
        (
            b"PUT /live HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 400 Bad Request",
        ),
        (
            b"GET /../etc/passwd HTTP/1.1\r\n\r\n",
            "HTTP/1.1 400 Bad Request",
        ),
        (b"GET /a%2e%2e HTTP/1.0\r\n\r\n", "HTTP/1.0 400 Bad Request"),
        (b"GET /nope HTTP/1.1\r\n\r\n", "HTTP/1.1 404 Not Found"),
        (
            b"POST / HTTP/1.1\r\n\r\n",
            "HTTP/1.1 405 Method Not Allowed",
        ),
    ] {
        let resp = exchange(a, req).await;
        assert_eq!(
            status(&resp),
            expected,
            "{:?}",
            String::from_utf8_lossy(req)
        );
        assert!(resp.contains("\r\nConnection: close\r\n"), "{resp}");
        assert!(resp.contains("\r\nServer: Castomatrix/"), "{resp}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn oversized_head_gets_431() {
    let srv = start(BASIC).await;
    let mut req = b"GET / HTTP/1.1\r\nX-Big: ".to_vec();
    req.extend(std::iter::repeat_n(b'a', 20 * 1024));
    req.extend_from_slice(b"\r\n\r\n");
    let resp = exchange(srv.tcp(0), &req).await;
    assert_eq!(
        status(&resp),
        "HTTP/1.1 431 Request Header Fields Too Large"
    );
    srv.stop().await;
}

#[tokio::test]
async fn slow_headers_get_408() {
    let srv = start(BASIC).await;
    let started = std::time::Instant::now();
    let resp = exchange(srv.tcp(0), b"GET /live HTTP/1.1\r\nHost: a\r\n").await;
    assert_eq!(status(&resp), "HTTP/1.1 408 Request Timeout");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(250) && took < Duration::from_secs(3),
        "{took:?}"
    );
    srv.stop().await;
}

#[tokio::test]
async fn routes_follow_listener_roles() {
    let srv = start(BASIC).await;
    let (public, ingest) = (srv.tcp(0), srv.tcp(1));
    // A plain 404 means "not on this listener"; routed requests reach their handler.
    // Health checks are answered on every listener.
    let routed = exchange(public, b"GET /live HTTP/1.1\r\n\r\n").await;
    assert_eq!(status(&routed), "HTTP/1.1 404 Not Found");
    assert!(
        routed.ends_with("mount is not live\n"),
        "reached the listener handler: {routed}"
    );
    let cases = [
        (
            public,
            &b"PUT /live HTTP/1.1\r\n\r\n"[..],
            "HTTP/1.1 404 Not Found",
        ),
        (
            public,
            b"GET /admin/metadata HTTP/1.1\r\n\r\n",
            "HTTP/1.1 404 Not Found",
        ),
        (
            ingest,
            // Reaches the source handler; this mount has no source password: 403.
            b"PUT /live HTTP/1.1\r\n\r\n",
            "HTTP/1.0 403 Forbidden",
        ),
        (
            ingest,
            b"SOURCE /live HTTP/1.0\r\n\r\n",
            "HTTP/1.0 403 Forbidden",
        ),
        (
            ingest,
            b"GET /live HTTP/1.1\r\n\r\n",
            "HTTP/1.1 404 Not Found",
        ),
        (ingest, b"GET /healthz HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK"),
    ];
    for (addr, req, expected) in cases {
        let resp = exchange(addr, req).await;
        assert_eq!(
            status(&resp),
            expected,
            "{addr} {:?}",
            String::from_utf8_lossy(req)
        );
    }
    srv.stop().await;
}

#[tokio::test]
async fn head_requests_have_no_body() {
    let srv = start(BASIC).await;
    let resp = exchange(srv.tcp(0), b"HEAD /nope HTTP/1.1\r\n\r\n").await;
    assert_eq!(status(&resp), "HTTP/1.1 404 Not Found");
    assert!(resp.ends_with("\r\n\r\n"), "{resp:?}");
    assert!(resp.contains("Content-Length: 10\r\n"), "{resp}");
    srv.stop().await;
}

#[tokio::test]
async fn allow_cidrs_closes_other_peers_without_a_reply() {
    let srv = start(
        r#"
        [[listen]]
        address = "127.0.0.1:0"
        allow_cidrs = ["192.0.2.0/24"]
    "#,
    )
    .await;
    let resp = exchange(srv.tcp(0), b"GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(resp, "", "refused peers get no bytes");
    srv.stop().await;
}

#[tokio::test]
async fn connection_limit_closes_extra_connections() {
    let srv = start(
        r#"
        [limits]
        max_listeners = 1
        max_connections = 2
        header_timeout = "5s"
        [[listen]]
        address = "127.0.0.1:0"
    "#,
    )
    .await;
    let a = srv.tcp(0);
    // Two idle connections hold both slots (they are still within the header timeout).
    let _c1 = TcpStream::connect(a).await.unwrap();
    let _c2 = TcpStream::connect(a).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    let mut c3 = TcpStream::connect(a).await.unwrap();
    let resp = read_all(&mut c3).await;
    assert_eq!(resp, "");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "closed at once, not after the header timeout"
    );
    // Freeing a slot lets a new connection in.
    drop(_c1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resp = exchange(a, b"GET /nope HTTP/1.1\r\n\r\n").await;
    assert_eq!(status(&resp), "HTTP/1.1 404 Not Found");
    srv.stop().await;
}

fn socket_path() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    // Unix socket paths are limited to ~108 bytes, so stay short.
    PathBuf::from(format!(
        "/tmp/cmx-{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

#[tokio::test]
async fn unix_socket_listener_and_cleanup() {
    let path = socket_path();
    // A stale socket file from a previous run is replaced.
    let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(stale);
    assert!(path.exists());
    let srv = start(&format!(
        "[[listen]]\naddress = \"unix:{}\"\n",
        path.display()
    ))
    .await;
    let mut s = UnixStream::connect(&path).await.unwrap();
    s.write_all(b"GET /nope HTTP/1.1\r\n\r\n").await.unwrap();
    assert_eq!(status(&read_all(&mut s).await), "HTTP/1.1 404 Not Found");
    srv.stop().await;
    assert!(!path.exists(), "socket file removed on shutdown");
}

#[tokio::test]
async fn refuses_to_replace_a_regular_file() {
    let path = socket_path();
    std::fs::write(&path, b"not a socket").unwrap();
    let cfg = Config::parse(&format!(
        "[[listen]]\naddress = \"unix:{}\"\n",
        path.display()
    ))
    .unwrap();
    let err = Server::bind(cfg).await.err().expect("bind must fail");
    assert!(err.to_string().contains("not a socket"), "{err}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"not a socket",
        "file untouched"
    );
    std::fs::remove_file(&path).unwrap();
}

#[tokio::test]
async fn refuses_to_take_a_live_socket() {
    let path = socket_path();
    // Another process serving on the path: its socket file is left alone.
    let live = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let cfg = Config::parse(&format!(
        "[[listen]]\naddress = \"unix:{}\"\n",
        path.display()
    ))
    .unwrap();
    let err = Server::bind(cfg).await.err().expect("bind must fail");
    assert!(err.to_string().contains("another process"), "{err}");
    assert!(
        std::os::unix::net::UnixStream::connect(&path).is_ok(),
        "the other process still has its socket"
    );
    drop(live);
    std::fs::remove_file(&path).unwrap();
}

#[tokio::test]
async fn shutdown_stops_accepting_and_closes_open_connections() {
    let srv = start(BASIC).await;
    let a = srv.tcp(0);
    let mut idle = TcpStream::connect(a).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    srv.stop().await;
    assert_eq!(read_all(&mut idle).await, "", "open connection closed");
    assert!(TcpStream::connect(a).await.is_err(), "no longer accepting");
}

#[tokio::test]
async fn bind_error_names_the_address() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let cfg = Config::parse(&format!("[[listen]]\naddress = \"127.0.0.1:{port}\"\n")).unwrap();
    let err = Server::bind(cfg).await.err().expect("port is taken");
    assert_eq!(
        err.to_string(),
        format!("cannot listen on 127.0.0.1:{port}")
    );
}

#[tokio::test]
async fn options_on_a_mount_says_what_it_takes_here() {
    let srv = start(BASIC).await;
    for (listener, allow) in [(0, "GET, HEAD, OPTIONS"), (1, "PUT, SOURCE, OPTIONS")] {
        let r = exchange(
            srv.tcp(listener),
            b"OPTIONS /live HTTP/1.1\r\nOrigin: https://x.example\r\n\r\n",
        )
        .await;
        assert_eq!(status(&r), "HTTP/1.1 204 No Content");
        assert!(r.contains(&format!("\r\nAllow: {allow}\r\n")), "{r}");
        // Pages of other sites may read the JSON channels, not the audio.
        assert!(!r.contains("Access-Control"), "{r}");
        assert!(r.ends_with("\r\n\r\n"), "{r}");
    }
}
