//! `/healthz` and `/readyz` over real sockets: answered on every listener whatever
//! its roles, `GET` and `HEAD` only, ready without any live source.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// A listener-only, a sources-only and a metrics-only socket.
async fn start() -> (Vec<SocketAddr>, oneshot::Sender<()>) {
    let cfg = Config::parse(
        r#"
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners"]

[[listen]]
address = "127.0.0.2:0"
roles = ["sources"]

[[listen]]
address = "127.0.0.3:0"
roles = ["metrics"]

[[mount]]
path = "/live"
source_password_env = "PW"
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let addrs = server
        .local_addresses()
        .into_iter()
        .map(|a| match a {
            ListenAddress::Tcp(a) => a,
            ListenAddress::Unix(_) => panic!("tcp expected"),
        })
        .collect();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (addrs, tx)
}

/// The whole response (the server closes after answering).
async fn send(addr: SocketAddr, request: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("response within 5 s")
        .unwrap();
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn both_endpoints_answer_on_every_listener() {
    let (addrs, _stop) = start().await;
    for addr in addrs {
        for (path, body) in [("/healthz", "ok\n"), ("/readyz", "ready\n")] {
            let r = send(addr, &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")).await;
            assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{addr} {path}: {r}");
            assert!(
                r.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
                "{r}"
            );
            assert!(r.contains("\r\nCache-Control: no-store\r\n"), "{r}");
            assert!(
                r.ends_with(&format!("\r\n\r\n{body}")),
                "{addr} {path}: {r}"
            );

            let r = send(addr, &format!("HEAD {path} HTTP/1.0\r\n\r\n")).await;
            assert!(r.starts_with("HTTP/1.0 200 OK\r\n"), "{r}");
            assert!(
                r.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
                "{r}"
            );
            assert!(r.ends_with("\r\n\r\n"), "HEAD has no body: {r}");
        }
    }
}

#[tokio::test]
async fn other_methods_get_405() {
    let (addrs, _stop) = start().await;
    for path in ["/healthz", "/readyz"] {
        let r = send(
            addrs[0],
            &format!("POST {path} HTTP/1.1\r\nContent-Length: 0\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 405 "), "{r}");
        assert!(r.contains("\r\nAllow: GET, HEAD\r\n"), "{r}");
    }
}
