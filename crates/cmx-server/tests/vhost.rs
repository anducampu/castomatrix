//! `[[listen]] hostnames` over real sockets (spec "Network listeners"): a listener with host
//! names answers only requests for them; health checks are answered whatever the host.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// One listener for `stream.example.com` (and `*.cdn.example.net`), one for any host.
async fn start() -> (SocketAddr, SocketAddr, oneshot::Sender<()>) {
    let cfg = Config::parse(
        r#"
[[listen]]
address = "127.0.0.1:0"
hostnames = ["stream.example.com", "*.cdn.example.net"]

[[listen]]
address = "127.0.0.2:0"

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
    let addrs: Vec<SocketAddr> = server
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
    (addrs[0], addrs[1], tx)
}

async fn status(addr: SocketAddr, request: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    text.split(' ').nth(1).unwrap_or("").to_owned()
}

#[tokio::test]
async fn only_its_host_names_are_answered() {
    let (named, any, _stop) = start().await;
    let get = |host: Option<&str>, path: &str| match host {
        Some(h) => format!("GET {path} HTTP/1.1\r\nHost: {h}\r\n\r\n"),
        None => format!("GET {path} HTTP/1.0\r\n\r\n"),
    };
    for host in [
        "stream.example.com",
        "Stream.Example.COM:8080",
        "edge1.cdn.example.net",
    ] {
        assert_eq!(
            status(named, &get(Some(host), "/status-json.xsl")).await,
            "200",
            "{host}"
        );
    }
    for host in [Some("evil.test"), Some("example.com"), None] {
        assert_eq!(
            status(named, &get(host, "/status-json.xsl")).await,
            "404",
            "{host:?}"
        );
        // Not even the source endpoint: the vhost is the whole listener.
        let put = match host {
            Some(h) => format!("PUT /live HTTP/1.1\r\nHost: {h}\r\n\r\n"),
            None => "PUT /live HTTP/1.0\r\n\r\n".to_owned(),
        };
        assert_eq!(status(named, &put).await, "404", "{host:?}");
        // Health probes by IP still work.
        assert_eq!(
            status(named, &get(host, "/healthz")).await,
            "200",
            "{host:?}"
        );
    }
    // A listener without host names answers any.
    assert_eq!(
        status(any, &get(Some("evil.test"), "/status-json.xsl")).await,
        "200"
    );
    assert_eq!(status(any, &get(None, "/status-json.xsl")).await, "200");
}
