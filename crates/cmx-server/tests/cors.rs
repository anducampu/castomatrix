//! CORS on the JSON channels over real sockets: SSE, snapshot, history and their
//! preflights follow each mount's `cors_origins`.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_meta::Metadata;
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const SITE: &str = "https://radio.example";

async fn start() -> (SocketAddr, oneshot::Sender<()>) {
    let cfg = Config::parse(
        r#"
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "api"]
[[mount]]
path = "/pub"
[[mount]]
path = "/list"
cors_origins = ["https://radio.example", "http://localhost:3000"]
[[mount]]
path = "/none"
cors_origins = []
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |_| None).await.unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let mounts = server.mounts();
    for m in ["/pub", "/list", "/none"] {
        mounts.update_metadata(m, Metadata::from_song("x")).unwrap();
    }
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (addr, tx)
}

/// The response head (the SSE stream stays open, so read only the head).
async fn head(addr: SocketAddr, method: &str, path: &str, origin: Option<&str>) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let origin = origin
        .map(|o| format!("Origin: {o}\r\n"))
        .unwrap_or_default();
    s.write_all(
        format!("{method} {path} HTTP/1.1\r\nHost: x\r\n{origin}Access-Control-Request-Method: GET\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut h = Vec::new();
    let mut b = [0u8; 1];
    while !h.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .expect("response within 5 s")
            .unwrap();
        assert!(n > 0, "closed: {:?}", String::from_utf8_lossy(&h));
        h.push(b[0]);
    }
    String::from_utf8(h).unwrap()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(": ")?;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

fn paths(mount: &str) -> [String; 3] {
    [
        format!("{mount}/metadata"),
        format!("{mount}/metadata.json"),
        format!("/api/v1/mounts{mount}/history"),
    ]
}

#[tokio::test]
async fn star_mount_allows_every_site() {
    let (addr, _stop) = start().await;
    for path in paths("/pub") {
        for origin in [Some(SITE), Some("https://other.example"), None] {
            let h = head(addr, "GET", &path, origin).await;
            assert!(h.starts_with("HTTP/1.1 200 "), "{path}: {h}");
            assert_eq!(
                header(&h, "access-control-allow-origin"),
                Some("*"),
                "{path}"
            );
            assert_eq!(header(&h, "vary"), None, "{path}");
            assert_eq!(header(&h, "access-control-allow-credentials"), None);
        }
    }
    let h = head(addr, "GET", "/pub/metadata.json", Some(SITE)).await;
    assert_eq!(header(&h, "access-control-expose-headers"), Some("ETag"));
}

#[tokio::test]
async fn listed_origins_are_echoed_others_get_nothing() {
    let (addr, _stop) = start().await;
    for path in paths("/list") {
        let h = head(addr, "GET", &path, Some(SITE)).await;
        assert!(h.starts_with("HTTP/1.1 200 "), "{path}: {h}");
        assert_eq!(
            header(&h, "access-control-allow-origin"),
            Some(SITE),
            "{path}"
        );
        assert_eq!(header(&h, "vary"), Some("Origin"), "{path}");
        for other in [Some("https://evil.example"), None] {
            let h = head(addr, "GET", &path, other).await;
            assert!(h.starts_with("HTTP/1.1 200 "), "{path}: {h}");
            assert_eq!(
                header(&h, "access-control-allow-origin"),
                None,
                "{path} {other:?}"
            );
            assert_eq!(header(&h, "access-control-expose-headers"), None);
            assert_eq!(header(&h, "vary"), Some("Origin"), "caches keep them apart");
        }
    }
}

#[tokio::test]
async fn empty_list_sends_no_cors_headers() {
    let (addr, _stop) = start().await;
    for path in paths("/none") {
        let h = head(addr, "GET", &path, Some(SITE)).await;
        assert!(h.starts_with("HTTP/1.1 200 "), "{path}: {h}");
        assert_eq!(header(&h, "access-control-allow-origin"), None, "{path}");
        assert_eq!(header(&h, "vary"), None, "{path}");
    }
}

#[tokio::test]
async fn preflights() {
    let (addr, _stop) = start().await;
    for (mount, origin, allowed) in [
        ("/pub", "https://other.example", Some("*")),
        ("/list", SITE, Some(SITE)),
        ("/list", "https://evil.example", None),
        ("/none", SITE, None),
    ] {
        for path in paths(mount) {
            let h = head(addr, "OPTIONS", &path, Some(origin)).await;
            assert!(h.starts_with("HTTP/1.1 204 No Content\r\n"), "{path}: {h}");
            assert_eq!(
                header(&h, "access-control-allow-origin"),
                allowed,
                "{path} {origin}"
            );
            if allowed.is_some() {
                assert_eq!(
                    header(&h, "access-control-allow-methods"),
                    Some("GET, HEAD")
                );
                assert_eq!(
                    header(&h, "access-control-allow-headers"),
                    Some("Last-Event-ID, If-None-Match")
                );
                assert_eq!(header(&h, "access-control-max-age"), Some("600"));
            } else {
                assert_eq!(header(&h, "access-control-allow-methods"), None, "{path}");
            }
        }
    }
}
