//! The metadata snapshot `/<mount>/metadata.json` over real sockets: format v1
//! body, `ETag` = `seq` with `304`, `204` before the first title, `listeners` sockets only.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_meta::Metadata;
use cmx_server::{Mounts, Server};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const SCHEMA: &str = include_str!("../../../docs/schema/metadata-v1.json");

struct Srv {
    public: SocketAddr,
    ingest: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
}

async fn start() -> Srv {
    let cfg = Config::parse(
        r#"
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners"]
[[listen]]
address = "127.0.0.2:0"
roles = ["sources"]
[[mount]]
path = "/live"
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |_| None).await.unwrap();
    let a = server.local_addresses();
    let tcp = |i: usize| match a[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (public, ingest) = (tcp(0), tcp(1));
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        public,
        ingest,
        mounts,
        _stop: tx,
    }
}

/// Response head and body.
async fn send(addr: SocketAddr, method: &str, path: &str, extra: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: x\r\n{extra}\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("response within 5 s")
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    let (h, b) = text.split_once("\r\n\r\n").unwrap();
    (h.to_owned(), b.to_owned())
}

async fn get(srv: &Srv, extra: &str) -> (String, String) {
    send(srv.public, "GET", "/live/metadata.json", extra).await
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(": ")?;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

fn validate(doc: &Value) {
    let mut schemas = boon::Schemas::new();
    let mut c = boon::Compiler::new();
    c.enable_format_assertions();
    c.add_resource("metadata-v1.json", serde_json::from_str(SCHEMA).unwrap())
        .unwrap();
    let idx = c.compile("metadata-v1.json", &mut schemas).unwrap();
    if let Err(e) = schemas.validate(doc, idx) {
        panic!("{doc}: {e}");
    }
}

#[tokio::test]
async fn no_content_before_the_first_title() {
    let srv = start().await;
    let (head, body) = get(&srv, "").await;
    assert!(head.starts_with("HTTP/1.1 204 No Content\r\n"), "{head}");
    assert_eq!(header(&head, "etag"), None);
    assert_eq!(header(&head, "cache-control"), Some("max-age=1"));
    assert!(body.is_empty());
    // `*` matches only an existing representation.
    let (head, _) = get(&srv, "If-None-Match: *\r\n").await;
    assert!(head.starts_with("HTTP/1.1 204 "), "{head}");
}

#[tokio::test]
async fn current_event_with_etag_and_304() {
    let srv = start().await;
    srv.mounts
        .update_metadata("/live", Metadata::from_song("A - One"));
    srv.mounts
        .update_metadata("/live", Metadata::from_song("Ștefan - Crăciun fericit"));
    let (head, body) = get(&srv, "").await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(header(&head, "etag"), Some("\"2\""));
    assert_eq!(header(&head, "cache-control"), Some("max-age=1"));
    assert_eq!(
        header(&head, "content-type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(
        header(&head, "content-length"),
        Some(body.len().to_string().as_str())
    );
    let doc: Value = serde_json::from_str(&body).unwrap();
    validate(&doc);
    assert_eq!(doc["seq"], 2);
    assert_eq!(doc["stream_title"], "Ștefan - Crăciun fericit");

    for inm in ["\"2\"", "W/\"2\"", "*", "\"1\", \"2\""] {
        let (head, body) = get(&srv, &format!("If-None-Match: {inm}\r\n")).await;
        assert!(
            head.starts_with("HTTP/1.1 304 Not Modified\r\n"),
            "{inm}: {head}"
        );
        assert_eq!(header(&head, "etag"), Some("\"2\""));
        assert_eq!(header(&head, "content-length"), None);
        assert!(body.is_empty(), "{inm}");
    }
    // A stale tag gets the new event.
    srv.mounts
        .update_metadata("/live", Metadata::from_song("Three"));
    let (head, body) = get(&srv, "If-None-Match: \"2\"\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert_eq!(header(&head, "etag"), Some("\"3\""));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["title"],
        "Three"
    );
}

#[tokio::test]
async fn head_has_the_headers_only() {
    let srv = start().await;
    srv.mounts
        .update_metadata("/live", Metadata::from_song("x"));
    let (_, body) = get(&srv, "").await;
    let (head, rest) = send(srv.public, "HEAD", "/live/metadata.json", "").await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert_eq!(
        header(&head, "content-length"),
        Some(body.len().to_string().as_str())
    );
    assert_eq!(header(&head, "etag"), Some("\"1\""));
    assert!(rest.is_empty());
}

#[tokio::test]
async fn only_on_listener_sockets_and_known_mounts() {
    let srv = start().await;
    let (head, _) = send(srv.ingest, "GET", "/live/metadata.json", "").await;
    assert!(head.starts_with("HTTP/1.1 404 "), "{head}");
    let (head, _) = send(srv.public, "GET", "/nope/metadata.json", "").await;
    assert!(head.starts_with("HTTP/1.1 404 "), "{head}");
    let (head, _) = send(
        srv.public,
        "POST",
        "/live/metadata.json",
        "Content-Length: 0\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 405 "), "{head}");
}
