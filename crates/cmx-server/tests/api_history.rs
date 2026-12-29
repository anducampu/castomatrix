//! `GET /api/v1/mounts/{mount}/history` over real sockets: format v1 events,
//! oldest first, valid against `docs/schema/metadata-v1.json`; JSON errors; `api` role only.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, Server};
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const SCHEMA: &str = include_str!("../../../docs/schema/metadata-v1.json");
/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

struct Srv {
    /// `sources`, `admin`.
    ingest: SocketAddr,
    /// `listeners`, `api`.
    api: SocketAddr,
    /// `listeners` only.
    public: SocketAddr,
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
roles = ["sources", "admin"]
[[listen]]
address = "127.0.0.2:0"
roles = ["listeners", "api"]
[[listen]]
address = "127.0.0.3:0"
roles = ["listeners"]
[[mount]]
path = "/live"
source_password_env = "PW"
[[mount]]
path = "/radio/hi"
source_password_env = "PW"
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let a = server.local_addresses();
    let tcp = |i: usize| match a[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (ingest, api, public) = (tcp(0), tcp(1), tcp(2));
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        ingest,
        api,
        public,
        mounts,
        _stop: tx,
    }
}

/// Status line, headers and body of the whole response.
async fn send(addr: SocketAddr, request: &str) -> (String, String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("response within 5 s")
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap().to_owned();
    (status, head.to_owned(), body.to_owned())
}

async fn get(addr: SocketAddr, path: &str) -> (String, String, String) {
    send(addr, &format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n")).await
}

/// A source on `mount` that keeps its connection open.
async fn source(srv: &Srv, mount: &str) -> TcpStream {
    let mut s = TcpStream::connect(srv.ingest).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    // A few MP3 frames (MPEG-1 Layer III, 128 kbit/s, 44.1 kHz: 417 bytes each).
    let mut frame = vec![0u8; 417];
    frame[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    for _ in 0..10 {
        s.write_all(&frame).await.unwrap();
    }
    for _ in 0..200 {
        if srv.mounts.stats(mount).unwrap().content_type.is_some() {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{mount} did not go live");
}

async fn updinfo(srv: &Srv, mount: &str, song: &str) {
    let (status, _, _) = send(
        srv.ingest,
        &format!(
            "GET /admin/metadata?mode=updinfo&mount={mount}&song={song} HTTP/1.0\r\n{AUTH}\r\n"
        ),
    )
    .await;
    assert_eq!(status, "HTTP/1.0 200 OK");
}

fn validate_history(doc: &Value) {
    let mut schemas = boon::Schemas::new();
    let mut c = boon::Compiler::new();
    c.enable_format_assertions();
    c.add_resource("metadata-v1.json", serde_json::from_str(SCHEMA).unwrap())
        .unwrap();
    let idx = c
        .compile("metadata-v1.json#/$defs/history", &mut schemas)
        .unwrap();
    if let Err(e) = schemas.validate(doc, idx) {
        panic!("{doc}: {e}");
    }
}

#[tokio::test]
async fn history_lists_events_oldest_first_in_format_v1() {
    let srv = start().await;
    let (status, head, body) = get(srv.api, "/api/v1/mounts/live/history").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(
        head.contains("\r\nContent-Type: application/json; charset=utf-8"),
        "{head}"
    );
    assert!(head.contains("\r\nCache-Control: no-store"), "{head}");
    assert_eq!(body, r#"{"v":1,"mount":"/live","events":[]}"#);

    let _src = source(&srv, "/live").await;
    updinfo(&srv, "/live", "Artist%20-%20First").await;
    updinfo(&srv, "/live", "%C8%98tefan%20-%20Cr%C4%83ciun").await;
    // Hostile text stays a JSON string.
    updinfo(
        &srv,
        "/live",
        "%22%7D%2C%22origin%22%3A%22api%22%3C%2Fscript%3E",
    )
    .await;

    let (status, _, body) = get(srv.api, "/api/v1/mounts/live/history").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let doc: Value = serde_json::from_str(&body).unwrap();
    validate_history(&doc);
    assert_eq!(
        (&doc["v"], &doc["mount"]),
        (&Value::from(1), &Value::from("/live"))
    );
    let events = doc["events"].as_array().unwrap();
    let seqs: Vec<u64> = events.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3]);
    assert_eq!(events[0]["stream_title"], "Artist - First");
    assert_eq!(events[0]["artist"], "Artist");
    assert_eq!(events[0]["title"], "First");
    assert_eq!(events[1]["stream_title"], "Ștefan - Crăciun");
    assert_eq!(events[2]["stream_title"], r#""},"origin":"api"</script>"#);
    for e in events {
        assert_eq!(e["origin"], "updinfo");
        assert_eq!(e["mount"], "/live");
        assert!(
            e["media_time_ms"].is_u64(),
            "the mount clock at the change: {e}"
        );
    }
}

#[tokio::test]
async fn nested_mount_paths_work() {
    let srv = start().await;
    let _src = source(&srv, "/radio/hi").await;
    updinfo(&srv, "/radio/hi", "x").await;
    let (status, _, body) = get(srv.api, "/api/v1/mounts/radio/hi/history").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    let doc: Value = serde_json::from_str(&body).unwrap();
    validate_history(&doc);
    assert_eq!(doc["mount"], "/radio/hi");
    assert_eq!(doc["events"][0]["title"], "x");
}

#[tokio::test]
async fn errors_are_json() {
    let srv = start().await;
    for (path, code) in [
        ("/api/v1/mounts/nope/history", "unknown_mount"),
        ("/api/v1/mounts/history", "not_found"),
        ("/api/v1/mounts/live", "not_found"),
        ("/api/v2/mounts/live/history", "not_found"),
    ] {
        let (status, head, body) = get(srv.api, path).await;
        assert_eq!(status, "HTTP/1.1 404 Not Found", "{path}");
        assert!(head.contains("application/json"), "{head}");
        assert!(
            body.starts_with(&format!(r#"{{"error":"{code}","detail":"#)),
            "{path}: {body}"
        );
    }
    let (status, head, _) = send(
        srv.api,
        "POST /api/v1/mounts/live/history HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 405 Method Not Allowed");
    assert!(head.contains("\r\nAllow: GET, HEAD, OPTIONS"), "{head}");
}

#[tokio::test]
async fn head_answers_like_get_without_the_body() {
    let srv = start().await;
    for path in [
        "/api/v1/mounts/live/history",
        "/api/v1/mounts/nope/history",
        "/api/v1/mounts/live/metadata",
    ] {
        let (_, got, body) = get(srv.api, path).await;
        let (_, head, none) = send(srv.api, &format!("HEAD {path} HTTP/1.1\r\n\r\n")).await;
        assert_eq!(head, got, "{path}");
        assert!(!body.is_empty() && none.is_empty(), "{path}: {none}");
    }
}

#[tokio::test]
async fn only_on_api_listeners() {
    let srv = start().await;
    for addr in [srv.public, srv.ingest] {
        let (status, head, _) = get(addr, "/api/v1/mounts/live/history").await;
        assert_eq!(status, "HTTP/1.1 404 Not Found");
        assert!(
            head.contains("text/plain"),
            "plain 404, like any unknown path: {head}"
        );
    }
}
