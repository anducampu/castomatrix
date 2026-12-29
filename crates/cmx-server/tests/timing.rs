//! Timed titles over real sockets (spec "Metadata → Timing"): `media_time_ms` on
//! events, `Castomatrix-Start-Time` / `Castomatrix-Session` on listener responses, and the SSE
//! `sync` event for `?session=`.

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

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// 128 kbit/s 44.1 kHz MP3 frame: 417 bytes, 26.12 ms.
const FRAME_MS: f64 = 1152.0 / 44.1;

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
    _src: TcpStream,
}

/// A server whose `/live` (burst `burst`) has `frames` MP3 frames from a source that then
/// stays connected but idle, so the mount clock stands still.
async fn start(burst: &str, frames: usize) -> Srv {
    let cfg = Config::parse(&format!(
        "[defaults.mount]\nmetadata_rate_limit = \"0s\"\n[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\nburst = \"{burst}\"\nchunk_duration = \"100ms\"\n[[mount]]\npath = \"/other\"\n[[mount]]\npath = \"/down\"\nfallback = \"/live\"\n"
    ))
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    src.read_exact(&mut ok).await.unwrap();
    let mut data = Vec::new();
    for _ in 0..frames {
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.resize(417, 0x55);
        data.extend(f);
    }
    src.write_all(&data).await.unwrap();
    // Wait until the clock stops moving (all but the chunker's last partial chunk pushed).
    let mut last = Duration::MAX;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let now = mounts.stats("/live").unwrap().ring.media_time;
        if now == last && now > Duration::ZERO {
            break;
        }
        last = now;
    }
    Srv {
        addr,
        mounts,
        _stop: tx,
        _src: src,
    }
}

fn clock_ms(srv: &Srv) -> u64 {
    srv.mounts
        .stats("/live")
        .unwrap()
        .ring
        .media_time
        .as_millis() as u64
}

/// Sends `request` and returns the response head (the connection stays open for streams).
async fn head_of(addr: SocketAddr, request: &str) -> (String, TcpStream) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut h = Vec::new();
    let mut b = [0u8; 1];
    while !h.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        h.push(b[0]);
    }
    (String::from_utf8(h).unwrap(), s)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(": ")?;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

async fn listen(srv: &Srv, query: &str) -> (String, TcpStream) {
    head_of(
        srv.addr,
        &format!("GET /live{query} HTTP/1.1\r\nHost: x\r\n\r\n"),
    )
    .await
}

/// SSE text until `n` blank-line-terminated blocks arrived, or what came within `wait`.
async fn sse_blocks(s: &mut TcpStream, n: usize, wait: Duration) -> Vec<String> {
    let mut text = String::new();
    let mut buf = [0u8; 4096];
    while text.matches("\n\n").count() < n {
        match tokio::time::timeout(wait, s.read(&mut buf)).await {
            Ok(Ok(k)) if k > 0 => text.push_str(std::str::from_utf8(&buf[..k]).unwrap()),
            _ => break,
        }
    }
    // Without the reconnect delay in front of the first event.
    text.split("\n\n")
        .filter(|b| !b.is_empty())
        .map(|b| match b.strip_prefix("retry: ") {
            Some(rest) => rest.split_once('\n').unwrap().1.to_owned(),
            None => b.to_owned(),
        })
        .collect()
}

fn data_of(block: &str) -> Value {
    let line = block
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap();
    serde_json::from_str(line).unwrap()
}

#[tokio::test]
async fn events_carry_the_mount_clock() {
    let srv = start("2s", 40).await;
    let clock = clock_ms(&srv);
    assert!(clock > 900, "{clock}");
    srv.mounts
        .update_metadata("/live", Metadata::from_song("A - B"))
        .unwrap();
    let (_, body) = {
        let (h, mut s) = head_of(srv.addr, "GET /live/metadata.json HTTP/1.0\r\n\r\n").await;
        let mut b = String::new();
        s.read_to_string(&mut b).await.unwrap();
        (h, b)
    };
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["media_time_ms"].as_u64(), Some(clock));
}

#[tokio::test]
async fn listeners_get_their_start_time_and_session() {
    let srv = start("0s", 40).await;
    let clock = clock_ms(&srv);
    // No burst: the first byte is the live edge.
    let (h, _l) = listen(&srv, "").await;
    assert_eq!(
        header(&h, "castomatrix-start-time"),
        Some(clock.to_string().as_str()),
        "{h}"
    );
    let id = header(&h, "castomatrix-session").unwrap();
    assert!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "{id}"
    );
    // A client-chosen ID is echoed; an invalid one is replaced.
    let (h, _l2) = listen(&srv, "?session=player-tab-42").await;
    assert_eq!(header(&h, "castomatrix-session"), Some("player-tab-42"));
    let (h, _l3) = listen(&srv, "?session=bad%20id").await;
    assert_eq!(header(&h, "castomatrix-session").unwrap().len(), 32);
    // HEAD has both headers too.
    let (h, _) = head_of(srv.addr, "HEAD /live HTTP/1.0\r\n\r\n").await;
    assert!(
        header(&h, "castomatrix-start-time").is_some()
            && header(&h, "castomatrix-session").is_some()
    );
}

#[tokio::test]
async fn the_start_time_includes_the_burst() {
    let srv = start("1s", 60).await;
    let clock = clock_ms(&srv);
    let (h, _l) = listen(&srv, "").await;
    let start: u64 = header(&h, "castomatrix-start-time")
        .unwrap()
        .parse()
        .unwrap();
    // The burst reaches back about 1 s, in whole 100 ms chunks.
    assert!(
        start < clock && clock - start >= 900 && clock - start <= 1200,
        "start {start}, clock {clock}"
    );
    // It is the position of a chunk boundary: a whole number of frames from 0.
    let frames = start as f64 / FRAME_MS;
    assert!(
        (frames - frames.round()).abs() < 0.1,
        "{start} ms is not a frame boundary"
    );
}

#[tokio::test]
async fn sse_sync_when_the_listener_came_first() {
    let srv = start("0s", 20).await;
    srv.mounts
        .update_metadata("/live", Metadata::from_song("Now"))
        .unwrap();
    let (h, _l) = listen(&srv, "?session=tab-0000001").await;
    let start: u64 = header(&h, "castomatrix-start-time")
        .unwrap()
        .parse()
        .unwrap();
    let (_, mut sse) = head_of(
        srv.addr,
        "GET /live/metadata?session=tab-0000001 HTTP/1.1\r\n\r\n",
    )
    .await;
    let blocks = sse_blocks(&mut sse, 2, Duration::from_secs(2)).await;
    assert!(
        blocks[0].starts_with("event: sync\n"),
        "sync first: {blocks:?}"
    );
    assert_eq!(
        data_of(&blocks[0]),
        serde_json::json!({"session": "tab-0000001", "start_time_ms": start})
    );
    assert!(blocks[1].starts_with("id: 1\n"), "{blocks:?}");
}

#[tokio::test]
async fn sse_sync_when_the_stream_came_second() {
    let srv = start("0s", 20).await;
    let (_, mut sse) = head_of(
        srv.addr,
        "GET /live/metadata?session=tab-0000002 HTTP/1.1\r\n\r\n",
    )
    .await;
    assert!(
        sse_blocks(&mut sse, 1, Duration::from_millis(200))
            .await
            .is_empty()
    );
    let (h, _l) = listen(&srv, "?session=tab-0000002").await;
    let start: u64 = header(&h, "castomatrix-start-time")
        .unwrap()
        .parse()
        .unwrap();
    let blocks = sse_blocks(&mut sse, 1, Duration::from_secs(2)).await;
    assert_eq!(blocks.len(), 1, "{blocks:?}");
    assert_eq!(data_of(&blocks[0])["start_time_ms"].as_u64(), Some(start));
}

#[tokio::test]
async fn unknown_or_foreign_sessions_get_no_sync() {
    let srv = start("0s", 20).await;
    srv.mounts
        .update_metadata("/live", Metadata::from_song("x"))
        .unwrap();
    let (_, _l) = listen(&srv, "?session=tab-0000003").await;
    for q in ["?session=never-registered", "?session=bad%20id", ""] {
        let (_, mut sse) =
            head_of(srv.addr, &format!("GET /live/metadata{q} HTTP/1.1\r\n\r\n")).await;
        let blocks = sse_blocks(&mut sse, 2, Duration::from_millis(300)).await;
        assert_eq!(blocks.len(), 1, "{q}: {blocks:?}");
        assert!(blocks[0].starts_with("id: 1\n"), "{q}");
    }
    // The session exists, but on /live: /other's channel doesn't sync it.
    let (_, mut sse) = head_of(
        srv.addr,
        "GET /other/metadata?session=tab-0000003 HTTP/1.1\r\n\r\n",
    )
    .await;
    assert!(
        sse_blocks(&mut sse, 1, Duration::from_millis(300))
            .await
            .is_empty()
    );
}

/// A listener that starts on a fallback hears another mount's clock: no start time, no sync.
#[tokio::test]
async fn no_timing_on_a_fallback() {
    let srv = start("0s", 20).await;
    let (h, _l) = head_of(
        srv.addr,
        "GET /down?session=tab-0000009 HTTP/1.1\r\nHost: x\r\n\r\n",
    )
    .await;
    assert!(h.starts_with("HTTP/1.1 200"), "plays /live: {h}");
    assert_eq!(header(&h, "castomatrix-start-time"), None, "{h}");
    assert!(header(&h, "castomatrix-session").is_some());
    let (_, mut sse) = head_of(
        srv.addr,
        "GET /down/metadata?session=tab-0000009 HTTP/1.1\r\n\r\n",
    )
    .await;
    let blocks = sse_blocks(&mut sse, 1, Duration::from_millis(500)).await;
    assert!(
        blocks.iter().all(|b| !b.starts_with("event: sync")),
        "{blocks:?}"
    );
}
