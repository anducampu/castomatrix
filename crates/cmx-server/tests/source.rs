//! Source ingest over real sockets: handshakes byte-for-byte as observed from
//! Icecast 2.4.4, auth, busy mount, idle timeout, body framings, frames reaching the ring.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const PASSWORD: &str = "a-long-source-password";
/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

const CONFIG: &str = r#"
[limits]
source_idle_timeout = "400ms"
source_no_audio_timeout = "700ms"

[[listen]]
address = "127.0.0.1:0"
roles = ["sources", "listeners"]

[[mount]]
path = "/live"
source_password_env = "PW_LIVE"
# Pinned so the chunk counts below don't depend on the profile default.
chunk_duration = "50ms"

[[mount]]
path = "/nopass"

[[mount]]
path = "/raw"
source_password_env = "PW_LIVE"
allow_unknown_format = true
"#;

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
}

async fn start() -> Srv {
    let cfg = Config::parse(CONFIG).unwrap();
    let server = Server::bind_with_env(cfg, |v| (v == "PW_LIVE").then(|| PASSWORD.to_owned()))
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
    Srv {
        addr,
        mounts,
        _stop: tx,
    }
}

/// MPEG-1 Layer III, 128 kbps, 44.1 kHz frames (417/418 bytes, 26.122448 ms each).
fn mp3(frames: usize) -> Vec<u8> {
    (0..frames)
        .flat_map(|i| {
            let pad = i % 3 == 1;
            let mut f = vec![0xFF, 0xFB, 0x90 | if pad { 2 } else { 0 }, 0x00];
            f.resize(if pad { 418 } else { 417 }, 0x55);
            f
        })
        .collect()
}

const FRAME: Duration = Duration::from_nanos(26_122_448);

/// Reads exactly `n` bytes (or fails after 5 s).
async fn read_n(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("timed out")
        .unwrap();
    buf
}

/// Reads until the server closes.
async fn read_to_close(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("server did not close");
    String::from_utf8_lossy(&out).into_owned()
}

/// Waits until `cond` holds on the mount's stats.
async fn wait_for(mounts: &Mounts, cond: impl Fn(&cmx_server::MountStats) -> bool) {
    for _ in 0..200 {
        if cond(&mounts.stats("/live").unwrap()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached: {:?}", mounts.stats("/live"));
}

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n";
const OK: &[u8] = b"HTTP/1.0 200 OK\r\n\r\n";

#[tokio::test]
async fn put_with_expect_continue_like_the_esp32() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\nHost: x\r\n{AUTH}Content-Type: audio/mpeg\r\nExpect: 100-continue\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_n(&mut s, CONTINUE.len()).await, CONTINUE);
    // Nothing else until the first body bytes arrive (observed).
    let mut probe = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(150), s.read(&mut probe))
            .await
            .is_err(),
        "200 must wait for the body"
    );
    s.write_all(&mp3(100)).await.unwrap();
    assert_eq!(read_n(&mut s, OK.len()).await, OK);
    wait_for(&srv.mounts, |st| {
        st.source_connected && st.ring.media_time >= FRAME * 98
    })
    .await;
    drop(s);
    wait_for(&srv.mounts, |st| !st.source_connected).await;
    let st = srv.mounts.stats("/live").unwrap();
    assert_eq!(
        st.ring.media_time,
        FRAME * 100,
        "every frame, flushed at the end"
    );
    // 50 ms chunks of two 26.1 ms frames.
    assert_eq!(st.ring.head, 50);
}

#[tokio::test]
async fn put_without_expect_gets_200_at_once() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_n(&mut s, OK.len()).await, OK);
    s.write_all(&mp3(10)).await.unwrap();
    wait_for(&srv.mounts, |st| st.ring.head >= 4).await;
}

#[tokio::test]
async fn body_bytes_in_the_same_packet_as_the_head() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    let mut req = format!("PUT /live HTTP/1.1\r\n{AUTH}Expect: 100-continue\r\n\r\n").into_bytes();
    req.extend(mp3(20));
    s.write_all(&req).await.unwrap();
    let mut both = CONTINUE.to_vec();
    both.extend_from_slice(OK);
    assert_eq!(read_n(&mut s, both.len()).await, both);
    wait_for(&srv.mounts, |st| st.ring.head >= 9).await;
}

#[tokio::test]
async fn chunked_body() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(
        format!("PUT /live HTTP/1.1\r\n{AUTH}Transfer-Encoding: chunked\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(read_n(&mut s, OK.len()).await, OK);
    let audio = mp3(40);
    for piece in audio.chunks(1000) {
        s.write_all(format!("{:x}\r\n", piece.len()).as_bytes())
            .await
            .unwrap();
        s.write_all(piece).await.unwrap();
        s.write_all(b"\r\n").await.unwrap();
    }
    s.write_all(b"0\r\n\r\n").await.unwrap();
    // The body is complete: the server ends the session itself.
    read_to_close(&mut s).await;
    wait_for(&srv.mounts, |st| !st.source_connected).await;
    assert_eq!(
        srv.mounts.stats("/live").unwrap().ring.media_time,
        FRAME * 40
    );
}

#[tokio::test]
async fn content_length_body_ends_the_session() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    let audio = mp3(12);
    s.write_all(
        format!(
            "PUT /live HTTP/1.1\r\n{AUTH}Content-Length: {}\r\n\r\n",
            audio.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    s.write_all(&audio).await.unwrap();
    s.write_all(b"EXTRA BYTES IGNORED").await.unwrap();
    assert_eq!(read_to_close(&mut s).await.as_bytes(), OK);
    wait_for(&srv.mounts, |st| !st.source_connected).await;
    assert_eq!(
        srv.mounts.stats("/live").unwrap().ring.media_time,
        FRAME * 12
    );
}

#[tokio::test]
async fn bad_credentials_get_401() {
    let srv = start().await;
    for auth in [
        String::new(),
        "Authorization: Basic c291cmNlOndyb25n\r\n".to_owned(), // source:wrong
        // admin:a-long-source-password (right password, wrong user)
        "Authorization: Basic YWRtaW46YS1sb25nLXNvdXJjZS1wYXNzd29yZA==\r\n".to_owned(),
        "Authorization: Bearer x\r\n".to_owned(),
    ] {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        s.write_all(format!("PUT /live HTTP/1.1\r\n{auth}Expect: 100-continue\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let resp = read_to_close(&mut s).await;
        assert!(
            resp.starts_with("HTTP/1.0 401 Authentication Required\r\n"),
            "{auth:?}: {resp}"
        );
        assert!(resp.contains("WWW-Authenticate: Basic realm=\"Castomatrix\"\r\n"));
        assert!(!resp.contains(PASSWORD));
    }
    assert!(!srv.mounts.stats("/live").unwrap().source_connected);
}

#[tokio::test]
async fn mount_without_password_accepts_no_sources() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT /nopass HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(
        read_to_close(&mut s)
            .await
            .starts_with("HTTP/1.0 403 Forbidden\r\n")
    );
}

#[tokio::test]
async fn second_source_gets_mountpoint_in_use() {
    let srv = start().await;
    let mut first = TcpStream::connect(srv.addr).await.unwrap();
    first
        .write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_n(&mut first, OK.len()).await, OK);
    first.write_all(&mp3(4)).await.unwrap();
    wait_for(&srv.mounts, |st| st.source_connected).await;

    let mut second = TcpStream::connect(srv.addr).await.unwrap();
    second
        .write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let resp = read_to_close(&mut second).await;
    assert!(resp.starts_with("HTTP/1.0 403 Forbidden\r\n"), "{resp}");
    assert!(resp.ends_with("\r\n\r\nMountpoint in use"), "{resp}");

    drop(first);
    wait_for(&srv.mounts, |st| !st.source_connected).await;
    let mut third = TcpStream::connect(srv.addr).await.unwrap();
    third
        .write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        read_n(&mut third, OK.len()).await,
        OK,
        "free again after the first left"
    );
}

/// Bytes alone don't keep a mount: its listeners would hear nothing, and never get the fallback.
#[tokio::test]
async fn a_source_that_sends_no_audio_is_disconnected() {
    let srv = start().await;
    // Tags are neither audio nor junk. One source has them from the start, one after audio.
    for frames in [0, 4] {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_n(&mut s, OK.len()).await, OK);
        s.write_all(&mp3(frames)).await.unwrap();
        let started = std::time::Instant::now();
        let mut sent = Ok(());
        while sent.is_ok() && started.elapsed() < Duration::from_secs(5) {
            sent = s.write_all(b"ID3\x04\0\0\0\0\0\x04abcd").await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(600), "{took:?}");
        assert!(took < Duration::from_secs(4), "{took:?}");
        wait_for(&srv.mounts, |st| !st.source_connected).await;
    }
    // Audio does, for longer than that.
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    for _ in 0..12 {
        s.write_all(&mp3(4)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(srv.mounts.stats("/live").unwrap().source_connected);
}

#[tokio::test]
async fn idle_source_is_disconnected() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_n(&mut s, OK.len()).await, OK);
    s.write_all(&mp3(4)).await.unwrap();
    wait_for(&srv.mounts, |st| st.source_connected).await;
    let started = std::time::Instant::now();
    read_to_close(&mut s).await; // server closes after source_idle_timeout (400 ms)
    assert!(started.elapsed() < Duration::from_secs(3));
    wait_for(&srv.mounts, |st| !st.source_connected).await;
}

#[tokio::test]
async fn non_mp3_source_is_dropped() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_n(&mut s, OK.len()).await, OK);
    let noise: Vec<u8> = (0..80_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8 & 0x7F)
        .collect();
    let _ = s.write_all(&noise).await; // the server may close before we finish
    read_to_close(&mut s).await;
    wait_for(&srv.mounts, |st| !st.source_connected).await;
    assert_eq!(srv.mounts.stats("/live").unwrap().ring.head, 0);
}

#[tokio::test]
async fn mount_clock_continues_after_reconnect() {
    let srv = start().await;
    for round in 1..=2u32 {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        let audio = mp3(10);
        s.write_all(
            format!(
                "PUT /live HTTP/1.1\r\n{AUTH}Content-Length: {}\r\n\r\n",
                audio.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s.write_all(&audio).await.unwrap();
        read_to_close(&mut s).await;
        wait_for(&srv.mounts, |st| {
            !st.source_connected && st.ring.media_time == FRAME * 10 * round
        })
        .await;
    }
}

#[tokio::test]
async fn ogg_with_a_non_audio_codec_is_refused() {
    let srv = start().await;
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}Content-Type: video/ogg\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_n(&mut s, OK.len()).await, OK);
    // A valid Ogg BOS page whose first packet is a Theora (video) header.
    let theora = cmx_ogg::page::build_page(
        cmx_ogg::page::FLAG_BOS,
        Some(0),
        1,
        0,
        &cmx_ogg::page::lacing_for(7),
        b"\x80theora",
    );
    let _ = s.write_all(&theora).await;
    read_to_close(&mut s).await;
    wait_for(&srv.mounts, |st| !st.source_connected).await;
    assert_eq!(
        srv.mounts.stats("/live").unwrap().content_type,
        None,
        "never went live"
    );
}

#[tokio::test]
async fn unknown_format_is_relayed_as_is_when_allowed() {
    let srv = start().await;
    let mut src = TcpStream::connect(srv.addr).await.unwrap();
    src.write_all(
        format!("PUT /raw HTTP/1.1\r\n{AUTH}Content-Type: audio/x-test; v=1\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    assert_eq!(read_n(&mut src, OK.len()).await, OK);
    // Not any known codec: no 0xFF bytes at all.
    let noise: Vec<u8> = (0..200_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8 & 0x7F)
        .collect();
    // Enough for detection to give up (64 KiB), sent in pieces over time.
    for piece in noise[..100_000].chunks(10_000) {
        src.write_all(piece).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    for _ in 0..200 {
        if srv.mounts.stats("/raw").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        srv.mounts.stats("/raw").unwrap().content_type.as_deref(),
        Some("audio/x-test"),
        "source Content-Type kept, parameters dropped"
    );

    let mut l = TcpStream::connect(srv.addr).await.unwrap();
    l.write_all(b"GET /raw HTTP/1.1\r\n\r\n").await.unwrap();
    let feeder = tokio::spawn(async move {
        for piece in noise[100_000..].chunks(10_000) {
            src.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        (noise, src)
    });
    let mut head = Vec::new();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut b = [0u8; 1];
        l.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.contains("Content-Type: audio/x-test\r\n"), "{head}");
    let mut got = vec![0u8; 20_000];
    tokio::time::timeout(Duration::from_secs(5), l.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    let (noise, _src) = feeder.await.unwrap();
    // Bytes pass through unchanged: what the listener got is a slice of what was sent.
    let found = noise.windows(got.len()).any(|w| w == got.as_slice());
    assert!(
        found,
        "listener bytes are not a contiguous part of the source stream"
    );
}

#[tokio::test]
async fn opaque_source_cannot_serve_html() {
    let srv = start().await;
    let mut src = TcpStream::connect(srv.addr).await.unwrap();
    src.write_all(format!("PUT /raw HTTP/1.1\r\n{AUTH}Content-Type: text/html\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(read_n(&mut src, OK.len()).await, OK);
    let page = b"<html><script>alert(1)</script></html>".repeat(2_000); // ~78 KB, no 0xFF
    src.write_all(&page).await.unwrap();
    for _ in 0..200 {
        if srv.mounts.stats("/raw").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        srv.mounts.stats("/raw").unwrap().content_type.as_deref(),
        Some("application/octet-stream")
    );
    let mut l = TcpStream::connect(srv.addr).await.unwrap();
    l.write_all(b"GET /raw HTTP/1.1\r\n\r\n").await.unwrap();
    let mut head = Vec::new();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut b = [0u8; 1];
        l.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    let head = String::from_utf8(head).unwrap();
    assert!(
        head.contains("Content-Type: application/octet-stream\r\n"),
        "{head}"
    );
    assert!(
        head.contains("X-Content-Type-Options: nosniff\r\n"),
        "{head}"
    );
}
