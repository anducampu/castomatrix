//! Listener delivery over real sockets: headers, burst, clean MP3 framing,
//! HEAD, not-live, listener limits, many listeners, source leaving.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cmx_codec::mp3::Mp3Splitter;
use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
const FRAME: Duration = Duration::from_nanos(26_122_448);

fn config(extra_limits: &str, extra_mount: &str) -> String {
    format!(
        r#"
[server]
name = "Test Station"
[limits]
{extra_limits}
[[listen]]
address = "127.0.0.1:0"
[[listen]]
address = "127.0.0.2:0"
roles = ["metrics"]
[[mount]]
path = "/live"
source_password_env = "PW"
icy_genre = "Jazz"
{extra_mount}
"#
    )
}

struct Srv {
    addr: SocketAddr,
    /// The `metrics` listener.
    metrics: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
}

async fn start(cfg: &str) -> Srv {
    let cfg = Config::parse(cfg).unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (addr, metrics) = (tcp(0), tcp(1));
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        addr,
        metrics,
        mounts,
        _stop: tx,
    }
}

fn mp3_frame(i: usize) -> Vec<u8> {
    let pad = i % 3 == 1;
    let mut f = vec![0xFF, 0xFB, 0x90 | if pad { 2 } else { 0 }, 0x00];
    f.resize(if pad { 418 } else { 417 }, (i % 251) as u8);
    f
}

/// A source that first sends `preload` frames at once, then two frames every ~52 ms until
/// the returned sender is dropped or fired.
async fn source(addr: SocketAddr, preload: usize) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}Content-Type: audio/mpeg\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"HTTP/1.0 200 OK\r\n\r\n");
    let pre: Vec<u8> = (0..preload).flat_map(mp3_frame).collect();
    s.write_all(&pre).await.unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut i = preload;
        let mut tick = tokio::time::interval(FRAME * 2);
        loop {
            tokio::select! {
                _ = &mut rx => break,
                _ = tick.tick() => {
                    let mut two = mp3_frame(i);
                    two.extend(mp3_frame(i + 1));
                    i += 2;
                    if s.write_all(&two).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (tx, task)
}

async fn wait_live(mounts: &Mounts, frames: u32) {
    for _ in 0..300 {
        let st = mounts.stats("/live").unwrap();
        if st.source_connected && st.ring.media_time >= FRAME * frames {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("source not live: {:?}", mounts.stats("/live"));
}

/// Sends a request and returns the response head (up to the blank line) and the stream.
async fn request(addr: SocketAddr, req: &str) -> (String, Vec<u8>, TcpStream) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(buf[..end + 4].to_vec()).unwrap();
            let rest = buf[end + 4..].to_vec();
            return (head, rest, s);
        }
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout_at(deadline.into(), s.read(&mut chunk))
            .await
            .expect("no response head")
            .unwrap();
        assert!(
            n > 0,
            "closed before head: {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Reads body bytes until `n` are collected.
async fn body(mut first: Vec<u8>, s: &mut TcpStream, n: usize) -> Vec<u8> {
    while first.len() < n {
        let mut chunk = vec![0u8; 16 * 1024];
        let k = tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk))
            .await
            .expect("body stalled")
            .unwrap();
        assert!(k > 0, "closed after {} bytes", first.len());
        first.extend_from_slice(&chunk[..k]);
    }
    first
}

/// Asserts the bytes are back-to-back MP3 frames from the first byte.
fn assert_clean_mp3(bytes: &[u8]) -> usize {
    assert_eq!(&bytes[..2], &[0xFF, 0xFB], "must start on a frame boundary");
    let mut s = Mp3Splitter::new();
    let mut frames = Vec::new();
    s.feed(bytes, &mut frames);
    assert_eq!(s.dropped().junk, 0, "junk in listener stream");
    assert!(!frames.is_empty());
    frames.len()
}

#[tokio::test]
async fn listener_gets_observed_headers_and_clean_mp3() {
    let srv = start(&config("", "")).await;
    let (_stop, _src) = source(srv.addr, 10).await;
    wait_live(&srv.mounts, 10).await;
    let (head, rest, mut s) = request(srv.addr, "GET /live HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    for line in [
        "Connection: close\r\n",
        "Content-Type: audio/mpeg\r\n",
        "Cache-Control: no-cache, no-store\r\n",
        "Expires: Mon, 26 Jul 1997 05:00:00 GMT\r\n",
        "Pragma: no-cache\r\n",
        // icy-br detected from the MP3 frame headers (the test source sends none).
        // The observed icy-* block, then Castomatrix's own timing headers (spec "Timing").
        "icy-genre:Jazz\r\nicy-name:Test Station\r\nicy-pub:0\r\nicy-br:128\r\nicy-metadata:1\r\nCastomatrix-Start-Time: ",
    ] {
        assert!(head.contains(line), "missing {line:?} in\n{head}");
    }
    assert!(head.contains("\r\nDate: ") && head.contains(" GMT\r\n"));
    assert!(
        !head.contains("icy-metaint"),
        "no ICY unless the listener asks for it"
    );
    let data = body(rest, &mut s, 40_000).await;
    assert!(assert_clean_mp3(&data) >= 90);
}

#[tokio::test]
async fn http10_request_gets_http10_status() {
    let srv = start(&config("", "")).await;
    let (_stop, _src) = source(srv.addr, 4).await;
    wait_live(&srv.mounts, 4).await;
    let (head, _, _) = request(srv.addr, "GET /live HTTP/1.0\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.0 200 OK\r\n"), "{head}");
}

#[tokio::test]
async fn burst_arrives_at_once() {
    let srv = start(&config("", "burst = \"2s\"")).await;
    let (_stop, _src) = source(srv.addr, 150).await; // ~3.9 s preloaded
    wait_live(&srv.mounts, 150).await;
    let started = Instant::now();
    let (_, rest, mut s) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    // 2 s at 128 kbps ≈ 32 KB, in the first few hundred milliseconds.
    let data = body(rest, &mut s, 30_000).await;
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "{:?}",
        started.elapsed()
    );
    let frames = assert_clean_mp3(&data);
    assert!(frames >= 70, "{frames} frames");
}

#[tokio::test]
async fn head_gets_headers_only() {
    let srv = start(&config("", "")).await;
    let (_stop, _src) = source(srv.addr, 4).await;
    wait_live(&srv.mounts, 4).await;
    let (head, rest, mut s) = request(srv.addr, "HEAD /live HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("icy-name:"));
    let mut tail = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty() && tail.is_empty(), "HEAD must have no body");
}

#[tokio::test]
async fn mount_without_source_is_not_found() {
    let srv = start(&config("", "")).await;
    let (head, _, _) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");
}

#[tokio::test]
async fn listener_limit_gives_503() {
    let srv = start(&config("", "max_listeners = 2")).await;
    let (_stop, _src) = source(srv.addr, 4).await;
    wait_live(&srv.mounts, 4).await;
    let (h1, _, _c1) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    let (h2, _, _c2) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(h1.starts_with("HTTP/1.1 200") && h2.starts_with("HTTP/1.1 200"));
    let (h3, _, _) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(
        h3.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{h3}"
    );
    assert!(h3.contains("Retry-After: 30\r\n"));
    assert_eq!(srv.mounts.stats("/live").unwrap().listeners, 2);
    drop(_c1);
    for _ in 0..100 {
        if srv.mounts.stats("/live").unwrap().listeners == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (h4, _, _) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(h4.starts_with("HTTP/1.1 200"), "slot freed: {h4}");
}

#[tokio::test]
async fn many_listeners_all_get_clean_streams() {
    let srv = start(&config("", "")).await;
    let (_stop, _src) = source(srv.addr, 40).await;
    wait_live(&srv.mounts, 40).await;
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let addr = srv.addr;
        tasks.push(tokio::spawn(async move {
            let (head, rest, mut s) = request(addr, "GET /live HTTP/1.1\r\n\r\n").await;
            assert!(head.starts_with("HTTP/1.1 200"));
            let data = body(rest, &mut s, 20_000).await;
            assert_clean_mp3(&data)
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap() > 40);
    }
}

#[tokio::test]
async fn listeners_are_closed_when_the_source_leaves() {
    let srv = start(&config("", "")).await;
    let (stop, src) = source(srv.addr, 10).await;
    wait_live(&srv.mounts, 10).await;
    let (_, rest, mut s) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    let _ = body(rest, &mut s, 1000).await;
    let _ = stop.send(());
    src.await.unwrap(); // source task ends, dropping its connection
    let mut sink = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut sink))
        .await
        .expect("listener not closed after the source left")
        .unwrap();
    for _ in 0..100 {
        if srv.mounts.stats("/live").unwrap().listeners == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("listener count not released");
}

/// A source sending `frames_per_tick` frames every 52 ms (8 → about 8× real time).
async fn fast_source(
    addr: SocketAddr,
    frames_per_tick: usize,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut i = 0;
        let mut tick = tokio::time::interval(FRAME * 2);
        loop {
            tokio::select! {
                _ = &mut rx => break,
                _ = tick.tick() => {
                    let batch: Vec<u8> = (i..i + frames_per_tick).flat_map(mp3_frame).collect();
                    i += frames_per_tick;
                    if s.write_all(&batch).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (tx, task)
}

/// The point of bounded socket buffers: a listener that can't keep up is
/// skipped forward and then disconnected, while a healthy listener on the same mount keeps
/// getting clean audio. Without them the kernel would quietly queue megabytes per listener.
#[tokio::test]
async fn slow_listener_is_dropped_while_a_fast_one_keeps_playing() {
    let srv = start(&config(
        "",
        "buffer = \"1s\"\nburst = \"0s\"\nmax_lag_skips = 1\nsend_buffer = \"4KiB\"\nnotsent_lowat = \"4KiB\"",
    ))
    .await;
    let (_stop, _src) = fast_source(srv.addr, 16).await; // ~128 KB/s
    wait_live(&srv.mounts, 16).await;

    // Slow listener: a tiny receive window, reading 2 KB every 100 ms (~20 KB/s).
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let mut slow = sock.connect(srv.addr).await.unwrap();
    slow.write_all(b"GET /live HTTP/1.1\r\n\r\n").await.unwrap();
    let slow_task = tokio::spawn(async move {
        let started = Instant::now();
        let mut buf = [0u8; 2048];
        loop {
            match slow.read(&mut buf).await {
                Ok(0) | Err(_) => return started.elapsed(),
                Ok(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    });

    // Fast listener on the same mount: reads everything as it comes.
    let (head, rest, mut fast) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200"));
    let fast_task = tokio::spawn(async move {
        let mut got = rest;
        let until = Instant::now() + Duration::from_secs(4);
        let mut buf = vec![0u8; 64 * 1024];
        while Instant::now() < until {
            let n = tokio::time::timeout(Duration::from_secs(2), fast.read(&mut buf))
                .await
                .expect("fast listener stalled")
                .unwrap();
            assert!(n > 0, "fast listener was disconnected");
            got.extend_from_slice(&buf[..n]);
        }
        got
    });

    let slow_lasted = tokio::time::timeout(Duration::from_secs(20), slow_task)
        .await
        .expect("slow listener was never disconnected")
        .unwrap();
    // Well under the 15 s write-stall timer: it was the lag-skip policy that dropped it.
    assert!(slow_lasted < Duration::from_secs(10), "{slow_lasted:?}");
    let fast_bytes = fast_task.await.unwrap();
    assert!(
        fast_bytes.len() > 200_000,
        "fast listener got {} bytes",
        fast_bytes.len()
    );
    assert_clean_mp3(&fast_bytes);

    // /metrics counted the skip and the bytes sent.
    let (_, rest, mut m) = request(srv.metrics, "GET /metrics HTTP/1.1\r\n\r\n").await;
    let mut text = String::from_utf8(rest).unwrap();
    m.read_to_string(&mut text).await.unwrap();
    let value = |name: &str| -> u64 {
        let line = text
            .lines()
            .find(|l| l.starts_with(&format!("{name}{{mount=\"/live\"}} ")))
            .unwrap();
        line.rsplit(' ').next().unwrap().parse().unwrap()
    };
    assert!(value("castomatrix_slow_client_skips_total") >= 1, "{text}");
    assert!(
        value("castomatrix_egress_bytes_total") >= fast_bytes.len() as u64,
        "{text}"
    );
}

/// What a source sends last still reaches its listeners, however soon it closes afterwards.
#[tokio::test]
async fn the_end_of_a_stream_is_not_lost() {
    let srv = start(&config("", "burst = \"0s\"")).await;
    let mut src = TcpStream::connect(srv.addr).await.unwrap();
    src.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let first: Vec<u8> = (0..20).flat_map(mp3_frame).collect();
    src.write_all(&first).await.unwrap();
    wait_live(&srv.mounts, 10).await;
    let (_, mut got, mut l) = request(srv.addr, "GET /live HTTP/1.1\r\n\r\n").await;
    let rest: Vec<u8> = (20..250).flat_map(mp3_frame).collect();
    src.write_all(&rest).await.unwrap();
    drop(src);
    tokio::time::timeout(Duration::from_secs(10), l.read_to_end(&mut got))
        .await
        .expect("closed when the source is gone")
        .unwrap();
    assert!(
        got.len() >= rest.len() - 2 * 418,
        "{} of {}",
        got.len(),
        rest.len()
    );
}

/// A refused source that is already sending must still see why.
#[tokio::test]
async fn an_early_refusal_is_not_lost_to_a_reset() {
    let srv = start(&config("", "")).await;
    for _ in 0..4 {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        let bad = "Authorization: Basic c291cmNlOndyb25n\r\n";
        s.write_all(format!("PUT /live HTTP/1.1\r\n{bad}\r\n").as_bytes())
            .await
            .unwrap();
        // Still sending while the answer is on its way.
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            s.write_all(&[0xAA; 10_000])
                .await
                .expect("connection reset");
        }
        let mut out = Vec::new();
        let end = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        assert!(matches!(end, Ok(Ok(_))), "{end:?}");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains(" 401 ") || text.contains(" 429 "), "{text}");
    }
}
