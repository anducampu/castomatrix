//! Listeners on several shards at once: each shard hears of a source
//! change, a fallback and a removed mount through its own relay, and all must act the same.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, ReloadRequest, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

/// Three shards whatever the test run asks for, and two listeners for each.
const CONFIG: &str = r#"
[server]
workers = 3

[[listen]]
address = "127.0.0.1:0"

[defaults.mount]
burst = "0s"

[[mount]]
path = "/autodj"
source_password_env = "PW"
"#;
const LIVE: &str = r#"
[[mount]]
path = "/live"
source_password_env = "PW"
fallback = "/autodj"
takeover = true
"#;
const LISTENERS: usize = 6;

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    reload: mpsc::Sender<ReloadRequest>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<()>,
}

async fn start() -> Srv {
    let cfg = Config::parse(&format!("{CONFIG}{LIVE}")).unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let mounts = server.mounts();
    let (stop, stopped) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    let server = tokio::spawn(server.run_with_reload(
        async move {
            let _ = stopped.await;
        },
        reloads,
    ));
    Srv {
        addr,
        mounts,
        reload,
        stop,
        server,
    }
}

/// MPEG-1 Layer III 128 kbps 44.1 kHz frame number `i`, filled with `fill`.
fn mp3_frame(i: usize, fill: u8) -> Vec<u8> {
    let pad = i % 3 == 1;
    let mut f = vec![0xFF, 0xFB, 0x90 | if pad { 2 } else { 0 }, 0x00];
    f.resize(if pad { 418 } else { 417 }, fill);
    f
}

/// A live source on `mount`: sends `unit(i)` two at a time every 20 ms
/// until aborted (dropping the connection, like an encoder that stops).
async fn source(
    srv: &Srv,
    mount: &str,
    unit: impl Fn(usize) -> Vec<u8> + Send + 'static,
) -> JoinHandle<()> {
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"HTTP/1.0 200 OK\r\n\r\n");
    let task = tokio::spawn(async move {
        for i in (0..100_000).step_by(2) {
            let mut b = unit(i);
            b.extend(unit(i + 1));
            if s.write_all(&b).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    wait_until(&srv.mounts, mount, |st| st.content_type.is_some()).await;
    task
}

async fn mp3_source(srv: &Srv, mount: &str, fill: u8) -> JoinHandle<()> {
    source(srv, mount, move |i| mp3_frame(i, fill)).await
}

async fn wait_until(mounts: &Mounts, mount: &str, cond: impl Fn(&cmx_server::MountStats) -> bool) {
    for _ in 0..500 {
        if cond(&mounts.stats(mount).unwrap()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "condition not reached on {mount}: {:?}",
        mounts.stats(mount)
    );
}

/// A listener on `mount`; returns its response head and the connection.
async fn listen(addr: SocketAddr, mount: &str, icy: bool) -> (String, TcpStream) {
    let mut l = TcpStream::connect(addr).await.unwrap();
    let extra = if icy { "Icy-MetaData: 1\r\n" } else { "" };
    l.write_all(format!("GET {mount} HTTP/1.1\r\n{extra}\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        l.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    (String::from_utf8(head).unwrap(), l)
}

/// Reads more into `got` until `done(got)` holds; panics after 5 s or on close.
async fn read_until(l: &mut TcpStream, got: &mut Vec<u8>, done: impl Fn(&[u8]) -> bool) {
    let mut buf = vec![0u8; 64 * 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done(got) {
            let n = l.read(&mut buf).await.unwrap();
            assert!(n > 0, "listener closed early after {} bytes", got.len());
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("timed out");
}

/// Walks `bytes` as back-to-back MP3 frames and returns each frame's fill byte; panics on a
/// lost sync (a switch that cut a frame, or stray bytes).
fn mp3_fills(bytes: &[u8]) -> Vec<u8> {
    let mut fills = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        assert_eq!(&bytes[at..at + 2], &[0xFF, 0xFB], "lost sync at byte {at}");
        let len = if bytes[at + 2] & 2 != 0 { 418 } else { 417 };
        if at + len > bytes.len() {
            break;
        }
        fills.push(bytes[at + 4]);
        at += len;
    }
    fills
}

/// The distinct runs of fill bytes, in order: `[AA, BB, AA]` for A, then B, then A again.
fn runs(fills: &[u8]) -> Vec<u8> {
    let mut r: Vec<u8> = Vec::new();
    for &f in fills {
        if r.last() != Some(&f) {
            r.push(f);
        }
    }
    r
}

/// The last `n` frames all carry `fill`.
fn ends_with_fill(fill: u8, n: usize) -> impl Fn(&[u8]) -> bool {
    move |b| {
        let f = mp3_fills(b);
        f.len() >= n && f.iter().rev().take(n).all(|&x| x == fill)
    }
}

/// True if the server closes `l` within 5 s.
async fn closed(l: &mut TcpStream) -> bool {
    let mut sink = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), l.read_to_end(&mut sink))
        .await
        .is_ok()
}

#[tokio::test]
async fn every_shard_follows_a_takeover_a_fallback_and_a_removed_mount() {
    let srv = start().await;
    let autodj = mp3_source(&srv, "/autodj", 0xDD).await;
    let first = mp3_source(&srv, "/live", 0xAA).await;
    let mut listeners = Vec::new();
    for _ in 0..LISTENERS {
        let (head, l) = listen(srv.addr, "/live", false).await;
        assert!(head.contains("200 OK"), "{head}");
        listeners.push((l, Vec::new()));
    }
    for (l, got) in &mut listeners {
        read_until(l, got, ends_with_fill(0xAA, 4)).await;
    }

    let second = mp3_source(&srv, "/live", 0xBB).await;
    for (l, got) in &mut listeners {
        read_until(l, got, ends_with_fill(0xBB, 4)).await;
    }

    second.abort();
    for (l, got) in &mut listeners {
        read_until(l, got, ends_with_fill(0xDD, 4)).await;
        assert_eq!(runs(&mp3_fills(got)), [0xAA, 0xBB, 0xDD]);
    }
    assert_eq!(srv.mounts.stats("/live").unwrap().listeners, LISTENERS);

    // The mount they asked for is removed: closed, though they hear another one.
    let (reply, answer) = oneshot::channel();
    let config = Config::parse(CONFIG).unwrap();
    srv.reload
        .send(ReloadRequest { config, reply })
        .await
        .unwrap();
    answer.await.unwrap().unwrap();
    for (l, _) in &mut listeners {
        assert!(closed(l).await, "closed when its mount is removed");
    }

    // Shutdown, with listeners on every shard again.
    let mut listeners = Vec::new();
    for _ in 0..LISTENERS {
        listeners.push(listen(srv.addr, "/autodj", false).await.1);
    }
    srv.stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), srv.server)
        .await
        .expect("the server stops with listeners connected")
        .unwrap();
    for l in &mut listeners {
        assert!(closed(l).await, "closed at shutdown");
    }
    first.abort();
    autodj.abort();
}
