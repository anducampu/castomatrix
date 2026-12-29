//! The SSE metadata push channel `/<mount>/metadata` over real sockets.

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

struct Srv {
    /// `listeners`.
    public: SocketAddr,
    /// `sources` only.
    ingest: SocketAddr,
    mounts: Arc<Mounts>,
    stop: Option<oneshot::Sender<()>>,
}

async fn start() -> Srv {
    start_with("", "").await
}

/// `limits` goes into `[limits]`, `mounts` after the `/live` mount.
async fn start_with(limits: &str, mounts: &str) -> Srv {
    let cfg = Config::parse(&format!(
        r#"
[limits]
{limits}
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
{mounts}
"#
    ))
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
        stop: Some(tx),
    }
}

fn update(srv: &Srv, song: &str) -> u64 {
    srv.mounts
        .update_metadata("/live", Metadata::from_song(song))
        .unwrap()
}

/// An open event stream: the response head is read, events come with [`Stream::next`].
struct Stream {
    s: TcpStream,
    buf: String,
}

async fn open(addr: SocketAddr, extra: &str) -> (String, Stream) {
    open_from(addr, "127.0.0.1", "/live", extra).await
}

/// Opens `mount`'s stream from the loopback address `from`.
async fn open_from(addr: SocketAddr, from: &str, mount: &str, extra: &str) -> (String, Stream) {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind(format!("{from}:0").parse().unwrap()).unwrap();
    let mut s = sock.connect(addr).await.unwrap();
    s.write_all(format!("GET {mount}/metadata HTTP/1.1\r\nHost: x\r\n{extra}\r\n").as_bytes())
        .await
        .unwrap();
    let mut st = Stream {
        s,
        buf: String::new(),
    };
    let head = st.until("\r\n\r\n").await;
    (head, st)
}

impl Stream {
    /// Text up to and including `delim`.
    async fn until(&mut self, delim: &str) -> String {
        loop {
            if let Some(i) = self.buf.find(delim) {
                let rest = self.buf.split_off(i + delim.len());
                return std::mem::replace(&mut self.buf, rest);
            }
            let mut b = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), self.s.read(&mut b))
                .await
                .expect("data within 5 s")
                .unwrap();
            assert!(n > 0, "stream closed; have {:?}", self.buf);
            self.buf.push_str(std::str::from_utf8(&b[..n]).unwrap());
        }
    }

    /// The next event: its `id` and parsed `data`.
    async fn next(&mut self) -> (u64, Value) {
        let ev = self.until("\n\n").await;
        let mut id = None;
        let mut data = None;
        for line in ev.lines() {
            if let Some(v) = line.strip_prefix("id: ") {
                id = Some(v.parse().unwrap());
            } else if let Some(v) = line.strip_prefix("data: ") {
                data = Some(serde_json::from_str(v).unwrap());
            } else if let Some(v) = line.strip_prefix("retry: ") {
                // With the first event only: 2 to 5 s.
                assert!((2000..5000).contains(&v.parse::<u32>().unwrap()), "{v}");
            } else {
                assert!(line.is_empty(), "unexpected line {line:?} in {ev:?}");
            }
        }
        (id.expect("id"), data.expect("data"))
    }

    async fn ids(&mut self, n: usize) -> Vec<u64> {
        let mut v = Vec::new();
        for _ in 0..n {
            v.push(self.next().await.0);
        }
        v
    }

    /// Nothing more arrives within `d`.
    async fn quiet(&mut self, d: Duration) {
        let mut b = [0u8; 64];
        let r = tokio::time::timeout(d, self.s.read(&mut b)).await;
        assert!(r.is_err(), "unexpected data: {r:?} {:?}", self.buf);
    }
}

#[tokio::test]
async fn current_event_on_connect_then_live_updates() {
    let srv = start().await;
    update(&srv, "Artist - First");
    update(&srv, "Artist - Second");
    let (head, mut st) = open(srv.public, "").await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    for h in [
        "Content-Type: text/event-stream; charset=utf-8",
        "Cache-Control: no-cache, no-transform",
        "X-Accel-Buffering: no",
    ] {
        assert!(head.contains(&format!("\r\n{h}\r\n")), "{h}: {head}");
    }
    assert!(!head.contains("Content-Length"), "{head}");

    // Only the current event, not the whole history.
    let (id, data) = st.next().await;
    assert_eq!(id, 2);
    assert_eq!(data["v"], 1);
    assert_eq!(data["mount"], "/live");
    assert_eq!(data["seq"], 2);
    assert_eq!(data["stream_title"], "Artist - Second");
    assert_eq!(data["origin"], "updinfo");

    for i in 3..=7 {
        update(&srv, &format!("Song {i}"));
    }
    assert_eq!(st.ids(5).await, [3, 4, 5, 6, 7]);
    let (_, data) = {
        update(&srv, "Ștefan - Crăciun fericit");
        st.next().await
    };
    assert_eq!(data["artist"], "Ștefan");
}

#[tokio::test]
async fn no_title_yet_sends_nothing_until_the_first() {
    let srv = start().await;
    let (_, mut st) = open(srv.public, "").await;
    st.quiet(Duration::from_millis(200)).await;
    update(&srv, "First");
    assert_eq!(st.next().await.0, 1);
}

#[tokio::test]
async fn last_event_id_replays_what_was_missed() {
    let srv = start().await;
    for i in 1..=5 {
        update(&srv, &format!("Song {i}"));
    }
    let (_, mut st) = open(srv.public, "Last-Event-ID: 2\r\n").await;
    assert_eq!(st.ids(3).await, [3, 4, 5]);
    update(&srv, "Song 6");
    assert_eq!(st.next().await.0, 6);

    // Up to date: nothing to replay.
    let (_, mut st) = open(srv.public, "Last-Event-ID: 6\r\n").await;
    st.quiet(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn too_old_or_future_ids_get_what_history_holds() {
    let srv = start().await;
    for i in 1..=60 {
        update(&srv, &format!("Song {i}"));
    }
    // Fell behind: 4..=10 are gone; the client sees the jump.
    let (_, mut st) = open(srv.public, "Last-Event-ID: 3\r\n").await;
    assert_eq!(st.ids(50).await, (11..=60).collect::<Vec<_>>());
    // From before a restart: everything kept.
    let (_, mut st) = open(srv.public, "Last-Event-ID: 5000\r\n").await;
    assert_eq!(st.next().await.0, 11);
    // Garbage counts as absent: the current event.
    let (_, mut st) = open(srv.public, "Last-Event-ID: nope\r\n").await;
    assert_eq!(st.next().await.0, 60);
}

#[tokio::test]
async fn head_and_routing() {
    let srv = start().await;
    update(&srv, "x");
    let mut s = TcpStream::connect(srv.public).await.unwrap();
    s.write_all(b"HEAD /live/metadata HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.starts_with("HTTP/1.0 200 OK\r\n"), "{out}");
    assert!(out.ends_with("\r\n\r\n"), "HEAD has no body: {out}");

    for (addr, path) in [
        (srv.ingest, "/live/metadata"),
        (srv.public, "/nope/metadata"),
    ] {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 404 "), "{path}: {out}");
    }
}

#[tokio::test]
async fn many_clients_each_get_every_event() {
    let srv = start().await;
    let mut streams = Vec::new();
    for _ in 0..20 {
        streams.push(open(srv.public, "").await.1);
    }
    for i in 1..=10 {
        update(&srv, &format!("Song {i}"));
    }
    for st in &mut streams {
        assert_eq!(st.ids(10).await, (1..=10).collect::<Vec<_>>());
    }
}

#[tokio::test]
async fn shutdown_closes_the_stream() {
    let mut srv = start().await;
    let (_, mut st) = open(srv.public, "").await;
    drop(srv.stop.take());
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), st.s.read_to_end(&mut rest))
        .await
        .expect("closed within 5 s")
        .ok();
}

fn status(head: &str) -> &str {
    head.split(' ').nth(1).unwrap_or("")
}

#[tokio::test]
async fn one_ip_holds_at_most_max_push_per_ip_streams() {
    let srv = start_with("max_push_per_ip = 2", "").await;
    let (h1, a) = open_from(srv.public, "127.0.0.1", "/live", "").await;
    let (h2, _b) = open_from(srv.public, "127.0.0.1", "/live", "").await;
    assert_eq!((status(&h1), status(&h2)), ("200", "200"));
    let (h3, _) = open_from(srv.public, "127.0.0.1", "/live", "").await;
    assert!(
        h3.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{h3}"
    );
    assert!(h3.contains("\r\nRetry-After: 30\r\n"), "{h3}");
    // Another address is not affected.
    let (h4, _d) = open_from(srv.public, "127.0.0.2", "/live", "").await;
    assert_eq!(status(&h4), "200");
    // Closing one frees its place (the server notices the hang-up right away).
    drop(a);
    let mut ok = false;
    for _ in 0..100 {
        let (h, st) = open_from(srv.public, "127.0.0.1", "/live", "").await;
        if status(&h) == "200" {
            ok = true;
            drop(st);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ok, "the closed stream's place came back");
}

#[tokio::test]
async fn zero_turns_the_per_ip_limit_off() {
    let srv = start_with("max_push_per_ip = 0", "").await;
    let mut keep = Vec::new();
    for _ in 0..40 {
        let (h, st) = open_from(srv.public, "127.0.0.1", "/live", "").await;
        assert_eq!(status(&h), "200");
        keep.push(st);
    }
}

#[tokio::test]
async fn mount_and_global_listener_limits_apply() {
    let srv = start_with(
        "max_listeners = 3\nmax_connections = 100\nmax_push_per_ip = 0",
        "max_listeners = 2\n[[mount]]\npath = \"/b\"",
    )
    .await;
    let mut keep = Vec::new();
    for _ in 0..2 {
        let (h, st) = open_from(srv.public, "127.0.0.1", "/live", "").await;
        assert_eq!(status(&h), "200");
        keep.push(st);
    }
    // /live allows 2.
    let (h, _) = open_from(srv.public, "127.0.0.1", "/live", "").await;
    assert_eq!(status(&h), "503", "per mount: {h}");
    // /b has room, the server has one place left in limits.max_listeners.
    let (h, st) = open_from(srv.public, "127.0.0.1", "/b", "").await;
    assert_eq!(status(&h), "200");
    keep.push(st);
    let (h, _) = open_from(srv.public, "127.0.0.1", "/b", "").await;
    assert_eq!(status(&h), "503", "global: {h}");
}
