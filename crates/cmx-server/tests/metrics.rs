//! `/metrics` over real sockets: Prometheus text format, only on `metrics`
//! listeners, and counters that follow what happens.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_meta::Metadata;
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// `source:wrong-password-here`
const BAD: &str = "Authorization: Basic c291cmNlOndyb25nLXBhc3N3b3JkLWhlcmU=\r\n";

struct Srv {
    public: SocketAddr,
    metrics: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
}

async fn start() -> Srv {
    let cfg = Config::parse(
        r#"
[limits]
auth_max_failures = 2
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
[[listen]]
address = "127.0.0.2:0"
roles = ["metrics"]
[[mount]]
path = "/live"
source_password_env = "PW"
[[mount]]
path = "/idle"
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (public, metrics) = (tcp(0), tcp(1));
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        public,
        metrics,
        mounts,
        _stop: tx,
    }
}

async fn exchange(addr: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out)).await;
    out
}

async fn scrape(srv: &Srv) -> String {
    let r = exchange(srv.metrics, "GET /metrics HTTP/1.1\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
    assert!(
        r.contains("\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n"),
        "{r}"
    );
    r.split_once("\r\n\r\n").unwrap().1.to_owned()
}

fn value(text: &str, series: &str) -> f64 {
    let line = text
        .lines()
        .find(|l| l.starts_with(series) && l[series.len()..].starts_with(' '))
        .unwrap_or_else(|| panic!("{series} missing:\n{text}"));
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

/// Every line is a comment or `name{labels} value`, every series has HELP and TYPE first.
fn check_format(text: &str) {
    let mut typed = std::collections::HashSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut it = rest.split(' ');
            typed.insert(it.next().unwrap().to_owned());
            assert!(
                ["gauge", "counter", "histogram"].contains(&it.next().unwrap()),
                "{line}"
            );
            continue;
        }
        if line.starts_with("# HELP ") {
            continue;
        }
        let (series, v) = line.rsplit_once(' ').unwrap();
        assert!(v.parse::<f64>().is_ok(), "{line}");
        let name = series.split('{').next().unwrap();
        assert!(
            name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "{line}"
        );
        let base = ["_bucket", "_sum", "_count"]
            .iter()
            .find_map(|s| name.strip_suffix(s))
            .filter(|b| typed.contains(*b))
            .unwrap_or(name);
        assert!(typed.contains(base), "no TYPE before {line}");
        if let Some(labels) = series.strip_prefix(name)
            && !labels.is_empty()
        {
            assert!(labels.starts_with('{') && labels.ends_with('}'), "{line}");
        }
    }
}

#[tokio::test]
async fn counters_follow_what_happens() {
    let srv = start().await;
    let before = scrape(&srv).await;
    check_format(&before);
    assert_eq!(
        value(&before, "castomatrix_source_connected{mount=\"/live\"}"),
        0.0
    );
    assert_eq!(
        value(
            &before,
            concat!(
                "castomatrix_build_info{version=\"",
                env!("CARGO_PKG_VERSION"),
                "\"}"
            )
        ),
        1.0
    );
    assert!(value(&before, "castomatrix_start_time_seconds") > 1.7e9);

    // A wrong source login, twice: that locks the address out.
    for _ in 0..2 {
        exchange(srv.public, &format!("PUT /live HTTP/1.1\r\n{BAD}\r\n")).await;
    }
    // The real source, from another address (this one is locked out).
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.3:0".parse().unwrap()).unwrap();
    let mut src = sock.connect(srv.public).await.unwrap();
    src.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    src.read_exact(&mut ok).await.unwrap();
    let mut frames = Vec::new();
    for _ in 0..200 {
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.resize(417, 0x55);
        frames.extend(f);
    }
    src.write_all(&frames).await.unwrap();
    for _ in 0..200 {
        if srv.mounts.stats("/live").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    srv.mounts
        .update_metadata("/live", Metadata::from_song("A - B"))
        .unwrap();
    srv.mounts
        .update_metadata("/live", Metadata::from_song("C - D"))
        .unwrap();

    // A listener that reads some audio, and an SSE client.
    let mut l = TcpStream::connect(srv.public).await.unwrap();
    l.write_all(b"GET /live HTTP/1.1\r\n\r\n").await.unwrap();
    let mut got = vec![0u8; 20_000];
    l.read_exact(&mut got).await.unwrap();
    let mut sse = TcpStream::connect(srv.public).await.unwrap();
    sse.write_all(b"GET /live/metadata HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut b = [0u8; 64];
    let _ = sse.read(&mut b).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let now = scrape(&srv).await;
    check_format(&now);
    let v = |s: &str| value(&now, s);
    assert_eq!(v("castomatrix_source_connected{mount=\"/live\"}"), 1.0);
    assert_eq!(v("castomatrix_source_connected{mount=\"/idle\"}"), 0.0);
    assert_eq!(v("castomatrix_listeners{mount=\"/live\"}"), 1.0);
    assert_eq!(v("castomatrix_push_clients{mount=\"/live\"}"), 1.0);
    assert!(v("castomatrix_egress_bytes_total{mount=\"/live\"}") >= 20_000.0);
    assert!(v("castomatrix_ring_buffered_seconds{mount=\"/live\"}") > 1.0);
    assert_eq!(
        v("castomatrix_metadata_updates_total{mount=\"/live\",origin=\"updinfo\"}"),
        2.0
    );
    assert_eq!(
        v("castomatrix_metadata_updates_total{mount=\"/live\",origin=\"api\"}"),
        0.0
    );
    assert_eq!(v("castomatrix_auth_failures_total{kind=\"source\"}"), 2.0);
    assert_eq!(v("castomatrix_auth_failures_total{kind=\"admin\"}"), 0.0);
    assert_eq!(v("castomatrix_lockouts_total"), 1.0);
    // The listener was sampled once on its first write, with its burst behind it.
    assert_eq!(
        v("castomatrix_distance_from_live_seconds_count{mount=\"/live\"}"),
        1.0
    );
    assert_eq!(
        v("castomatrix_distance_from_live_seconds_bucket{mount=\"/live\",le=\"+Inf\"}"),
        1.0
    );
    let first = v("castomatrix_distance_from_live_seconds_sum{mount=\"/live\"}");
    assert!(first > 0.5, "the first batch carries the burst: {first}");
    // Listener, SSE client, source, and the scrape itself.
    assert!(v("castomatrix_connections") >= 4.0, "{now}");
}

#[tokio::test]
async fn only_on_metrics_listeners() {
    let srv = start().await;
    let r = exchange(srv.public, "GET /metrics HTTP/1.1\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 404 "), "{r}");
    let r = exchange(srv.metrics, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 404 "), "{r}");
    let r = exchange(
        srv.metrics,
        "POST /metrics HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 405 "), "{r}");
}
