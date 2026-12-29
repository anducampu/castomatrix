//! `/status-json.xsl` over real sockets, checked against the shapes observed from
//! Icecast 2.4.4 (`tests/fixtures/observed/icecast-2.4.4/status-json-*.json`): the same keys
//! in the same order, `source` absent / an object / an array, valid UTF-8.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_ogg::page::{FLAG_BOS, build_page, lacing_for};
use cmx_server::{Mounts, Server};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/observed/icecast-2.4.4/"
);

const CONFIG: &str = r#"
[server]
name = "Test Station"
admin_contact = "radio@example.com"
location = "Iași"

[[listen]]
address = "127.0.0.1:0"

[defaults.mount]
burst = "0s"

[[mount]]
path = "/live"
source_password_env = "PW"
icy_url = "https://radio.example.com"

[[mount]]
path = "/opus"
source_password_env = "PW"

[[mount]]
path = "/off"
"#;

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
}

async fn start(config: &str) -> Srv {
    let cfg = Config::parse(config).unwrap();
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
    Srv {
        addr,
        mounts,
        _stop: tx,
    }
}

fn mp3_frame(i: usize) -> Vec<u8> {
    let pad = i % 3 == 1;
    let mut f = vec![0xFF, 0xFB, 0x90 | if pad { 2 } else { 0 }, 0x00];
    f.resize(if pad { 418 } else { 417 }, 0x55);
    f
}

fn opus_page(i: usize) -> Vec<u8> {
    let packet = vec![0xFC_u8; 100];
    let i = u32::try_from(i).unwrap();
    build_page(
        0,
        Some(u64::from(i + 1) * 960),
        7,
        i + 2,
        &lacing_for(packet.len()),
        &packet,
    )
}

fn opus_headers() -> Vec<u8> {
    let mut head = b"OpusHead".to_vec();
    head.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]);
    let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00".to_vec();
    let mut s = build_page(FLAG_BOS, Some(0), 7, 0, &lacing_for(head.len()), &head);
    s.extend(build_page(0, Some(0), 7, 1, &lacing_for(tags.len()), &tags));
    s
}

/// A source on `mount` sending `ice_headers`, then `preamble` and `unit(i)` until aborted.
async fn source(
    srv: &Srv,
    mount: &str,
    ice_headers: &str,
    preamble: Vec<u8>,
    unit: fn(usize) -> Vec<u8>,
) -> JoinHandle<()> {
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\n{AUTH}{ice_headers}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"HTTP/1.0 200 OK\r\n\r\n");
    let task = tokio::spawn(async move {
        s.write_all(&preamble).await.unwrap();
        for i in 0..100_000 {
            if s.write_all(&unit(i)).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    for _ in 0..500 {
        if srv.mounts.stats(mount).unwrap().content_type.is_some() {
            return task;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{mount} never went live");
}

/// Sends `request` and returns (head, body) once the server closes.
async fn fetch(addr: SocketAddr, request: &str) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut all = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut all))
        .await
        .expect("closed within 5 s")
        .unwrap();
    let split = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let body = all.split_off(split);
    (String::from_utf8(all).unwrap(), body)
}

async fn status(addr: SocketAddr, extra: &str) -> (String, Value) {
    let (head, body) = fetch(
        addr,
        &format!("GET /status-json.xsl HTTP/1.1\r\nHost: radio.example.com:8080\r\n{extra}\r\n"),
    )
    .await;
    let text = String::from_utf8(body).expect("valid UTF-8");
    (head, serde_json::from_str(&text).unwrap())
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{FIXTURES}{name}")).unwrap()).unwrap()
}

fn keys(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

/// `keys(v)` with the codec-detail keys Castomatrix leaves out (spec: not read by players).
fn without_extras(v: &Value) -> Vec<&str> {
    const EXTRAS: [&str; 5] = [
        "FLAC_version",
        "audio_bitrate",
        "audio_channels",
        "audio_samplerate",
        "ice-bitrate",
    ];
    keys(v)
        .into_iter()
        .filter(|k| !EXTRAS.contains(k))
        .collect()
}

#[tokio::test]
async fn no_sources_means_no_source_key() {
    let srv = start(CONFIG).await;
    let (head, doc) = status(srv.addr, "").await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains("\r\nContent-Type: application/json; charset=UTF-8\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nCache-Control: no-cache, no-store\r\n"),
        "{head}"
    );
    let expected = fixture("status-json-0-sources.json");
    assert_eq!(keys(&doc), keys(&expected));
    assert_eq!(keys(&doc["icestats"]), keys(&expected["icestats"]));

    let s = &doc["icestats"];
    assert_eq!(s["admin"], "radio@example.com");
    assert_eq!(s["location"], "Iași");
    assert_eq!(s["host"], "radio.example.com");
    assert!(s["server_id"].as_str().unwrap().starts_with("Castomatrix "));
    let start = s["server_start"].as_str().unwrap();
    assert!(start.ends_with(" +0000") && start.len() == 31, "{start}");
    let iso = s["server_start_iso8601"].as_str().unwrap();
    assert!(
        iso.ends_with("+0000") && iso.as_bytes()[10] == b'T',
        "{iso}"
    );
    assert!(s["dummy"].is_null());
}

#[tokio::test]
async fn one_source_is_an_object_with_the_observed_keys() {
    let srv = start(CONFIG).await;
    let _src = source(
        &srv,
        "/live",
        "ice-name: Live Show\r\nice-description: Late night\r\n",
        Vec::new(),
        mp3_frame,
    )
    .await;
    let (mut l1, mut l2) = (
        TcpStream::connect(srv.addr).await.unwrap(),
        TcpStream::connect(srv.addr).await.unwrap(),
    );
    for l in [&mut l1, &mut l2] {
        l.write_all(b"GET /live HTTP/1.1\r\n\r\n").await.unwrap();
        let mut b = [0u8; 12];
        l.read_exact(&mut b).await.unwrap();
    }
    drop(l2);
    // The peak stays at 2 after one listener leaves.
    for _ in 0..200 {
        if srv.mounts.stats("/live").unwrap().listeners == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let (_, doc) = status(srv.addr, "").await;
    let s = &doc["icestats"]["source"];
    assert!(s.is_object(), "{doc}");
    // Observed keys in observed order, plus `server_url` (set here) where Icecast puts it.
    let observed = fixture("status-json-1-source.json");
    let mut expected = keys(&observed["icestats"]["source"]);
    expected.insert(
        expected.iter().position(|k| *k == "stream_start").unwrap(),
        "server_url",
    );
    assert_eq!(keys(s), expected);
    assert_eq!(s["listenurl"], "http://radio.example.com:8080/live");
    assert_eq!(s["listeners"], 1);
    assert_eq!(s["listener_peak"], 2);
    assert_eq!(s["server_name"], "Live Show");
    assert_eq!(s["server_description"], "Late night");
    assert_eq!(s["server_url"], "https://radio.example.com");
    assert_eq!(s["genre"], "various");
    assert_eq!(s["server_type"], "audio/mpeg");
    assert!(s["dummy"].is_null());
    drop(l1);
}

#[tokio::test]
async fn titles_are_utf8_and_sources_become_a_sorted_array() {
    let srv = start(CONFIG).await;
    let _opus = source(&srv, "/opus", "", opus_headers(), opus_page).await;
    let _live = source(&srv, "/live", "ice-genre: Jazz\r\n", Vec::new(), mp3_frame).await;
    let (head, _) = fetch(
        srv.addr,
        &format!(
            "GET /admin/metadata?mode=updinfo&mount=/live&charset=UTF-8&song=%C4%82%C3%AE%C8%99%20-%20Cr%C4%83ciun HTTP/1.0\r\n{AUTH}\r\n"
        ),
    )
    .await;
    assert!(head.starts_with("HTTP/1.0 200 "), "{head}");

    let (_, doc) = status(srv.addr, "").await;
    let list = doc["icestats"]["source"]
        .as_array()
        .expect("an array with 2 sources");
    let paths: Vec<_> = list
        .iter()
        .map(|s| s["listenurl"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [
            "http://radio.example.com:8080/live",
            "http://radio.example.com:8080/opus"
        ]
    );
    // Real UTF-8, not mojibake or HTML entities (observed in Icecast 2.4.4).
    assert_eq!(list[0]["title"], "Ăîș - Crăciun");
    assert_eq!(list[0]["genre"], "Jazz");
    assert_eq!(list[0]["server_name"], "Test Station");
    assert!(list[1].get("title").is_none());

    // Each source's keys match the observed source of the same kind.
    let observed = fixture("status-json-6-sources.json");
    let observed = observed["icestats"]["source"].as_array().unwrap();
    let by_url = |suffix: &str| {
        observed
            .iter()
            .find(|s| s["listenurl"].as_str().unwrap().ends_with(suffix))
            .unwrap()
    };
    let opus = by_url("/live.opus");
    assert_eq!(keys(&list[1]), without_extras(opus));
    assert_eq!(list[1]["subtype"], "Opus");
    assert_eq!(list[1]["server_type"], opus["server_type"]);
    let mut mp3 = without_extras(by_url("/live.mp3"));
    mp3.insert(mp3.len() - 1, "title");
    assert_eq!(keys(&list[0]), mp3);
}

#[tokio::test]
async fn head_and_cors() {
    let srv = start(CONFIG).await;
    let (get, body) = fetch(
        srv.addr,
        "GET /status-json.xsl HTTP/1.0\r\nOrigin: https://player.example\r\n\r\n",
    )
    .await;
    // Default `cors_origins = ["*"]`.
    assert!(
        get.contains("\r\nAccess-Control-Allow-Origin: *\r\n"),
        "{get}"
    );
    let (head, none) = fetch(srv.addr, "HEAD /status-json.xsl HTTP/1.0\r\n\r\n").await;
    assert!(none.is_empty());
    assert!(head.starts_with("HTTP/1.0 200 OK\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
        "{head}"
    );

    let srv = start(&CONFIG.replace(
        "[defaults.mount]\n",
        "[defaults.mount]\ncors_origins = [\"https://player.example\"]\n",
    ))
    .await;
    let (_, doc) = status(srv.addr, "").await;
    assert_eq!(doc["icestats"]["host"], "radio.example.com");
    let (head, _) = status(srv.addr, "Origin: https://player.example\r\n").await;
    assert!(
        head.contains(
            "\r\nAccess-Control-Allow-Origin: https://player.example\r\nVary: Origin\r\n"
        ),
        "{head}"
    );
    let (head, _) = status(srv.addr, "Origin: https://evil.example\r\n").await;
    assert!(!head.contains("Access-Control"), "{head}");
}

#[tokio::test]
async fn a_bad_host_header_never_reaches_the_document() {
    let srv = start(CONFIG).await;
    let _src = source(&srv, "/live", "", Vec::new(), mp3_frame).await;
    let (_, body) = fetch(
        srv.addr,
        "GET /status-json.xsl HTTP/1.1\r\nHost: evil\"<script>\r\n\r\n",
    )
    .await;
    let doc: Value = serde_json::from_slice(&body).unwrap();
    let url = doc["icestats"]["source"]["listenurl"].as_str().unwrap();
    assert!(
        url.starts_with("http://127.0.0.1:") && url.ends_with("/live"),
        "{url}"
    );
    assert!(!String::from_utf8(body).unwrap().contains("evil"));
}
