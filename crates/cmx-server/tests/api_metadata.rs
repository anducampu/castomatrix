//! `POST /api/v1/mounts/{mount}/metadata` over real sockets (spec "Sending
//! metadata"): credentials, strict input, honest JSON answers, rate limit, lockout, delay.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, Server};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const SOURCE_PW: &str = "a-long-source-password";
const META_PW: &str = "a-long-metadata-password";
/// `source:a-long-source-password`
const SOURCE_BASIC: &str = "Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=";
/// `playout:a-long-metadata-password`
const META_BASIC: &str = "Basic cGxheW91dDphLWxvbmctbWV0YWRhdGEtcGFzc3dvcmQ=";

struct Srv {
    /// `listeners`, `api`.
    api: SocketAddr,
    /// `sources`.
    ingest: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
    _sources: Vec<TcpStream>,
}

async fn start() -> Srv {
    let cfg = Config::parse(
        r#"
[limits]
auth_max_failures = 3
auth_lockout = "2s"
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "api"]
[[listen]]
address = "127.0.0.2:0"
roles = ["sources"]
[[mount]]
path = "/live"
source_password_env = "PW"
metadata_password_env = "META"
[[mount]]
path = "/slow"
source_password_env = "PW"
metadata_rate_limit = "1s"
[[mount]]
path = "/idle"
source_password_env = "PW"
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| match v {
        "PW" => Some(SOURCE_PW.into()),
        "META" => Some(META_PW.into()),
        _ => None,
    })
    .await
    .unwrap();
    let a = server.local_addresses();
    let tcp = |i: usize| match a[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (api, ingest) = (tcp(0), tcp(1));
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    let mut srv = Srv {
        api,
        ingest,
        mounts,
        _stop: tx,
        _sources: Vec::new(),
    };
    for m in ["/live", "/slow"] {
        let s = source(&srv, m).await;
        srv._sources.push(s);
    }
    srv
}

/// An MP3 source on `mount` that stays connected.
async fn source(srv: &Srv, mount: &str) -> TcpStream {
    let mut s = TcpStream::connect(srv.ingest).await.unwrap();
    s.write_all(
        format!("PUT {mount} HTTP/1.1\r\nAuthorization: {SOURCE_BASIC}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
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

struct Resp {
    status: u16,
    head: String,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(": ")?;
            k.eq_ignore_ascii_case(name).then_some(v)
        })
    }
    fn error(&self) -> String {
        self.json()["error"].as_str().unwrap_or("").to_owned()
    }
}

async fn raw(addr: SocketAddr, request: &[u8]) -> Resp {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(request).await.unwrap();
    // Done sending: a short body ends here instead of waiting for the header timeout.
    s.shutdown().await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("response within 5 s")
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    Resp {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

/// POSTs `body` to `mount` with `auth` (a whole `Authorization` value) as JSON.
async fn post_to(addr: SocketAddr, mount: &str, auth: Option<&str>, body: &str) -> Resp {
    let auth = auth
        .map(|a| format!("Authorization: {a}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST /api/v1/mounts{mount}/metadata HTTP/1.1\r\nHost: x\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    raw(addr, req.as_bytes()).await
}

async fn post(srv: &Srv, mount: &str, body: &str) -> Resp {
    post_to(srv.api, mount, Some(&format!("Bearer {SOURCE_PW}")), body).await
}

#[tokio::test]
async fn both_passwords_both_schemes_update_the_title() {
    let srv = start().await;
    let r = post(
        &srv,
        "/live",
        r#"{"title": "Song", "artist": "Artist", "tags": {"DJ": "Ana"}}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert!(
        r.body.starts_with(r#"{"seq":1,"media_time_ms":"#),
        "{}",
        r.body
    );
    let applied_at = r.json()["media_time_ms"].as_u64().unwrap();
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("Artist - Song")
    );

    for auth in [
        format!("Bearer {META_PW}"),
        format!("bearer   {META_PW} "),
        SOURCE_BASIC.to_owned(),
        META_BASIC.to_owned(),
    ] {
        let r = post_to(
            srv.api,
            "/live",
            Some(&auth),
            r#"{"stream_title": "Live show"}"#,
        )
        .await;
        assert_eq!(r.status, 200, "{auth}: {}", r.body);
    }
    // The source port takes it too (playout software that only knows the ingest address).
    let r = post_to(
        srv.ingest,
        "/live",
        Some(&format!("Bearer {META_PW}")),
        r#"{"title": "Ingest"}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["seq"], 6);

    // Out-of-band channels see origin "api" and every field.
    let snap = raw(srv.api, b"GET /live/metadata.json HTTP/1.1\r\n\r\n").await;
    let v = snap.json();
    assert_eq!(
        (v["seq"].as_u64(), v["origin"].as_str()),
        (Some(6), Some("api"))
    );
    let hist = raw(srv.api, b"GET /api/v1/mounts/live/history HTTP/1.1\r\n\r\n").await;
    assert_eq!(hist.json()["events"][0]["tags"]["DJ"], "Ana");
    assert_eq!(
        hist.json()["events"][0]["media_time_ms"].as_u64(),
        Some(applied_at),
        "the answer and the event agree on the stream position"
    );
}

#[tokio::test]
async fn credentials_are_checked() {
    let srv = start().await;
    let r = post_to(srv.api, "/live", None, r#"{"title": "x"}"#).await;
    assert_eq!((r.status, r.error().as_str()), (401, "unauthorized"));
    assert_eq!(
        r.header("www-authenticate"),
        Some(r#"Bearer realm="Castomatrix", Basic realm="Castomatrix""#)
    );
    for auth in [
        "Bearer nope",
        "Bearer",
        "Token a-long-source-password",
        "Basic !!!",
    ] {
        let r = post_to(srv.api, "/live", Some(auth), r#"{"title": "x"}"#).await;
        assert_eq!(r.status, 401, "{auth}");
    }
    // The metadata password of /live does not work on /slow.
    let r = post_to(
        srv.api,
        "/slow",
        Some(&format!("Bearer {META_PW}")),
        r#"{"title": "x"}"#,
    )
    .await;
    assert_eq!(r.status, 401);
    assert_eq!(srv.mounts.current_title("/live"), None);
}

#[tokio::test]
async fn wrong_passwords_lock_the_address_out() {
    let srv = start().await;
    for _ in 0..3 {
        let r = post_to(
            srv.api,
            "/live",
            Some("Bearer wrong-password"),
            r#"{"title": "x"}"#,
        )
        .await;
        assert_eq!(r.status, 401);
    }
    let r = post(&srv, "/live", r#"{"title": "x"}"#).await;
    assert_eq!(
        r.status, 429,
        "the right password is refused while locked out"
    );
    assert_eq!(r.header("retry-after"), Some("2"));
    assert_eq!(srv.mounts.current_title("/live"), None);
}

#[tokio::test]
async fn honest_errors() {
    let srv = start().await;
    let bearer = format!("Authorization: Bearer {SOURCE_PW}\r\n");
    let req = |ct: &str, extra: &str, body: &str| {
        format!("POST /api/v1/mounts/live/metadata HTTP/1.1\r\n{bearer}{ct}{extra}\r\n{body}")
    };
    let ct = "Content-Type: application/json\r\n";
    for (request, status, code) in [
        (
            req(
                "Content-Type: text/plain\r\n",
                "Content-Length: 2\r\n",
                "{}",
            ),
            415,
            "unsupported_media_type",
        ),
        (
            req("", "Content-Length: 2\r\n", "{}"),
            415,
            "unsupported_media_type",
        ),
        (req(ct, "", ""), 411, "length_required"),
        (
            req(ct, "Transfer-Encoding: chunked\r\n", "2\r\n{}\r\n0\r\n\r\n"),
            411,
            "length_required",
        ),
        (req(ct, "Content-Length: 16385\r\n", ""), 413, "too_large"),
        (
            req(ct, "Content-Length: 5\r\n", "{"),
            400,
            "incomplete_body",
        ),
    ] {
        let r = raw(srv.api, request.as_bytes()).await;
        assert_eq!(
            (r.status, r.error()),
            (status, code.to_owned()),
            "{request:?}"
        );
    }
    for (body, code, detail) in [
        ("{", "invalid_json", ""),
        (
            r#"{"title": "x", "colour": "red"}"#,
            "invalid_field",
            "unknown field `colour`",
        ),
        (r#"{"album": "A"}"#, "invalid_field", "is required"),
        (
            r#"{"title": "x", "artwork_url": "http://a.example/c.jpg"}"#,
            "invalid_field",
            "artwork_url",
        ),
        (
            r#"{"title": "x", "delay_ms": 60001}"#,
            "invalid_field",
            "delay_ms",
        ),
    ] {
        let r = post(&srv, "/live", body).await;
        assert_eq!((r.status, r.error()), (400, code.to_owned()), "{body}");
        assert!(
            r.json()["detail"].as_str().unwrap().contains(detail),
            "{body}: {}",
            r.body
        );
    }
    let r = post(&srv, "/idle", r#"{"title": "x"}"#).await;
    assert_eq!((r.status, r.error().as_str()), (409, "no_source"));
    let r = post(&srv, "/nope", r#"{"title": "x"}"#).await;
    assert_eq!((r.status, r.error().as_str()), (404, "unknown_mount"));
    let r = raw(
        srv.api,
        b"GET /api/v1/mounts/live/metadata HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(
        (r.status, r.header("allow")),
        (405, Some("POST, PATCH, DELETE"))
    );
    assert_eq!(
        srv.mounts.current_title("/live"),
        None,
        "nothing was applied"
    );
}

#[tokio::test]
async fn the_body_limit_is_16_kib() {
    let srv = start().await;
    let json = r#"{"title": "Fits"}"#;
    let body = format!("{json}{}", " ".repeat(16 * 1024 - json.len()));
    let r = post(&srv, "/live", &body).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = post(&srv, "/live", &format!("{body} ")).await;
    assert_eq!((r.status, r.error().as_str()), (413, "too_large"));
}

#[tokio::test]
async fn expect_100_continue() {
    let srv = start().await;
    let body = r#"{"title": "Continued"}"#;
    let mut s = TcpStream::connect(srv.api).await.unwrap();
    s.write_all(
        format!(
            "POST /api/v1/mounts/live/metadata HTTP/1.1\r\nAuthorization: Bearer {SOURCE_PW}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut cont = [0u8; 25];
    s.read_exact(&mut cont).await.unwrap();
    assert_eq!(&cont, b"HTTP/1.1 100 Continue\r\n\r\n");
    s.write_all(body.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("Continued")
    );
}

#[tokio::test]
async fn too_soon_gets_429_with_retry_after() {
    let srv = start().await;
    assert_eq!(post(&srv, "/slow", r#"{"title": "One"}"#).await.status, 200);
    let r = post(&srv, "/slow", r#"{"title": "Two"}"#).await;
    assert_eq!((r.status, r.error().as_str()), (429, "rate_limited"));
    assert_eq!(r.header("retry-after"), Some("1"));
    assert_eq!(
        srv.mounts.current_title("/slow").as_deref(),
        Some("One"),
        "not held"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(post(&srv, "/slow", r#"{"title": "Two"}"#).await.status, 200);
}

#[tokio::test]
async fn delay_ms_applies_later_and_the_newest_wins() {
    let srv = start().await;
    let r = post(&srv, "/live", r#"{"title": "Later", "delay_ms": 300}"#).await;
    assert_eq!(r.status, 202, "{}", r.body);
    let v = r.json();
    assert_eq!(
        (v["scheduled"].as_bool(), v["delay_ms"].as_u64()),
        (Some(true), Some(300))
    );
    assert!(v["media_time_ms"].as_u64().unwrap() >= 300, "{v}");
    assert_eq!(srv.mounts.current_title("/live"), None);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(srv.mounts.current_title("/live").as_deref(), Some("Later"));

    // A newer delayed update replaces the pending one.
    assert_eq!(
        post(&srv, "/live", r#"{"title": "A", "delay_ms": 400}"#)
            .await
            .status,
        202
    );
    assert_eq!(
        post(&srv, "/live", r#"{"title": "B", "delay_ms": 200}"#)
            .await
            .status,
        202
    );
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(srv.mounts.current_title("/live").as_deref(), Some("B"));
    let h = raw(srv.api, b"GET /api/v1/mounts/live/history HTTP/1.1\r\n\r\n").await;
    assert_eq!(
        h.json()["events"].as_array().unwrap().len(),
        2,
        "A never applied"
    );
}

/// `PATCH` or `DELETE` with the metadata password; `more`: header lines.
async fn change(srv: &Srv, method: &str, mount: &str, more: &str, body: &str) -> Resp {
    let req = format!(
        "{method} /api/v1/mounts{mount}/metadata HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {SOURCE_PW}\r\n{more}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    raw(srv.api, req.as_bytes()).await
}

async fn snapshot(srv: &Srv, mount: &str) -> Value {
    let req = format!("GET {mount}/metadata.json HTTP/1.1\r\n\r\n");
    raw(srv.api, req.as_bytes()).await.json()
}

#[tokio::test]
async fn a_cover_is_added_to_a_title_from_the_encoder() {
    let srv = start().await;
    let song = cmx_meta::Metadata::from_song("Artist - Song");
    let seq = srv.mounts.update_metadata("/live", song).unwrap();
    let body = r#"{"artwork_url": "https://a.example/c.jpg", "tags": {"ISRC": "X"}}"#;
    let if_match = format!("If-Match: \"{seq}\"\r\n");
    let r = change(&srv, "PATCH", "/live", &if_match, body).await;
    assert_eq!((r.status, r.json()["seq"].as_u64()), (200, Some(seq + 1)));
    let now = snapshot(&srv, "/live").await;
    assert_eq!(now["stream_title"], "Artist - Song");
    assert_eq!(now["artwork_url"], "https://a.example/c.jpg");
    assert_eq!(
        (&now["tags"]["ISRC"], &now["origin"]),
        (&"X".into(), &"api".into())
    );

    // For the title before: too late.
    for (method, body) in [("PATCH", r#"{"album": "Wrong"}"#), ("DELETE", "")] {
        for tag in [if_match.as_str(), "If-Match: 7\r\n", "If-Match: \r\n"] {
            let r = change(&srv, method, "/live", tag, body).await;
            assert_eq!((r.status, r.error().as_str()), (412, "changed"), "{tag}");
        }
    }
    assert_eq!(snapshot(&srv, "/live").await, now);
    // Nothing to change: no event, and the seq that is there.
    let r = change(
        &srv,
        "PATCH",
        "/live",
        "If-Match: *\r\n",
        r#"{"title": "Song"}"#,
    )
    .await;
    assert_eq!((r.status, r.json()["seq"].as_u64()), (200, Some(seq + 1)));
    assert_eq!(snapshot(&srv, "/live").await, now);

    for (body, code) in [
        (r#"{"title": null, "artist": null}"#, "invalid_field"),
        (r#"{"delay_ms": 100}"#, "invalid_field"),
        ("{", "invalid_json"),
    ] {
        let r = change(&srv, "PATCH", "/live", "", body).await;
        assert_eq!((r.status, r.error().as_str()), (400, code), "{body}");
    }
    for (method, body) in [("PATCH", r#"{"title": "x"}"#), ("DELETE", "")] {
        let r = change(&srv, method, "/idle", "", body).await;
        assert_eq!((r.status, r.error().as_str()), (409, "no_source"));
    }
}

#[tokio::test]
async fn changes_at_the_same_time_all_count() {
    let srv = Arc::new(start().await);
    post(&srv, "/live", r#"{"title": "Song"}"#).await;
    let mut all = tokio::task::JoinSet::new();
    for i in 0..100 {
        let srv = Arc::clone(&srv);
        all.spawn(async move {
            // 25 tags, each written four times.
            let body = format!(r#"{{"tags": {{"T{}": "{i}"}}}}"#, i % 25);
            change(&srv, "PATCH", "/live", "", &body).await.status
        });
    }
    while let Some(status) = all.join_next().await {
        assert_eq!(status.unwrap(), 200);
    }
    let now = snapshot(&srv, "/live").await;
    assert_eq!(now["tags"].as_object().unwrap().len(), 25, "{now}");
    assert_eq!(now["title"], "Song");
}

#[tokio::test]
async fn a_change_leaves_a_scheduled_title_and_clearing_drops_it() {
    let srv = start().await;
    post(&srv, "/live", r#"{"title": "One"}"#).await;
    post(&srv, "/live", r#"{"title": "Two", "delay_ms": 400}"#).await;
    change(&srv, "PATCH", "/live", "", r#"{"album": "A"}"#).await;
    assert_eq!(snapshot(&srv, "/live").await["album"], "A");
    tokio::time::sleep(Duration::from_millis(600)).await;
    let now = snapshot(&srv, "/live").await;
    assert_eq!((&now["title"], now.get("album")), (&"Two".into(), None));

    post(&srv, "/live", r#"{"title": "Three", "delay_ms": 400}"#).await;
    let r = change(&srv, "DELETE", "/live", "", "").await;
    assert_eq!(r.status, 200);
    tokio::time::sleep(Duration::from_millis(600)).await;
    let now = snapshot(&srv, "/live").await;
    assert_eq!((now.get("title"), now.get("stream_title")), (None, None));
    // Cleared already: the same answer, and no event.
    let again = change(&srv, "DELETE", "/live", "", "").await;
    assert_eq!(again.json()["seq"], r.json()["seq"]);
    assert_eq!(snapshot(&srv, "/live").await, now);
}

#[tokio::test]
async fn changes_have_the_rate_limit_of_titles() {
    let srv = start().await;
    // No title yet: nothing to clear, and nothing used up.
    assert_eq!(change(&srv, "DELETE", "/slow", "", "").await.status, 200);
    assert_eq!(post(&srv, "/slow", r#"{"title": "One"}"#).await.status, 200);
    for (method, body) in [("PATCH", r#"{"album": "A"}"#), ("DELETE", "")] {
        let r = change(&srv, method, "/slow", "", body).await;
        assert_eq!((r.status, r.error().as_str()), (429, "rate_limited"));
        assert_eq!(r.header("retry-after"), Some("1"));
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(change(&srv, "DELETE", "/slow", "", "").await.status, 200);
}

#[tokio::test]
async fn icy_listeners_get_the_cover_and_the_empty_title() {
    let mut srv = start().await;
    let mut src = srv._sources.remove(1);
    let mut l = TcpStream::connect(srv.api).await.unwrap();
    l.write_all(b"GET /slow HTTP/1.1\r\nIcy-MetaData: 1\r\n\r\n")
        .await
        .unwrap();
    let mut frame = vec![0u8; 417];
    frame[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    let audio = frame.repeat(200);
    post(&srv, "/slow", r#"{"title": "Song"}"#).await;
    let steps = [
        (
            "PATCH",
            r#"{"artwork_url": "/c.jpg"}"#,
            "StreamTitle='Song';StreamUrl='/c.jpg';",
        ),
        ("DELETE", "", "StreamTitle='';"),
    ];
    for (method, body, block) in steps {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(change(&srv, method, "/slow", "", body).await.status, 200);
        src.write_all(&audio).await.unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0; 65536];
        while !got.windows(block.len()).any(|w| w == block.as_bytes()) {
            let n = tokio::time::timeout(Duration::from_secs(3), l.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("no {block}"))
                .unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
        }
    }
}
