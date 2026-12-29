//! `/admin/metadata?mode=updinfo` over real sockets: both credential kinds, honest
//! errors, every codec, charsets, and the rate limit.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_ogg::page::{FLAG_BOS, build_page, lacing_for};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// `source:a-long-source-password`
const SOURCE_AUTH: &str = "Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=";
/// `admin:a-long-admin-password`
const ADMIN_AUTH: &str = "Basic YWRtaW46YS1sb25nLWFkbWluLXBhc3N3b3Jk";
/// `source:wrong-password-xyz`
const WRONG_AUTH: &str = "Basic c291cmNlOndyb25nLXBhc3N3b3JkLXh5eg==";

const OK_BODY: &str = "<?xml version=\"1.0\"?>\n<iceresponse><message>Metadata update successful</message><return>1</return></iceresponse>\n";

struct Srv {
    addr: SocketAddr,
    public: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
}

async fn start() -> Srv {
    let cfg = Config::parse(
        r#"
[server]
admin_password_env = "ADMIN_PW"
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
roles = ["sources", "admin", "listeners"]
[[listen]]
address = "127.0.0.2:0"
roles = ["listeners"]
[[mount]]
path = "/live"
source_password_env = "PW"
[[mount]]
path = "/ogg"
source_password_env = "PW"
[[mount]]
path = "/locked"
source_password_env = "PW"
allow_updinfo = false
[[mount]]
path = "/slow"
source_password_env = "PW"
metadata_rate_limit = "400ms"
[[mount]]
path = "/idle"
source_password_env = "PW"
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| match v {
        "PW" => Some("a-long-source-password".into()),
        "ADMIN_PW" => Some("a-long-admin-password".into()),
        _ => None,
    })
    .await
    .unwrap();
    let addrs = server.local_addresses();
    let tcp = |i: usize| match addrs[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (addr, public) = (tcp(0), tcp(1));
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        addr,
        public,
        mounts,
        _stop: tx,
    }
}

/// Connects a source on `mount` that sends `bytes` and stays connected.
async fn source(addr: SocketAddr, mount: &str, bytes: Vec<u8>) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\nAuthorization: {SOURCE_AUTH}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    s.write_all(&bytes).await.unwrap();
    s
}

fn mp3(n: usize) -> Vec<u8> {
    (0..n)
        .flat_map(|_| {
            let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
            f.resize(417, 0x55);
            f
        })
        .collect()
}

fn opus_headers() -> Vec<u8> {
    let mut head = b"OpusHead".to_vec();
    head.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]);
    let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00".to_vec();
    let mut s = build_page(FLAG_BOS, Some(0), 1, 0, &lacing_for(head.len()), &head);
    s.extend(build_page(0, Some(0), 1, 1, &lacing_for(tags.len()), &tags));
    s.extend(build_page(
        0,
        Some(960),
        1,
        2,
        &lacing_for(100),
        &[0xFC; 100],
    ));
    s
}

async fn wait_live(mounts: &Mounts, mount: &str) {
    for _ in 0..300 {
        if mounts.stats(mount).unwrap().content_type.is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{mount} not live");
}

/// Sends a GET and returns (status line, full response).
async fn get(addr: SocketAddr, target: &str, auth: Option<&str>) -> (String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let auth = auth
        .map(|a| format!("Authorization: {a}\r\n"))
        .unwrap_or_default();
    s.write_all(format!("GET {target} HTTP/1.0\r\n{auth}User-Agent: BUTT\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    (text.lines().next().unwrap_or("").to_owned(), text)
}

fn updinfo(mount: &str, song: &str) -> String {
    format!("/admin/metadata?mode=updinfo&mount={mount}&song={song}")
}

#[tokio::test]
async fn source_and_admin_credentials_update_the_title() {
    let srv = start().await;
    let _src = source(srv.addr, "/live", mp3(10)).await;
    wait_live(&srv.mounts, "/live").await;

    let (status, resp) = get(
        srv.addr,
        &updinfo("/live", "Artist%20-%20First"),
        Some(SOURCE_AUTH),
    )
    .await;
    assert_eq!(status, "HTTP/1.0 200 OK");
    assert!(
        resp.contains("Content-Type: text/xml; charset=utf-8\r\n"),
        "{resp}"
    );
    assert!(resp.ends_with(OK_BODY), "{resp}");
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("Artist - First")
    );

    let (status, _) = get(
        srv.addr,
        &updinfo("%2Flive", "Artist+-+Second"),
        Some(ADMIN_AUTH),
    )
    .await;
    assert_eq!(
        status, "HTTP/1.0 200 OK",
        "admin credentials, encoded mount, + as space"
    );
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("Artist - Second")
    );

    // SHOUTcast-style `pass` parameter.
    let (status, _) = get(
        srv.addr,
        &format!("{}&pass=a-long-source-password", updinfo("/live", "Third")),
        None,
    )
    .await;
    assert_eq!(status, "HTTP/1.0 200 OK");
    assert_eq!(srv.mounts.current_title("/live").as_deref(), Some("Third"));
}

#[tokio::test]
async fn honest_errors() {
    let srv = start().await;
    let _src = source(srv.addr, "/live", mp3(10)).await;
    let _locked = source(srv.addr, "/locked", mp3(10)).await;
    wait_live(&srv.mounts, "/live").await;
    wait_live(&srv.mounts, "/locked").await;

    let cases = [
        (
            updinfo("/live", "X"),
            Some(WRONG_AUTH),
            "HTTP/1.0 401 Authentication Required",
        ),
        (
            updinfo("/live", "X"),
            None,
            "HTTP/1.0 401 Authentication Required",
        ),
        (
            updinfo("/nope", "X"),
            Some(SOURCE_AUTH),
            "HTTP/1.0 401 Authentication Required",
        ),
        (
            updinfo("/nope", "X"),
            Some(ADMIN_AUTH),
            "HTTP/1.0 400 Bad Request",
        ),
        (
            updinfo("/idle", "X"),
            Some(SOURCE_AUTH),
            "HTTP/1.0 400 Bad Request",
        ),
        (
            updinfo("/locked", "X"),
            Some(SOURCE_AUTH),
            "HTTP/1.0 403 Forbidden",
        ),
        (
            "/admin/metadata?mode=other&mount=/live&song=X".into(),
            Some(SOURCE_AUTH),
            "HTTP/1.0 400 Bad Request",
        ),
        (
            "/admin/metadata?mode=updinfo&mount=/live".into(),
            Some(SOURCE_AUTH),
            "HTTP/1.0 400 Bad Request",
        ),
    ];
    for (target, auth, expected) in cases {
        let (status, resp) = get(srv.addr, &target, auth).await;
        assert_eq!(status, expected, "{target} {auth:?}\n{resp}");
        if status.contains("400") || status.contains("403") {
            assert!(
                resp.contains("<return>0</return>"),
                "failures say so: {resp}"
            );
        }
        if status.contains("401") {
            assert!(resp.contains("WWW-Authenticate: Basic realm=\"Castomatrix\""));
        }
    }
    assert_eq!(
        srv.mounts.current_title("/live"),
        None,
        "nothing was applied"
    );
    let (_, resp) = get(srv.addr, &updinfo("/idle", "X"), Some(SOURCE_AUTH)).await;
    assert!(resp.contains("Source does not exist"), "{resp}");
}

/// Encoders send a title right after connecting, before the server knows the codec: it is
/// accepted and kept, and goes out once the audio starts.
#[tokio::test]
async fn a_title_right_after_connecting_is_kept() {
    let srv = start().await;
    for (mount, audio) in [("/live", mp3(40)), ("/ogg", opus_headers())] {
        let mut src = source(srv.addr, mount, Vec::new()).await;
        let (status, resp) = get(
            srv.addr,
            &updinfo(mount, "Early%20-%20Title"),
            Some(SOURCE_AUTH),
        )
        .await;
        assert!(status.contains("200"), "{mount}: {resp}");
        assert_eq!(
            srv.mounts.current_title(mount).as_deref(),
            Some("Early - Title")
        );
        src.write_all(&audio).await.unwrap();
        wait_live(&srv.mounts, mount).await;
        assert_eq!(
            srv.mounts.current_title(mount).as_deref(),
            Some("Early - Title"),
            "{mount}"
        );
    }
}

#[tokio::test]
async fn every_codec_accepts_updinfo() {
    let srv = start().await;
    let _ogg = source(srv.addr, "/ogg", opus_headers()).await;
    wait_live(&srv.mounts, "/ogg").await;
    // Icecast 2.4.4 answers "Mountpoint will not accept URL updates" here (observed).
    let (status, resp) = get(
        srv.addr,
        &updinfo("/ogg", "Opus%20-%20Works"),
        Some(SOURCE_AUTH),
    )
    .await;
    assert_eq!(status, "HTTP/1.0 200 OK");
    assert!(resp.ends_with(OK_BODY));
    assert_eq!(
        srv.mounts.current_title("/ogg").as_deref(),
        Some("Opus - Works")
    );
}

#[tokio::test]
async fn charsets() {
    let srv = start().await;
    let _src = source(srv.addr, "/live", mp3(10)).await;
    wait_live(&srv.mounts, "/live").await;
    get(srv.addr, &updinfo("/live", "Caf%C3%A9"), Some(SOURCE_AUTH)).await;
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("Caf\u{e9}"),
        "UTF-8 default"
    );
    get(
        srv.addr,
        &format!("{}&charset=ISO-8859-1", updinfo("/live", "Ol%E9")),
        Some(SOURCE_AUTH),
    )
    .await;
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("Ol\u{e9}")
    );
    get(srv.addr, &updinfo("/live", "Na%EFve"), Some(SOURCE_AUTH)).await;
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("Na\u{ef}ve"),
        "invalid UTF-8 read as Latin-1, not replacement marks"
    );
    get(
        srv.addr,
        &updinfo("/live", "A%0D%0AB%00C"),
        Some(SOURCE_AUTH),
    )
    .await;
    assert_eq!(
        srv.mounts.current_title("/live").as_deref(),
        Some("ABC"),
        "control characters removed"
    );
}

#[tokio::test]
async fn rate_limit_keeps_the_newest_title() {
    let srv = start().await;
    let _src = source(srv.addr, "/slow", mp3(10)).await;
    wait_live(&srv.mounts, "/slow").await;
    for song in ["One", "Two", "Three"] {
        let (status, _) = get(srv.addr, &updinfo("/slow", song), Some(SOURCE_AUTH)).await;
        assert_eq!(
            status, "HTTP/1.0 200 OK",
            "held updates are accepted, not refused"
        );
    }
    assert_eq!(srv.mounts.current_title("/slow").as_deref(), Some("One"));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(srv.mounts.current_title("/slow").as_deref(), Some("Three"));
}

#[tokio::test]
async fn not_reachable_on_a_listeners_only_port() {
    let srv = start().await;
    let (status, _) = get(srv.public, &updinfo("/live", "X"), Some(ADMIN_AUTH)).await;
    assert_eq!(status, "HTTP/1.0 404 Not Found");
}

#[tokio::test]
async fn history_keeps_the_last_50_titles_across_source_sessions() {
    let srv = start().await;
    let src = source(srv.addr, "/live", mp3(10)).await;
    wait_live(&srv.mounts, "/live").await;
    for i in 1..=30 {
        let (status, _) = get(
            srv.addr,
            &updinfo("/live", &format!("Song%20{i}")),
            Some(SOURCE_AUTH),
        )
        .await;
        assert_eq!(status, "HTTP/1.0 200 OK");
    }
    // The source reconnects; numbering and history carry on.
    drop(src);
    for _ in 0..500 {
        if !srv.mounts.stats("/live").unwrap().source_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!srv.mounts.stats("/live").unwrap().source_connected);
    let _src = source(srv.addr, "/live", mp3(10)).await;
    wait_live(&srv.mounts, "/live").await;
    for i in 31..=60 {
        let (status, _) = get(
            srv.addr,
            &updinfo("/live", &format!("Song%20{i}")),
            Some(SOURCE_AUTH),
        )
        .await;
        assert_eq!(status, "HTTP/1.0 200 OK");
    }
    let history = srv.mounts.metadata_history("/live").unwrap();
    assert_eq!(history.len(), 50);
    let seqs: Vec<u64> = history.iter().map(|m| m.seq).collect();
    // 31: the first session's title cleared when it ended; the songs are 32..=61.
    assert_eq!(seqs, (12..=61).collect::<Vec<_>>());
    assert_eq!(history[0].display_title(), "Song 12");
    assert_eq!(history[19].origin, cmx_meta::Origin::Server);
    assert_eq!(history[19].display_title(), "");
    assert_eq!(history[49].display_title(), "Song 60");
    assert!(srv.mounts.metadata_history("/ogg").unwrap().is_empty());
}

const BROWSER: &str = "User-Agent: Mozilla/5.0\r\nAccept-Language: ro\r\n";

/// A page on another site could otherwise use the login a visitor's browser has for us.
#[tokio::test]
async fn pages_on_other_sites_cannot_set_titles() {
    let srv = start().await;
    let _src = source(srv.addr, "/live", mp3(10)).await;
    wait_live(&srv.mounts, "/live").await;
    let host = "Host: radio.example:8000\r\n";
    let target = updinfo("/live", "Changed");
    for (headers, allowed) in [
        ("Sec-Fetch-Site: cross-site\r\n", false),
        ("Sec-Fetch-Site: same-site\r\n", false),
        ("Origin: https://evil.example\r\n", false),
        ("Origin: null\r\n", false),
        // A browser over plain HTTP, which says less.
        (BROWSER, false),
        ("Referer: http://evil.example/radio.example:8000\r\n", false),
        (
            "Referer: http://radio.example:8000@evil.example/\r\n",
            false,
        ),
        ("Referer: http://radio.example:8000/admin.html\r\n", true),
        ("Sec-Fetch-Site: same-origin\r\n", true),
        // Typed, or from a bookmark.
        ("Sec-Fetch-Site: none\r\n", true),
        ("Origin: http://radio.example:8000\r\n", true),
        ("", true),
    ] {
        let auth = format!("{SOURCE_AUTH}\r\n{host}{}", headers.trim_end());
        let (status, resp) = get(srv.addr, &target, Some(auth.trim_end())).await;
        let expected = if allowed { "200 OK" } else { "403 Forbidden" };
        assert_eq!(status, format!("HTTP/1.0 {expected}"), "{headers}");
        // No login prompt for the page's visitor.
        assert!(!resp.contains("WWW-Authenticate"), "{resp}");
        // The refused ones come first, so none has set it yet.
        let title = srv.mounts.current_title("/live");
        assert_eq!(title.is_some(), allowed, "{headers}");
    }
}
