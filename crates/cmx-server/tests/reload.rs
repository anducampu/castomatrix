//! Config reload over real sockets: listeners added and removed without dropping
//! open connections, settings applied to new requests, limits, passwords, restart-only
//! changes kept, and a bad reload refused as a whole.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::reload::Change;
use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, ReloadRequest, Server};
use common::free_port;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// `source:another-long-password`
const AUTH2: &str = "Authorization: Basic c291cmNlOmFub3RoZXItbG9uZy1wYXNzd29yZA==\r\n";

struct Srv {
    addrs: Vec<SocketAddr>,
    mounts: Arc<Mounts>,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
    _src: Option<TcpStream>,
}

fn env(v: &str) -> Option<String> {
    match v {
        "PW" => Some("a-long-source-password".into()),
        "PW2" => Some("another-long-password".into()),
        _ => None,
    }
}

async fn start(cfg: &str) -> Srv {
    let server = Server::bind_with_env(Config::parse(cfg).unwrap(), env)
        .await
        .unwrap();
    let addrs = server
        .local_addresses()
        .into_iter()
        .map(|a| match a {
            ListenAddress::Tcp(a) => a,
            ListenAddress::Unix(_) => panic!("tcp expected"),
        })
        .collect();
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    tokio::spawn(server.run_with_reload(
        async move {
            let _ = rx.await;
        },
        reloads,
    ));
    Srv {
        addrs,
        mounts,
        reload,
        _stop: tx,
        _src: None,
    }
}

async fn reload(srv: &Srv, cfg: &str) -> Result<Vec<Change>, String> {
    let (reply, answer) = oneshot::channel();
    srv.reload
        .send(ReloadRequest {
            config: Config::parse(cfg).unwrap(),
            reply,
        })
        .await
        .unwrap();
    answer.await.unwrap()
}

fn applied(changes: &[Change], what: &str) -> Option<bool> {
    changes.iter().find(|c| c.what == what).map(|c| c.applied)
}

async fn go_live(srv: &mut Srv, at: SocketAddr) {
    let mut s = TcpStream::connect(at).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    let src = s;
    srv._src = Some(src);
    feed(srv, 40).await;
    for _ in 0..200 {
        if srv.mounts.stats("/live").unwrap().content_type.is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not live");
}

async fn feed(srv: &mut Srv, frames: usize) {
    let mut data = Vec::new();
    for _ in 0..frames {
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.resize(417, 0x55);
        data.extend(f);
    }
    srv._src.as_mut().unwrap().write_all(&data).await.unwrap();
}

/// Response head of `req`, keeping the connection.
async fn head(addr: SocketAddr, req: &str) -> (String, TcpStream) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut h = Vec::new();
    let mut b = [0u8; 1];
    while !h.ends_with(b"\r\n\r\n") {
        // A refused connection ends with a close or a reset: either way, no head.
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .unwrap()
        {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        h.push(b[0]);
    }
    (String::from_utf8(h).unwrap(), s)
}

async fn read_some(s: &mut TcpStream) -> usize {
    let mut buf = vec![0u8; 64 * 1024];
    tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .unwrap()
        .unwrap()
}

const BASE: &str = r#"
[server]
name = "Before"
[[listen]]
address = "127.0.0.1:0"
[[listen]]
address = "127.0.0.2:0"
roles = ["listeners"]
[[mount]]
path = "/live"
source_password_env = "PW"
icy_name = "Old name"
"#;

#[tokio::test]
async fn listeners_come_and_go_without_dropping_connections() {
    let mut srv = start(BASE).await;
    let (a, b) = (srv.addrs[0], srv.addrs[1]);
    go_live(&mut srv, a).await;
    let (h, mut on_b) = head(b, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 200 "), "{h}");
    assert!(read_some(&mut on_b).await > 0);

    let port = free_port();
    let new = BASE.replace(
        "address = \"127.0.0.2:0\"\nroles = [\"listeners\"]",
        &format!("address = \"127.0.0.1:{port}\"\nroles = [\"listeners\"]"),
    );
    let changes = reload(&srv, &new).await.unwrap();
    assert_eq!(
        applied(&changes, "listen 127.0.0.2:0"),
        Some(true),
        "{changes:?}"
    );
    assert_eq!(
        applied(&changes, &format!("listen 127.0.0.1:{port}")),
        Some(true)
    );

    // The removed listener accepts nothing new...
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(b).await.is_err(), "B no longer accepts");
    // ...but its listener keeps playing.
    feed(&mut srv, 40).await;
    assert!(
        read_some(&mut on_b).await > 0,
        "connection on the removed listener plays on"
    );
    // The added one serves.
    let (h, _) = head(
        format!("127.0.0.1:{port}").parse().unwrap(),
        "GET /healthz HTTP/1.1\r\n\r\n",
    )
    .await;
    assert!(h.starts_with("HTTP/1.1 200 "), "{h}");
}

#[tokio::test]
async fn settings_reach_new_requests_and_old_listeners_stay() {
    let mut srv = start(BASE).await;
    let a = srv.addrs[0];
    go_live(&mut srv, a).await;
    let (h, mut old) = head(a, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(h.contains("icy-name:Old name\r\n"), "{h}");

    let new = BASE
        .replace("name = \"Before\"", "name = \"After\"")
        .replace(
            "icy_name = \"Old name\"",
            "icy_name = \"New name\"\ncors_origins = []",
        );
    let changes = reload(&srv, &new).await.unwrap();
    for what in [
        "server.name",
        "mount /live: icy_name",
        "mount /live: cors_origins",
    ] {
        assert_eq!(applied(&changes, what), Some(true), "{what}: {changes:?}");
    }
    let (h, _) = head(a, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(h.contains("icy-name:New name\r\n"), "{h}");
    let (h, _) = head(
        a,
        "GET /live/metadata.json HTTP/1.1\r\nOrigin: https://x.example\r\n\r\n",
    )
    .await;
    assert!(!h.contains("Access-Control-Allow-Origin"), "{h}");
    let (_, mut page) = head(a, "GET / HTTP/1.1\r\n\r\n").await;
    let mut body = String::new();
    page.read_to_string(&mut body).await.unwrap();
    assert!(body.contains("<title>After</title>"));
    feed(&mut srv, 40).await;
    assert!(
        read_some(&mut old).await > 0,
        "the existing listener was not dropped"
    );
}

#[tokio::test]
async fn limits_and_passwords() {
    let mut srv = start(BASE).await;
    let a = srv.addrs[0];
    go_live(&mut srv, a).await;
    let (_, _l1) = head(a, "GET /live HTTP/1.1\r\n\r\n").await;
    let new = BASE
        .replace(
            "[server]",
            "[limits]\nmax_listeners = 1\nmax_connections = 3\n[server]",
        )
        .replace(
            "source_password_env = \"PW\"",
            "source_password_env = \"PW2\"",
        );
    let changes = reload(&srv, &new).await.unwrap();
    assert_eq!(
        applied(&changes, "limits.max_listeners"),
        Some(true),
        "{changes:?}"
    );
    assert_eq!(
        applied(&changes, "mount /live: source_password_env"),
        Some(true)
    );
    // One listener is the new global limit: the next one gets 503, the first plays on.
    let (h, _) = head(a, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 503 "), "{h}");
    // The source's password is now the one PW2 names.
    srv._src = None;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (h, _) = head(a, &format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n")).await;
    assert!(h.starts_with("HTTP/1.0 401 "), "old password refused: {h}");
    let (h, _keep) = head(a, &format!("PUT /live HTTP/1.1\r\n{AUTH2}\r\n")).await;
    assert!(h.starts_with("HTTP/1.0 200 "), "new password accepted: {h}");
}

#[tokio::test]
async fn connection_limit_shrinks() {
    let srv = start(BASE).await;
    let a = srv.addrs[0];
    let new = BASE.replace(
        "[server]",
        "[limits]\nmax_listeners = 2\nmax_connections = 2\n[server]",
    );
    reload(&srv, &new).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, _sse1) = head(a, "GET /live/metadata HTTP/1.1\r\n\r\n").await;
    let (_, _sse2) = head(a, "GET /live/metadata HTTP/1.1\r\n\r\n").await;
    let (h, _) = head(a, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(h.is_empty(), "a third connection is closed at once: {h:?}");
}

/// A source on `mount` from its own connection, kept open by the caller.
async fn source_on(at: SocketAddr, mount: &str, auth: &str) -> TcpStream {
    let mut s = TcpStream::connect(at).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\n{auth}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok[..15], b"HTTP/1.0 200 OK", "{mount}");
    s
}

async fn mp3_to(s: &mut TcpStream, frames: usize) {
    let mut data = Vec::new();
    for _ in 0..frames {
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.resize(417, 0x55);
        data.extend(f);
    }
    s.write_all(&data).await.unwrap();
}

async fn wait_live(mounts: &Mounts, mount: &str) {
    for _ in 0..200 {
        if mounts
            .stats(mount)
            .is_some_and(|s| s.content_type.is_some())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{mount} not live");
}

/// True once the peer has closed `s` (reads drain until EOF or an error).
async fn closed(s: &mut TcpStream) -> bool {
    let mut buf = vec![0u8; 64 * 1024];
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < until {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
            Err(_) => return false,
        }
    }
    false
}

const TWO: &str = r#"
[[listen]]
address = "127.0.0.1:0"
[[mount]]
path = "/live"
source_password_env = "PW"
[[mount]]
path = "/other"
source_password_env = "PW"
"#;

#[tokio::test]
async fn mounts_added_and_removed_live() {
    let srv = start(TWO).await;
    let a = srv.addrs[0];
    assert!(
        reload(&srv, TWO).await.unwrap().is_empty(),
        "nothing changed"
    );
    // Live sources and listeners on both mounts, and an SSE client on /other.
    let mut live_src = source_on(a, "/live", AUTH).await;
    mp3_to(&mut live_src, 40).await;
    let mut other_src = source_on(a, "/other", AUTH).await;
    mp3_to(&mut other_src, 40).await;
    wait_live(&srv.mounts, "/live").await;
    wait_live(&srv.mounts, "/other").await;
    let (_, mut live_listener) = head(a, "GET /live HTTP/1.1\r\n\r\n").await;
    let (_, mut other_listener) = head(a, "GET /other HTTP/1.1\r\n\r\n").await;
    let (_, mut other_sse) = head(a, "GET /other/metadata HTTP/1.1\r\n\r\n").await;
    assert!(read_some(&mut other_listener).await > 0);

    // Remove /other, add /new.
    let new = TWO.replace("[[mount]]\npath = \"/other\"", "[[mount]]\npath = \"/new\"");
    let changes = reload(&srv, &new).await.unwrap();
    let removed = changes.iter().find(|c| c.what == "mount /other").unwrap();
    assert!(removed.drops && removed.applied, "{removed:?}");
    assert!(
        removed
            .detail
            .contains("1 listener(s), 1 metadata client(s), a source"),
        "{removed:?}"
    );
    assert_eq!(applied(&changes, "mount /new"), Some(true));

    // Everything on /other is closed; /live plays on.
    assert!(
        closed(&mut other_listener).await,
        "listener of the removed mount"
    );
    assert!(
        closed(&mut other_sse).await,
        "SSE client of the removed mount"
    );
    assert!(closed(&mut other_src).await, "source of the removed mount");
    mp3_to(&mut live_src, 40).await;
    assert!(
        read_some(&mut live_listener).await > 0,
        "other mounts are untouched"
    );
    let (h, _) = head(a, "GET /other HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 404 "), "{h}");
    assert!(srv.mounts.stats("/other").is_none());

    // /new takes a source and listeners.
    let mut new_src = source_on(a, "/new", AUTH).await;
    mp3_to(&mut new_src, 40).await;
    wait_live(&srv.mounts, "/new").await;
    let (h, mut l) = head(a, "GET /new HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 200 "), "{h}");
    assert!(read_some(&mut l).await > 0);
}

#[tokio::test]
async fn fallbacks_change_live() {
    let srv = start(TWO).await;
    let a = srv.addrs[0];
    let mut live_src = source_on(a, "/live", AUTH).await;
    mp3_to(&mut live_src, 40).await;
    let mut other_src = source_on(a, "/other", AUTH).await;
    mp3_to(&mut other_src, 40).await;
    wait_live(&srv.mounts, "/live").await;
    wait_live(&srv.mounts, "/other").await;
    let (_, mut l) = head(a, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(read_some(&mut l).await > 0);

    // /live gets /other as its fallback: when /live's source leaves, the listener moves.
    let with = TWO.replace(
        "path = \"/live\"\nsource_password_env = \"PW\"",
        "path = \"/live\"\nsource_password_env = \"PW\"\nfallback = \"/other\"",
    );
    let changes = reload(&srv, &with).await.unwrap();
    assert_eq!(
        applied(&changes, "mount /live: fallback"),
        Some(true),
        "{changes:?}"
    );
    drop(live_src);
    tokio::time::sleep(Duration::from_millis(300)).await;
    mp3_to(&mut other_src, 40).await;
    assert!(
        read_some(&mut l).await > 0,
        "moved to /other on the same connection"
    );
    assert!(!closed_soon(&mut l).await);

    // Without the fallback, a listener of an off-air /live is closed when nothing plays.
    let (_, mut l2) = head(a, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(read_some(&mut l2).await > 0, "joined via the fallback");
    reload(&srv, TWO).await.unwrap();
    assert!(
        closed(&mut l2).await,
        "fallback gone: nothing in its chain is live"
    );
}

/// True if `s` closes within a short time (it shouldn't, while audio flows).
async fn closed_soon(s: &mut TcpStream) -> bool {
    let mut buf = vec![0u8; 64 * 1024];
    matches!(
        tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn a_listener_that_cannot_bind_is_reported() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let new = BASE
        .replace("name = \"Before\"", "name = \"Partly\"")
        .replace(
            "[[mount]]",
            &format!("[[listen]]\naddress = \"127.0.0.1:{port}\"\n[[mount]]"),
        );
    let srv = start(BASE).await;
    let changes = reload(&srv, &new).await.unwrap();
    let c = changes
        .iter()
        .find(|c| c.what == format!("listen 127.0.0.1:{port}"))
        .unwrap();
    assert!(!c.applied && c.detail.contains("cannot listen"), "{c:?}");
    assert_eq!(applied(&changes, "server.name"), Some(true));
}

/// A reload with nothing changed still retries a listener that could not be bound.
#[tokio::test]
async fn an_unchanged_reload_retries_unbound_listeners() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let new = BASE.replace(
        "[[mount]]",
        &format!("[[listen]]\naddress = \"127.0.0.1:{port}\"\n[[mount]]"),
    );
    let srv = start(BASE).await;
    let changes = reload(&srv, &new).await.unwrap();
    assert_eq!(
        applied(&changes, &format!("listen 127.0.0.1:{port}")),
        Some(false)
    );
    drop(taken);
    // Same file again: no setting differs, but the listener is bound now.
    let changes = reload(&srv, &new).await.unwrap();
    assert!(changes.is_empty(), "{changes:?}");
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (h, _s) = head(addr, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
}

/// A reload with nothing changed in the config re-reads the Cloudflare ranges file (its
/// refresh script reloads the server afterwards).
#[tokio::test]
async fn an_unchanged_reload_rereads_the_cloudflare_ranges() {
    let file = std::env::temp_dir().join(format!(
        "cmx-reload-cf-{}-{:?}.txt",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&file, "# fake ranges\n192.0.2.0/24\n").unwrap();
    let cfg = format!(
        "[server]\ncloudflare_ips_file = \"{}\"\n[[listen]]\naddress = \"127.0.0.1:0\"\n\
         trusted_proxies = [\"cloudflare\"]\nrequire_trusted_proxy = true\n",
        file.display()
    );
    let srv = start(&cfg).await;
    let at = srv.addrs[0];
    let ask = || async move {
        let mut s = TcpStream::connect(at).await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\n\r\n").await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    };
    assert_eq!(ask().await, "", "127.0.0.1 is not in the ranges: refused");
    std::fs::write(&file, "# refreshed\n192.0.2.0/24\n127.0.0.1/32\n").unwrap();
    let changes = reload(&srv, &cfg).await.unwrap();
    assert!(changes.is_empty(), "{changes:?}");
    assert!(
        ask().await.starts_with("HTTP/1.1 200"),
        "trusted after the reload"
    );
    let _ = std::fs::remove_file(&file);
}

/// Moving a listener to another address on the same port (`0.0.0.0:p` to `127.0.0.1:p`):
/// the old socket is closed before the new one binds, so the port keeps answering.
#[tokio::test]
async fn a_listener_moves_to_another_address_on_its_port() {
    let port = free_port();
    let before = BASE.replace(
        "[[mount]]",
        &format!("[[listen]]\naddress = \"0.0.0.0:{port}\"\n[[mount]]"),
    );
    let after = BASE.replace(
        "[[mount]]",
        &format!("[[listen]]\naddress = \"127.0.0.1:{port}\"\n[[mount]]"),
    );
    let srv = start(&before).await;
    let changes = reload(&srv, &after).await.unwrap();
    assert_eq!(
        applied(&changes, &format!("listen 127.0.0.1:{port}")),
        Some(true),
        "{changes:?}"
    );
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (h, _s) = head(addr, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
}

/// A typo in the address of the only listener must not take the server off the air: the old
/// listener stays until a reload can bind the new one.
#[tokio::test]
async fn a_moved_listener_that_cannot_bind_keeps_the_old_one() {
    let cfg = |addr: &str| format!("[[listen]]\naddress = \"{addr}\"\n");
    let port = free_port();
    let old: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let srv = start(&cfg(&old.to_string())).await;
    // TEST-NET-3 is on no interface; the same port first, then another one.
    for bad in [format!("203.0.113.7:{port}"), "203.0.113.7:8099".to_owned()] {
        let changes = reload(&srv, &cfg(&bad)).await.unwrap();
        assert_eq!(
            applied(&changes, &format!("listen {bad}")),
            Some(false),
            "{changes:?}"
        );
        let (h, _) = head(old, "GET /healthz HTTP/1.1\r\n\r\n").await;
        assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    }
    let changes = reload(&srv, &cfg("203.0.113.7:8098")).await.unwrap();
    let kept = changes
        .iter()
        .find(|c| c.what == format!("listen {old}"))
        .unwrap();
    assert!(!kept.applied && kept.detail.contains("kept"), "{changes:?}");
    // The right address: bound, and the old one goes.
    let new: SocketAddr = format!("127.0.0.2:{}", free_port()).parse().unwrap();
    reload(&srv, &cfg(&new.to_string())).await.unwrap();
    let (h, _) = head(new, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        TcpStream::connect(old).await.is_err(),
        "the old listener is gone"
    );
}

/// Filling `max_connections` through the public listener leaves places for sources, admins
/// and probes on listeners without the `listeners` role.
#[tokio::test]
async fn a_flood_on_the_public_listener_leaves_room_for_sources() {
    let srv = start(
        r#"
[limits]
max_listeners = 4
max_connections = 4
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "api"]
[[listen]]
address = "127.0.0.2:0"
roles = ["sources", "admin", "metrics"]
[[mount]]
path = "/live"
source_password_env = "PW"
"#,
    )
    .await;
    let (public, ingest) = (srv.addrs[0], srv.addrs[1]);
    let mut idle = Vec::new();
    for _ in 0..4 {
        idle.push(TcpStream::connect(public).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (h, _) = head(public, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(h.is_empty(), "the public listener is full: {h:?}");
    let (h, _src) = head(ingest, &format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n")).await;
    assert!(h.starts_with("HTTP/1.0 200 "), "{h}");
    let (h, mut m) = head(ingest, "GET /metrics HTTP/1.1\r\n\r\n").await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    let mut body = String::new();
    m.read_to_string(&mut body).await.unwrap();
    // Four idle ones, the source, and this request.
    assert!(body.contains("castomatrix_connections 6"), "{body}");
}

/// A reload's `source_idle_timeout` reaches a source that is already connected.
#[tokio::test]
async fn the_idle_timeout_changes_for_a_connected_source() {
    let srv = start(BASE).await;
    let mut src = source_on(srv.addrs[0], "/live", AUTH).await;
    mp3_to(&mut src, 10).await;
    wait_live(&srv.mounts, "/live").await;
    let new = BASE.replace(
        "[server]",
        "[limits]\nsource_idle_timeout = \"200ms\"\n[server]",
    );
    reload(&srv, &new).await.unwrap();
    // The read already waiting has the old limit; the next one has the new.
    mp3_to(&mut src, 10).await;
    for _ in 0..200 {
        if !srv.mounts.stats("/live").unwrap().source_connected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the old limit still holds");
}
