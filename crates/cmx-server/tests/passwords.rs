//! Passwords as Argon2id hashes over real sockets: every way to log
//! in, guesses in parallel, a flood of logins, and changing a password with a reload.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cmx_core::config::reload::Change;
use cmx_core::config::{Config, ListenAddress};
use cmx_core::password::hash;
use cmx_server::{ReloadRequest, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

const SOURCE: &str = "a-long-source-password";
const ADMIN: &str = "an-admin-password-123";
const META: &str = "a-metadata-password-1";

struct Srv {
    addr: SocketAddr,
    metrics: SocketAddr,
    secrets: PathBuf,
    config: Config,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
}

impl Drop for Srv {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.secrets);
    }
}

fn write_secrets(path: &Path, secrets: &[(&str, String)]) {
    let text: String = secrets
        .iter()
        .map(|(n, h)| format!("{n} = '{h}'\n"))
        .collect();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)).unwrap();
}

async fn start(test: &str, limits: &str) -> Srv {
    let secrets = std::env::temp_dir().join(format!("cmx-passwords-{test}-{}", std::process::id()));
    write_secrets(
        &secrets,
        &[
            ("PW", hash(SOURCE).unwrap()),
            ("ADMIN", hash(ADMIN).unwrap()),
            ("META", hash(META).unwrap()),
        ],
    );
    let config = Config::parse(&format!(
        r#"
[server]
admin_password_env = "ADMIN"
secrets_file = {secrets:?}
[limits]
{limits}
[defaults.mount]
metadata_rate_limit = "0s"
takeover = true
[[listen]]
address = "127.0.0.1:0"
[[listen]]
address = "127.0.0.2:0"
roles = ["metrics"]
[[mount]]
path = "/live"
source_password_env = "PW"
metadata_password_env = "META"
"#
    ))
    .unwrap();
    let server = Server::bind_with_env(config.clone(), |_| None)
        .await
        .unwrap();
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (addr, metrics) = (tcp(0), tcp(1));
    let (stop, rx) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    tokio::spawn(server.run_with_reload(
        async move {
            let _ = rx.await;
        },
        reloads,
    ));
    Srv {
        addr,
        metrics,
        secrets,
        config,
        reload,
        _stop: stop,
    }
}

fn basic(user: &str, pw: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::from("Authorization: Basic ");
    for c in format!("{user}:{pw}").as_bytes().chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out + "\r\n"
}

/// Sends `request` from `from` (Linux routes all of 127/8 to `lo`); the status, and the
/// connection to keep it open.
async fn send(addr: SocketAddr, from: &str, request: &str) -> (u16, TcpStream) {
    let sock = TcpSocket::new_v4().unwrap();
    sock.bind(format!("{from}:0").parse().unwrap()).unwrap();
    let mut s = sock.connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n") {
        let b = tokio::time::timeout(Duration::from_secs(20), s.read_u8())
            .await
            .expect("an answer within 20 s")
            .unwrap();
        head.push(b);
    }
    let head = String::from_utf8(head).unwrap();
    (head.split(' ').nth(1).unwrap().parse().unwrap(), s)
}

async fn source(addr: SocketAddr, from: &str, pw: &str) -> (u16, TcpStream) {
    let request = format!("PUT /live HTTP/1.1\r\n{}\r\n", basic("source", pw));
    send(addr, from, &request).await
}

async fn updinfo(addr: SocketAddr, user: &str, pw: &str) -> u16 {
    let request = format!(
        "GET /admin/metadata?mode=updinfo&mount=/live&song=x HTTP/1.0\r\n{}\r\n",
        basic(user, pw)
    );
    send(addr, "127.0.0.1", &request).await.0
}

async fn api(addr: SocketAddr, pw: &str) -> u16 {
    let request = format!(
        "POST /api/v1/mounts/live/metadata HTTP/1.1\r\nAuthorization: Bearer {pw}\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{{\"title\":\"x\"}}"
    );
    send(addr, "127.0.0.1", &request).await.0
}

async fn metric(srv: &Srv, name: &str) -> u64 {
    let mut s = TcpStream::connect(srv.metrics).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await.unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).await.unwrap();
    let line = text.lines().find(|l| l.starts_with(name)).expect(name);
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

async fn reload(srv: &Srv, config: Config) -> Result<Vec<Change>, String> {
    let (reply, answer) = oneshot::channel();
    srv.reload
        .send(ReloadRequest { config, reply })
        .await
        .unwrap();
    answer.await.unwrap()
}

const HASHES: &str = "castomatrix_password_hashes_total";

#[tokio::test]
async fn every_login_works_with_hashes_and_hashes_once() {
    let srv = start("every", "auth_max_failures = 0").await;
    let (status, _src) = source(srv.addr, "127.0.0.1", SOURCE).await;
    assert_eq!(status, 200);
    assert_eq!(metric(&srv, HASHES).await, 1);
    // The encoder's title updates use the password it connected with.
    for _ in 0..5 {
        assert_eq!(updinfo(srv.addr, "source", SOURCE).await, 200);
    }
    assert_eq!(metric(&srv, HASHES).await, 1);
    assert_eq!(updinfo(srv.addr, "admin", ADMIN).await, 200);
    assert_eq!(updinfo(srv.addr, "admin", ADMIN).await, 200);
    assert_eq!(metric(&srv, HASHES).await, 2);
    for _ in 0..2 {
        assert!((200..300).contains(&api(srv.addr, META).await));
    }
    assert!((200..300).contains(&api(srv.addr, SOURCE).await));

    // Right passwords in the wrong place, and wrong ones.
    assert_eq!(updinfo(srv.addr, "source", ADMIN).await, 401);
    assert_eq!(updinfo(srv.addr, "source", META).await, 401);
    assert_eq!(updinfo(srv.addr, "admin", SOURCE).await, 401);
    assert_eq!(updinfo(srv.addr, "nobody", SOURCE).await, 401);
    assert_eq!(api(srv.addr, ADMIN).await, 401);
    for wrong in [META, "", "a-long-source-passwor", "a-long-source-password "] {
        assert_eq!(source(srv.addr, "127.0.0.1", wrong).await.0, 401);
    }
    // No password at all costs no hash.
    let before = metric(&srv, HASHES).await;
    let anonymous = send(srv.addr, "127.0.0.1", "PUT /live HTTP/1.1\r\n\r\n").await;
    assert_eq!(anonymous.0, 401);
    assert_eq!(metric(&srv, HASHES).await, before);
}

/// Guesses that wait in the queue together must not all get an answer.
#[tokio::test]
async fn parallel_guesses_stop_at_the_lockout() {
    let srv = start("parallel", "auth_max_failures = 3").await;
    let mut guesses = JoinSet::new();
    for i in 0..12 {
        let addr = srv.addr;
        guesses.spawn(async move {
            source(addr, "127.0.0.9", &format!("wrong-guess-{i}"))
                .await
                .0
        });
    }
    let answers = guesses.join_all().await;
    let count = |s: u16| answers.iter().filter(|a| **a == s).count();
    assert_eq!((count(401), count(429)), (3, 9), "{answers:?}");
    assert_eq!(metric(&srv, HASHES).await, 3);
    assert_eq!(source(srv.addr, "127.0.0.9", SOURCE).await.0, 429);
}

/// Guesses from many addresses: the queue is bounded, and an encoder the server knows still gets
/// in at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_guesses_does_not_shut_out_a_known_encoder() {
    let srv = start("flood", "").await;
    let (status, _src) = source(srv.addr, "127.0.0.1", SOURCE).await;
    assert_eq!(status, 200);
    let mut flood = JoinSet::new();
    for i in 0..80 {
        let addr = srv.addr;
        flood.spawn(async move {
            source(addr, &format!("127.0.1.{}", i + 1), "wrong-guess-0")
                .await
                .0
        });
    }
    // Until the queue is full.
    while metric(&srv, "castomatrix_logins_refused_busy_total").await == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let (status, _again) = source(srv.addr, "127.0.0.1", SOURCE).await;
    assert_eq!(status, 200);
    assert_eq!(updinfo(srv.addr, "source", SOURCE).await, 200);
    let answers = flood.join_all().await;
    assert!(
        answers.iter().all(|a| matches!(a, 401 | 503)),
        "{answers:?}"
    );
    assert!(answers.contains(&401) && answers.contains(&503));
}

#[tokio::test]
async fn a_reload_changes_passwords_and_a_bad_file_changes_nothing() {
    let srv = start("reload", "auth_max_failures = 0").await;
    let (status, mut src) = source(srv.addr, "127.0.0.1", SOURCE).await;
    assert_eq!(status, 200);

    const NEW: &str = "the-new-source-password";
    let admin = hash(ADMIN).unwrap();
    write_secrets(
        &srv.secrets,
        &[("PW", hash(NEW).unwrap()), ("ADMIN", admin.clone())],
    );
    // Nothing happens before the reload.
    assert_eq!(updinfo(srv.addr, "source", NEW).await, 401);
    let changes = reload(&srv, srv.config.clone()).await.unwrap();
    let what: Vec<&str> = changes.iter().map(|c| c.what.as_str()).collect();
    assert_eq!(what, ["secret ADMIN", "secret META", "secret PW"]);
    assert!(changes.iter().all(|c| c.applied && !c.drops));
    assert!(!format!("{changes:?}").contains("argon2id"));

    // The connected source stays; new logins need the new password.
    src.write_all(&[0; 10]).await.unwrap();
    assert_eq!(updinfo(srv.addr, "source", NEW).await, 200);
    assert_eq!(updinfo(srv.addr, "source", SOURCE).await, 401);
    assert_eq!(api(srv.addr, META).await, 401);
    assert_eq!(updinfo(srv.addr, "admin", ADMIN).await, 200);

    // Refused as a whole: a password that isn't hashed, and a file others can read.
    write_secrets(&srv.secrets, &[("PW", "SuperSecretPw123".into())]);
    let e = reload(&srv, srv.config.clone()).await.unwrap_err();
    assert!(
        e.contains("not an Argon2id hash") && !e.contains("SuperSecret"),
        "{e}"
    );
    write_secrets(&srv.secrets, &[("PW", admin)]);
    std::fs::set_permissions(&srv.secrets, PermissionsExt::from_mode(0o644)).unwrap();
    let e = reload(&srv, srv.config.clone()).await.unwrap_err();
    assert!(e.contains("every user"), "{e}");
    assert_eq!(updinfo(srv.addr, "source", NEW).await, 200);
    assert_eq!(updinfo(srv.addr, "source", ADMIN).await, 401);
}
