//! Per-IP auth lockout over real sockets: wrong source and admin logins from one
//! address lock it out; other addresses and requests without credentials are unaffected.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::oneshot;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// `source:wrong-password-here`
const BAD_AUTH: &str = "Authorization: Basic c291cmNlOndyb25nLXBhc3N3b3JkLWhlcmU=\r\n";
/// `admin:an-admin-password-123`
const ADMIN: &str = "Authorization: Basic YWRtaW46YW4tYWRtaW4tcGFzc3dvcmQtMTIz\r\n";
/// `admin:not-the-admin-password`
const BAD_ADMIN: &str = "Authorization: Basic YWRtaW46bm90LXRoZS1hZG1pbi1wYXNzd29yZA==\r\n";

const UPDINFO: &str = "GET /admin/metadata?mode=updinfo&mount=/live&song=x HTTP/1.0\r\n";

async fn start(limits: &str) -> (SocketAddr, oneshot::Sender<()>) {
    let cfg = Config::parse(&format!(
        r#"
[server]
admin_password_env = "ADMIN"

[limits]
{limits}

[[listen]]
address = "127.0.0.1:0"

[[mount]]
path = "/live"
source_password_env = "PW"
"#
    ))
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| match v {
        "PW" => Some("a-long-source-password".into()),
        "ADMIN" => Some("an-admin-password-123".into()),
        _ => None,
    })
    .await
    .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (addr, tx)
}

const LIMITS: &str = "auth_max_failures = 3\nauth_failure_window = \"1m\"\nauth_lockout = \"2s\"";

/// Sends `request` from `from` (a loopback address; Linux routes all of 127/8 to `lo`) and
/// returns the response head.
async fn send(addr: SocketAddr, from: &str, request: &str) -> String {
    let sock = TcpSocket::new_v4().unwrap();
    sock.bind(format!("{from}:0").parse().unwrap()).unwrap();
    let mut s: TcpStream = sock.connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .expect("response within 5 s")
            .unwrap();
        if n == 0 {
            break;
        }
        head.push(b[0]);
    }
    String::from_utf8(head).unwrap()
}

async fn source(addr: SocketAddr, from: &str, auth: &str) -> String {
    send(addr, from, &format!("PUT /live HTTP/1.1\r\n{auth}\r\n")).await
}

fn status(head: &str) -> &str {
    head.split(' ').nth(1).unwrap_or("")
}

#[tokio::test]
async fn wrong_source_passwords_lock_the_address_out() {
    let (addr, _stop) = start(LIMITS).await;
    for _ in 0..3 {
        assert_eq!(status(&source(addr, "127.0.0.1", BAD_AUTH).await), "401");
    }
    // Locked out: even the right password is refused, and the reply says for how long.
    let head = source(addr, "127.0.0.1", AUTH).await;
    assert!(
        head.starts_with("HTTP/1.0 429 Too Many Requests\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nRetry-After: 2\r\n"), "{head}");
    // Another address is not.
    assert_eq!(status(&source(addr, "127.0.0.2", AUTH).await), "200");
}

#[tokio::test]
async fn requests_without_credentials_do_not_count() {
    let (addr, _stop) = start(LIMITS).await;
    for _ in 0..10 {
        assert_eq!(status(&source(addr, "127.0.0.1", "").await), "401");
        assert_eq!(
            status(&send(addr, "127.0.0.1", &format!("{UPDINFO}\r\n")).await),
            "401"
        );
    }
    assert_eq!(status(&source(addr, "127.0.0.1", AUTH).await), "200");
}

#[tokio::test]
async fn updinfo_and_source_failures_share_one_count() {
    let (addr, _stop) = start(LIMITS).await;
    let bad_admin = format!("{UPDINFO}{BAD_ADMIN}\r\n");
    let bad_pass = "GET /admin/metadata?mode=updinfo&mount=/live&song=x&pass=nope HTTP/1.0\r\n\r\n";
    assert_eq!(status(&send(addr, "127.0.0.1", &bad_admin).await), "401");
    assert_eq!(status(&send(addr, "127.0.0.1", bad_pass).await), "401");
    assert_eq!(status(&source(addr, "127.0.0.1", BAD_AUTH).await), "401");
    // The right admin password: 429, not the 400 it would get for the off-air mount.
    let head = send(addr, "127.0.0.1", &format!("{UPDINFO}{ADMIN}\r\n")).await;
    assert!(head.starts_with("HTTP/1.0 429 "), "{head}");
    let head = send(addr, "127.0.0.2", &format!("{UPDINFO}{ADMIN}\r\n")).await;
    assert_eq!(status(&head), "400", "{head}");
}

#[tokio::test]
async fn the_lockout_ends() {
    let (addr, _stop) = start(LIMITS).await;
    for _ in 0..3 {
        source(addr, "127.0.0.1", BAD_AUTH).await;
    }
    assert_eq!(status(&source(addr, "127.0.0.1", AUTH).await), "429");
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(status(&source(addr, "127.0.0.1", AUTH).await), "200");
}

#[tokio::test]
async fn zero_max_failures_turns_the_lockout_off() {
    let (addr, _stop) = start("auth_max_failures = 0").await;
    for _ in 0..20 {
        assert_eq!(status(&source(addr, "127.0.0.1", BAD_AUTH).await), "401");
    }
    assert_eq!(status(&source(addr, "127.0.0.1", AUTH).await), "200");
}
