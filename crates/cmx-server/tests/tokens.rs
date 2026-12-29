//! Access tokens over real sockets: made through the control socket, used by sources, `updinfo`
//! and the metadata API, and revoked while their source is on air.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use cmx_auth::{NewToken, Role, Store, Tokens, unix_now};
use cmx_core::config::{Config, ListenAddress};
use cmx_server::{ReloadRequest, Server};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const PASSWORD: &str = "a-long-source-password";

struct Srv {
    addr: SocketAddr,
    dir: PathBuf,
    config: Config,
    reload: mpsc::Sender<ReloadRequest>,
    stop: Option<oneshot::Sender<()>>,
    done: JoinHandle<()>,
}

impl Drop for Srv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cmx-tokens-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

async fn start(dir: PathBuf) -> Srv {
    let config = Config::parse(&format!(
        r#"
[server]
state_dir = {dir:?}
control_socket = {:?}
[limits]
auth_max_failures = 5
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
[[mount]]
path = "/live"
source_password_env = "PW"
[[mount]]
path = "/no-password"
[[mount]]
path = "/shared"
source_password_env = "PW"
takeover = "higher"
"#,
        dir.join("control.sock")
    ))
    .unwrap();
    let server = Server::bind_with_env(config.clone(), |v| (v == "PW").then(|| PASSWORD.into()))
        .await
        .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let (stop, rx) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    let done = tokio::spawn(server.run_with_reload(
        async move {
            let _ = rx.await;
        },
        reloads,
    ));
    Srv {
        addr,
        dir,
        config,
        reload,
        stop: Some(stop),
        done,
    }
}

impl Srv {
    /// A request on the control socket: the status and the JSON answer.
    async fn control(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        let mut s = UnixStream::connect(self.dir.join("control.sock"))
            .await
            .unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    /// Makes a token; its ID and text.
    async fn make(&self, body: Value) -> (String, String) {
        let (status, made) = self
            .control("POST", "/api/v1/tokens", &body.to_string())
            .await;
        assert_eq!(status, 201, "{made}");
        let text = |k: &str| made[k].as_str().unwrap().to_owned();
        (text("id"), text("token"))
    }

    async fn http(&self, request: String) -> String {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        let _ = s.read_to_end(&mut answer).await;
        String::from_utf8_lossy(&answer).into_owned()
    }

    async fn title(&self, mount: &str, token: &str) -> u16 {
        let body = r#"{"title":"T"}"#;
        let r = self
            .http(format!(
                "POST /api/v1/mounts{mount}/metadata HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ))
            .await;
        status(&r)
    }

    async fn updinfo(&self, mount: &str, token: &str) -> u16 {
        let r = self
            .http(format!(
                "GET /admin/metadata?mode=updinfo&mount={mount}&song=x&pass={token} HTTP/1.0\r\n\r\n"
            ))
            .await;
        status(&r)
    }

    /// Connects a source; the status it gets, and the connection.
    async fn publish(&self, mount: &str, user: &str, password: &str) -> (u16, TcpStream) {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let login = base64(&format!("{user}:{password}"));
        let head = format!(
            "SOURCE {mount} HTTP/1.0\r\nAuthorization: Basic {login}\r\nContent-Type: audio/mpeg\r\n\r\n"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.unwrap();
        (status(&String::from_utf8_lossy(&buf[..n])), s)
    }
}

fn status(answer: &str) -> u16 {
    answer
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status: {answer:?}"))
}

fn base64(text: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in text.as_bytes().chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// True if the server closes this connection within a second.
async fn closes(s: &mut TcpStream) -> bool {
    let mut buf = [0u8; 256];
    let end = async { while s.read(&mut buf).await.is_ok_and(|n| n > 0) {} };
    tokio::time::timeout(Duration::from_secs(1), end)
        .await
        .is_ok()
}

#[tokio::test]
async fn a_token_does_what_its_role_and_mounts_allow() {
    let srv = start(dir("roles")).await;
    let source = json!({ "name": "Ana", "role": "source", "mounts": ["/live", "/no-password"] });
    let (_, ana) = srv.make(source).await;
    let titles = json!({ "name": "Playout", "role": "metadata", "mounts": ["/live"] });
    let (_, playout) = srv.make(titles).await;
    let (_, viewer) = srv.make(json!({ "name": "V", "role": "viewer" })).await;

    // On a mount without a password, too, and whatever the user name.
    let (code, _other) = srv.publish("/no-password", "ana", &ana).await;
    assert_eq!(code, 200);
    let (code, _src) = srv.publish("/live", "source", &ana).await;
    assert_eq!(code, 200);
    assert_eq!(srv.title("/live", &ana).await, 200);
    assert_eq!(srv.title("/live", &playout).await, 200);
    assert_eq!(srv.updinfo("/live", &playout).await, 200);
    assert_eq!(srv.updinfo("/no-password", &playout).await, 401);
    assert_eq!(srv.title("/live", &viewer).await, 401);
    assert_eq!(srv.publish("/live", "source", &playout).await.0, 401);
    // Of its own mounts it is told the truth; the password goes on working.
    assert_eq!(srv.title("/live", PASSWORD).await, 200);

    let (code, list) = srv.control("GET", "/api/v1/tokens", "").await;
    assert_eq!(code, 200);
    let names: Vec<_> = list["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (t["name"].as_str().unwrap(), t["last_used"].is_string()))
        .collect();
    assert_eq!(names.len(), 3);
    assert!(names.contains(&("Ana", true)) && names.contains(&("V", false)));
    let text = list.to_string();
    for token in [&ana, &playout, &viewer] {
        assert!(!text.contains(token.rsplit('_').next().unwrap()));
    }
}

#[tokio::test]
async fn revoking_a_token_ends_its_source_and_nobody_elses() {
    let srv = start(dir("revoke")).await;
    let (id, ana) = srv
        .make(json!({ "name": "Ana", "role": "source", "mounts": ["/live"] }))
        .await;
    let (_, ben) = srv
        .make(json!({ "name": "Ben", "role": "source", "mounts": ["/no-password"] }))
        .await;
    let (_, mut a) = srv.publish("/live", "source", &ana).await;
    let (_, mut b) = srv.publish("/no-password", "source", &ben).await;

    let began = Instant::now();
    let (code, done) = srv
        .control("DELETE", &format!("/api/v1/tokens/{id}"), "")
        .await;
    assert_eq!((code, &done["sources_ended"]), (200, &json!(["/live"])));
    assert!(closes(&mut a).await);
    assert!(began.elapsed() < Duration::from_secs(1));
    assert!(!closes(&mut b).await, "another token's source stays");

    assert_eq!(srv.publish("/live", "source", &ana).await.0, 401);
    let (code, gone) = srv
        .control("DELETE", &format!("/api/v1/tokens/{id}"), "")
        .await;
    assert_eq!((code, &gone["error"]), (404, &json!("unknown_token")));
    // The mount is free again.
    assert_eq!(srv.publish("/live", "source", PASSWORD).await.0, 200);
}

#[tokio::test]
async fn a_source_with_a_higher_priority_takes_over() {
    let srv = start(dir("priority")).await;
    let dj = |name: &str, priority: Value| {
        let mut body = json!({ "name": name, "role": "source", "mounts": ["/shared", "/live"] });
        if !priority.is_null() {
            body["priority"] = priority;
        }
        body
    };
    let (_, auto) = srv.make(dj("AutoDJ", json!(10))).await;
    let (ana_id, ana) = srv.make(dj("Ana", Value::Null)).await;
    let (_, manager) = srv.make(dj("Manager", json!(90))).await;

    let (code, mut a) = srv.publish("/shared", "source", &auto).await;
    assert_eq!(code, 200);
    // A password counts as 50.
    let (code, mut b) = srv.publish("/shared", "source", PASSWORD).await;
    assert_eq!(code, 200);
    assert!(closes(&mut a).await);
    // Often, as an encoder does that keeps trying: right logins, so no lockout.
    for _ in 0..8 {
        assert_eq!(srv.publish("/shared", "source", &auto).await.0, 403);
        assert_eq!(srv.publish("/shared", "source", &ana).await.0, 403);
    }
    assert!(!closes(&mut b).await);

    // Raised while she waits, and again while she is on air.
    let path = format!("/api/v1/tokens/{ana_id}");
    let (code, shown) = srv.control("PATCH", &path, r#"{"priority":60}"#).await;
    assert_eq!((code, &shown["priority"]), (200, &json!(60)));
    let (code, mut c) = srv.publish("/shared", "source", &ana).await;
    assert_eq!(code, 200);
    assert!(closes(&mut b).await);
    srv.control("PATCH", &path, r#"{"priority":90}"#).await;
    assert_eq!(srv.publish("/shared", "source", &manager).await.0, 403);
    srv.control("PATCH", &path, r#"{"priority":89}"#).await;
    let (code, d) = srv.publish("/shared", "source", &manager).await;
    assert_eq!(code, 200);
    assert!(closes(&mut c).await);
    drop(d);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(srv.publish("/shared", "source", &auto).await.0, 200);

    // Without `takeover`, no priority helps.
    let (code, _low) = srv.publish("/live", "source", &auto).await;
    assert_eq!(code, 200);
    assert_eq!(srv.publish("/live", "source", &manager).await.0, 403);
}

/// The encoder's network went away without a goodbye: it needn't wait for the idle timeout.
#[tokio::test]
async fn a_dj_gets_back_in_after_a_lost_connection() {
    let srv = start(dir("lost")).await;
    let (_, ana) = srv
        .make(json!({ "name": "Ana", "role": "source", "mounts": ["/live"] }))
        .await;
    let (_, ben) = srv
        .make(json!({ "name": "Ben", "role": "source", "mounts": ["/live"], "priority": 99 }))
        .await;
    let (code, mut lost) = srv.publish("/live", "source", &ana).await;
    assert_eq!(code, 200);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    // As long as something arrives, a second encoder with her token stays out.
    lost.write_all(&[0; 10]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    assert_eq!(srv.publish("/live", "source", &ana).await.0, 403);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(srv.publish("/live", "source", &ben).await.0, 403);
    assert_eq!(srv.publish("/live", "source", PASSWORD).await.0, 403);
    assert_eq!(srv.publish("/live", "source", &ana).await.0, 200);
    assert!(closes(&mut lost).await);
}

#[tokio::test]
async fn wrong_tokens_count_towards_the_lockout_and_get_the_same_answer() {
    let srv = start(dir("lockout")).await;
    let (id, _) = srv
        .make(json!({ "name": "Ana", "role": "source", "mounts": ["/live"] }))
        .await;
    let (_, titles) = srv
        .make(json!({ "name": "P", "role": "metadata", "mounts": ["/live"] }))
        .await;
    let ask = |password: String| {
        srv.http(format!(
            "SOURCE /live HTTP/1.0\r\nAuthorization: Basic {}\r\n\r\n",
            base64(&format!("source:{password}"))
        ))
    };
    // A wrong secret, no such token, not allowed here, a wrong password.
    let wrong = [
        format!("cmxt_{id}_{}", "0".repeat(32)),
        format!("cmxt_00000000_{}", "0".repeat(32)),
        titles,
        "a-wrong-password".to_owned(),
    ];
    let mut answers = Vec::new();
    for w in wrong {
        answers.push(ask(w).await);
    }
    assert_eq!(status(&answers[0]), 401);
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    ask("once-more-wrong".into()).await;
    assert_eq!(status(&ask(PASSWORD.into()).await), 429);
}

/// Its token runs out while a DJ is on air: the show and its titles go on, the next one doesn't.
#[tokio::test]
async fn a_show_goes_on_when_its_token_expires() {
    let srv = start(dir("expiry")).await;
    let (_, ana) = srv
        .make(json!({ "name": "Ana", "role": "source", "mounts": ["/live"], "expires_in": 2 }))
        .await;
    let (code, mut src) = srv.publish("/live", "source", &ana).await;
    assert_eq!(code, 200);
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    assert_eq!(srv.title("/live", &ana).await, 200);
    assert_eq!(srv.updinfo("/live", &ana).await, 200);
    assert!(!closes(&mut src).await);
    drop(src);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(srv.title("/live", &ana).await, 401);
    assert_eq!(srv.publish("/live", "source", &ana).await.0, 401);
}

#[tokio::test]
async fn the_control_socket_says_what_is_wrong() {
    let srv = start(dir("control")).await;
    let mode = std::fs::metadata(srv.dir.join("control.sock"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    for (body, code) in [
        ("{", "invalid_json"),
        (r#"{"name":"x","role":"root"}"#, "invalid_json"),
        (r#"{"name":"x","role":"admin","ip":"1"}"#, "invalid_json"),
        (r#"{"name":"x","role":"source"}"#, "invalid_field"),
        (r#"{"name":"","role":"admin"}"#, "invalid_field"),
        (
            r#"{"name":"x","role":"source","mounts":["live"]}"#,
            "invalid_field",
        ),
        (
            r#"{"name":"x","role":"admin","expires_in":0}"#,
            "invalid_field",
        ),
        (
            r#"{"name":"x","role":"admin","expires_in":99999999999999}"#,
            "invalid_field",
        ),
        (
            r#"{"name":"x","role":"admin","priority":101}"#,
            "invalid_field",
        ),
        (
            r#"{"name":"x","role":"viewer","priority":50}"#,
            "invalid_field",
        ),
        (
            r#"{"name":"x","role":"admin","priority":300}"#,
            "invalid_json",
        ),
    ] {
        let (status, answer) = srv.control("POST", "/api/v1/tokens", body).await;
        assert_eq!(
            (status, answer["error"].as_str()),
            (400, Some(code)),
            "{body}"
        );
    }
    let (id, _) = srv.make(json!({ "name": "x", "role": "viewer" })).await;
    for (id, body, expected) in [
        (&*id, r#"{"priority":80}"#, (400, "invalid_field")),
        (&*id, r#"{"name":"y"}"#, (400, "invalid_json")),
        (&*id, "", (400, "invalid_json")),
        ("00000000", r#"{"priority":80}"#, (404, "unknown_token")),
    ] {
        let path = format!("/api/v1/tokens/{id}");
        let (status, answer) = srv.control("PATCH", &path, body).await;
        assert_eq!((status, answer["error"].as_str().unwrap()), expected);
    }
    assert_eq!(srv.control("GET", "/status-json.xsl", "").await.0, 404);
    // Over the network, not without a token.
    let r = srv
        .http("GET /api/v1/tokens HTTP/1.1\r\nHost: localhost\r\n\r\n".into())
        .await;
    assert_eq!(status(&r), 401);
    let r = srv
        .http("DELETE /api/v1/tokens/7KQ2M9XA HTTP/1.1\r\nHost: localhost\r\n\r\n".into())
        .await;
    assert_eq!(status(&r), 401, "{r}");
}

/// A damaged state file: on air with the passwords, not ready, and well again after a reload.
#[tokio::test]
async fn a_damaged_state_file_stops_tokens_and_nothing_else() {
    let dir = dir("damaged");
    let token = {
        let tokens = Tokens::load(Store::open(&dir).unwrap()).unwrap();
        let new = NewToken {
            name: "Ana".into(),
            role: Role::Source,
            mounts: vec!["/live".into()],
            expires: None,
            priority: None,
        };
        let (_, secret) = tokens.create(new, unix_now()).unwrap();
        secret.reveal().to_owned()
    };
    let file = dir.join("state.redb");
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"not a database").unwrap();

    let srv = start(dir).await;
    let ready = || srv.http("GET /readyz HTTP/1.1\r\n\r\n".into());
    assert_eq!(status(&ready().await), 503);
    // More often than the lockout allows: a right token must not lock its DJ out.
    for _ in 0..8 {
        assert_eq!(srv.publish("/live", "source", &token).await.0, 503);
    }
    let (code, src) = srv.publish("/live", "source", PASSWORD).await;
    assert_eq!(code, 200);
    drop(src);
    let (code, answer) = srv.control("GET", "/api/v1/tokens", "").await;
    assert_eq!((code, &answer["error"]), (503, &json!("no_state_file")));
    assert_eq!(std::fs::read(&file).unwrap(), b"not a database");

    std::fs::write(&file, good).unwrap();
    let (reply, answer) = oneshot::channel();
    let config = srv.config.clone();
    srv.reload
        .send(ReloadRequest { config, reply })
        .await
        .unwrap();
    answer.await.unwrap().unwrap();
    assert_eq!(status(&ready().await), 200);
    assert_eq!(srv.publish("/live", "source", &token).await.0, 200);
}

#[tokio::test]
async fn tokens_and_their_last_use_outlive_a_restart() {
    let mut srv = start(dir("restart")).await;
    let (id, ana) = srv
        .make(json!({ "name": "Ana", "role": "source", "mounts": ["/live"] }))
        .await;
    assert_eq!(srv.publish("/live", "source", &ana).await.0, 200);
    let socket = srv.dir.join("control.sock");
    let _ = srv.stop.take().unwrap().send(());
    (&mut srv.done).await.unwrap();
    assert!(!socket.exists());

    // The connection's task may still hold the file for a moment.
    let mut tries = 0;
    let tokens = loop {
        match Store::open(&srv.dir).and_then(Tokens::load) {
            Ok(t) => break t,
            Err(e) if tries == 50 => panic!("{e}"),
            Err(_) => tries += 1,
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(tokens.get(&id).unwrap().last_used().is_some());
}
