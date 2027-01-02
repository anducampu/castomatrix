//! The audit log over real sockets: each thing that happens is one right line, with who, from
//! where and on which mount, and no secret gets into it.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use cmx_core::config::{Config, ListenAddress};
use cmx_server::{ReloadRequest, Server};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const PASSWORD: &str = "a-long-source-password";
/// `source:a-long-source-password`
const BASIC: &str = "Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=";

struct Srv {
    addr: SocketAddr,
    dir: PathBuf,
    config: String,
    reload: mpsc::Sender<ReloadRequest>,
    stop: Option<oneshot::Sender<()>>,
    done: Option<JoinHandle<()>>,
}

impl Drop for Srv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start(test: &str, more: &str) -> Srv {
    let dir = std::env::temp_dir().join(format!("cmx-audit-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let config = format!(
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
takeover = "higher"
[[mount]]
path = "/other"
source_password_env = "PW"
{more}
"#,
        dir.join("control.sock")
    );
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), |v| {
        (v == "PW").then(|| PASSWORD.into())
    })
    .await
    .unwrap()
    .with_loader({
        let file = dir.join("config.toml");
        std::fs::write(&file, &config).unwrap();
        move || Config::load(&file).map_err(|e| e.to_string())
    });
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let (stop, rx) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    let run = server.run_with_reload(
        async move {
            let _ = rx.await;
        },
        reloads,
    );
    Srv {
        addr,
        dir,
        config,
        reload,
        stop: Some(stop),
        done: Some(tokio::spawn(run)),
    }
}

impl Srv {
    /// A connection from one of this machine's addresses.
    async fn connect(&self, from: &str) -> TcpStream {
        let s = TcpSocket::new_v4().unwrap();
        s.bind(format!("{from}:0").parse().unwrap()).unwrap();
        s.connect(self.addr).await.unwrap()
    }

    async fn ask(
        &self,
        from: &str,
        method: &str,
        path: &str,
        auth: &str,
        body: &str,
    ) -> (u16, String) {
        let s = self.connect(from).await;
        exchange(s, method, path, auth, body).await
    }

    async fn local(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        let s = UnixStream::connect(self.dir.join("control.sock")).await;
        let (status, body) = exchange(s.unwrap(), method, path, "", body).await;
        (status, serde_json::from_str(&body).unwrap())
    }

    async fn token(&self, name: &str, role: &str, priority: Option<u8>) -> (String, String) {
        let mut new = json!({ "name": name, "role": role });
        if role == "source" {
            new["mounts"] = json!(["/live"]);
            new["priority"] = json!(priority);
        }
        let (status, made) = self.local("POST", "/api/v1/tokens", &new.to_string()).await;
        assert_eq!(status, 201, "{made}");
        let text = |k: &str| made[k].as_str().unwrap().to_owned();
        (text("id"), text("token"))
    }

    /// Starts a source and sends some audio. `None`: it was refused.
    async fn source(&self, from: &str, mount: &str, auth: &str) -> Option<TcpStream> {
        let mut s = self.connect(from).await;
        let head = format!(
            "SOURCE {mount} HTTP/1.0\r\nAuthorization: {auth}\r\nContent-Type: audio/mpeg\r\n\r\n"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        let mut answer = [0; 512];
        let n = s.read(&mut answer).await.unwrap();
        if !answer[..n].starts_with(b"HTTP/1.0 200") {
            return None;
        }
        let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
        frame.resize(417, 0x55);
        s.write_all(&frame.repeat(20)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        Some(s)
    }

    /// Lines as the files have them, the oldest first.
    fn lines(&self) -> Vec<Value> {
        let mut files: Vec<_> = std::fs::read_dir(self.dir.join("audit"))
            .map(|d| d.map(|f| f.unwrap().path()).collect())
            .unwrap_or_default();
        files.sort();
        let text: String = files
            .iter()
            .map(|f| std::fs::read_to_string(f).unwrap())
            .collect();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// Waits for so many lines of this event.
    async fn wait_for(&self, event: &str, count: usize) -> Vec<Value> {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let found: Vec<_> = self
                .lines()
                .into_iter()
                .filter(|l| l["event"] == event)
                .collect();
            if found.len() >= count {
                return found;
            }
            assert!(Instant::now() < end, "{event}: {found:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(&mut self) -> Vec<Value> {
        self.stop.take().unwrap().send(()).unwrap();
        self.done.take().unwrap().await.unwrap();
        self.lines()
    }
}

async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    method: &str,
    path: &str,
    auth: &str,
    body: &str,
) -> (u16, String) {
    let auth = match auth {
        "" => String::new(),
        a => format!("Authorization: {a}\r\n"),
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = s.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, body.to_owned())
}

fn basic(token: &str) -> String {
    use std::fmt::Write;
    let text = format!("source:{token}");
    // Base64, without a crate for it.
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::from("Basic ");
    for three in text.as_bytes().chunks(3) {
        let n = three.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - three.len()));
        for i in 0..4 {
            if i <= three.len() {
                let digit = DIGITS[(n >> (18 - 6 * i) & 63) as usize];
                write!(out, "{}", char::from(digit)).unwrap();
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The parts of a line that say what happened, without times and numbers of bytes.
fn short(line: &Value) -> Value {
    let mut line = line.clone();
    let o = line.as_object_mut().unwrap();
    assert_eq!(o.remove("v"), Some(json!(1)));
    let at = o.remove("at").unwrap();
    assert!(at.as_str().unwrap().ends_with('Z'));
    for key in ["since", "duration_ms", "version"] {
        o.remove(key);
    }
    line
}

#[tokio::test]
async fn each_thing_that_happens_is_one_line() {
    let mut srv = start("each", "").await;
    let (ana, ana_token) = srv.token("DJ Ana", "source", Some(60)).await;
    let (auto, auto_token) = srv.token("AutoDJ", "source", Some(10)).await;
    let (boss, boss_token) = srv.token("Studio", "admin", None).await;
    let boss_auth = format!("Bearer {boss_token}");
    let by = |id: &str, name: &str| json!({ "kind": "token", "id": id, "name": name });
    let (ana_by, auto_by, boss_by) = (by(&ana, "DJ Ana"), by(&auto, "AutoDJ"), by(&boss, "Studio"));

    // AutoDJ, replaced by Ana, tries to come back; Ana is ended by the studio.
    let first = srv
        .source("127.0.0.10", "/live", &basic(&auto_token))
        .await
        .unwrap();
    let second = srv
        .source("127.0.0.11", "/live", &basic(&ana_token))
        .await
        .unwrap();
    srv.wait_for("source_disconnected", 1).await;
    drop(first);
    assert!(
        srv.source("127.0.0.10", "/live", &basic(&auto_token))
            .await
            .is_none()
    );
    let mut listener = srv.connect("127.0.0.77").await;
    listener
        .write_all(b"GET /live?session=session-1 HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    assert!(listener.read(&mut [0; 64]).await.unwrap() > 0);
    let from = "127.0.0.20";
    let (status, _) = srv
        .ask(
            from,
            "DELETE",
            "/api/v1/listeners/session-1",
            &boss_auth,
            "",
        )
        .await;
    assert_eq!(status, 200);
    let (status, _) = srv
        .ask(from, "DELETE", "/api/v1/mounts/live/source", &boss_auth, "")
        .await;
    assert_eq!(status, 200);
    srv.wait_for("source_disconnected", 2).await;
    drop(second);

    // With the password, and gone by itself.
    let source = srv.source("127.0.0.12", "/other", BASIC).await.unwrap();
    drop(source);
    srv.wait_for("source_disconnected", 3).await;

    // Tokens: changed, and revoked while on air.
    let path = format!("/api/v1/tokens/{auto}");
    let (status, _) = srv
        .ask(from, "PATCH", &path, &boss_auth, r#"{"priority":20}"#)
        .await;
    assert_eq!(status, 200);
    let source = srv
        .source("127.0.0.10", "/live", &basic(&auto_token))
        .await
        .unwrap();
    let (status, _) = srv.local("DELETE", &path, "").await;
    assert_eq!(status, 200);
    srv.wait_for("source_disconnected", 4).await;
    drop(source);
    let mut s = UnixStream::connect(srv.dir.join("control.sock"))
        .await
        .unwrap();
    s.write_all(b"GET /state HTTP/1.1\r\n\r\n").await.unwrap();
    s.read_to_end(&mut Vec::new()).await.unwrap();

    // Reloads: through the API, refused, a bad file, by signal, and one that only looks.
    let file = srv.dir.join("config.toml");
    let reload = |body: &'static str| srv.ask(from, "POST", "/api/v1/reload", &boss_auth, body);
    std::fs::write(
        &file,
        srv.config
            .replace("auth_max_failures = 5", "auth_max_failures = 6"),
    )
    .unwrap();
    assert_eq!(reload(r#"{"dry_run":true}"#).await.0, 200);
    assert_eq!(reload("").await.0, 200);
    std::fs::write(&file, "nonsense = 1").unwrap();
    assert_eq!(reload("").await.0, 400);
    let (reply, answer) = oneshot::channel();
    let config = Config::parse(&srv.config).unwrap();
    srv.reload
        .send(ReloadRequest { config, reply })
        .await
        .unwrap();
    answer.await.unwrap().unwrap();
    let last = srv.source("127.0.0.12", "/other", BASIC).await.unwrap();
    let gone = srv.config.replace(
        "[[mount]]\npath = \"/other\"\nsource_password_env = \"PW\"\n",
        "",
    );
    std::fs::write(&file, gone).unwrap();
    assert_eq!(reload("").await.0, 409);

    let lines = srv.stop().await;
    drop(last);
    let count = |line: &Value| line["event"] == "token_used";
    let done: Vec<Value> = lines.iter().filter(|l| !count(l)).map(short).collect();
    let made = |id: &str, name: &str, role: &str| json!({ "event": "token_created", "by": { "kind": "local" }, "token": { "id": id, "name": name }, "role": role });
    let with = |mut a: Value, b: Value| {
        a.as_object_mut()
            .unwrap()
            .extend(b.as_object().unwrap().clone());
        a
    };
    let source = |event: &str, by: &Value, address: &str| json!({ "event": event, "mount": "/live", "by": by, "address": address });
    let sent = json!({ "bytes": 8340, "codec": "mp3" });
    let password = json!({ "event": "source_connected", "mount": "/other", "by": { "kind": "password" }, "address": "127.0.0.12" });
    let password_end = with(
        with(password.clone(), sent.clone()),
        json!({ "event": "source_disconnected" }),
    );
    let boss_did = |event: &str| json!({ "event": event, "by": boss_by, "address": from });
    let setting = |detail: &str| json!([{ "setting": "limits.auth_max_failures", "detail": detail, "applied": true, "drops": false }]);
    let expected = [
        json!({ "event": "server_started", "by": { "kind": "server" } }),
        with(
            made(&ana, "DJ Ana", "source"),
            json!({ "mounts": ["/live"], "priority": 60 }),
        ),
        with(
            made(&auto, "AutoDJ", "source"),
            json!({ "mounts": ["/live"], "priority": 10 }),
        ),
        // An admin may publish too.
        with(made(&boss, "Studio", "admin"), json!({ "priority": 50 })),
        with(
            source("source_connected", &auto_by, "127.0.0.10"),
            json!({ "priority": 10 }),
        ),
        with(
            with(
                source("source_disconnected", &auto_by, "127.0.0.10"),
                sent.clone(),
            ),
            json!({ "reason": "replaced" }),
        ),
        with(
            source("source_replaced", &ana_by, "127.0.0.11"),
            json!({ "source": auto_by }),
        ),
        with(
            source("source_connected", &ana_by, "127.0.0.11"),
            json!({ "priority": 60 }),
        ),
        with(
            source("source_refused", &auto_by, "127.0.0.10"),
            json!({ "reason": "mount_in_use", "source": ana_by }),
        ),
        with(
            boss_did("listener_ended"),
            json!({ "mount": "/live", "listener": "session-1", "connections": 1 }),
        ),
        with(
            boss_did("source_ended"),
            json!({ "mount": "/live", "source": ana_by }),
        ),
        with(
            with(
                source("source_disconnected", &ana_by, "127.0.0.11"),
                sent.clone(),
            ),
            json!({ "reason": "ended" }),
        ),
        with(password.clone(), json!({ "priority": 50 })),
        with(password_end.clone(), json!({ "reason": "closed" })),
        with(
            boss_did("token_changed"),
            json!({ "token": { "id": auto, "name": "AutoDJ" }, "priority": 20 }),
        ),
        with(
            source("source_connected", &auto_by, "127.0.0.10"),
            json!({ "priority": 20 }),
        ),
        with(
            with(source("source_disconnected", &auto_by, "127.0.0.10"), sent),
            json!({ "reason": "token_revoked" }),
        ),
        json!({ "event": "token_revoked", "by": { "kind": "local" }, "token": { "id": auto, "name": "AutoDJ" }, "mounts": ["/live"] }),
        with(boss_did("reloaded"), json!({ "changes": setting("5 → 6") })),
        with(
            boss_did("reload_refused"),
            json!({ "reason": "invalid_config", "detail": "invalid config" }),
        ),
        json!({ "event": "reloaded", "by": { "kind": "signal" }, "changes": setting("6 → 5") }),
        with(password, json!({ "priority": 50 })),
        with(
            boss_did("reload_refused"),
            json!({ "reason": "would_disconnect", "changes": [{
            "setting": "mount /other", "applied": true, "drops": true,
            "detail": "removed: its source, listeners and metadata clients are disconnected (0 listener(s), 0 metadata client(s), a source)" }] }),
        ),
        json!({ "event": "server_stopped", "by": { "kind": "server" } }),
    ];
    for e in &expected {
        let same = |all: &[Value]| all.iter().filter(|l| *l == e).count();
        assert_eq!(same(&done), same(&expected), "{e:#}\nin {done:#?}");
    }
    // What was on air when the server stopped has no summary.
    let mut cut_off = password_end;
    cut_off["reason"] = json!("server_stopped");
    for key in ["bytes", "codec"] {
        cut_off.as_object_mut().unwrap().remove(key);
    }
    assert!(done.contains(&cut_off), "{done:#?}");
    // The copy's size changes with the library.
    let copied: Vec<_> = done
        .iter()
        .filter(|l| l["event"] == "state_copied")
        .collect();
    assert!(
        copied.len() == 1 && copied[0]["bytes"].as_u64() > Some(1000),
        "{copied:?}"
    );
    assert_eq!(done.len(), expected.len() + 2, "{done:#?}");
    // The dry run.
    let used: Vec<Value> = lines.iter().filter(|l| count(l)).map(short).collect();
    assert_eq!(
        used,
        [with(
            boss_did("token_used"),
            json!({ "used_for": "view", "count": 1 })
        )]
    );
    let ended: Vec<_> = lines
        .iter()
        .filter_map(|l| l["duration_ms"].as_u64())
        .collect();
    assert!(
        ended.len() == 5 && ended.iter().all(|ms| (50..20_000).contains(ms)),
        "{ended:?}"
    );
}

#[tokio::test]
async fn logins_and_uses_are_counted() {
    let mut srv = start("counted", "").await;
    let (id, admin) = srv.token("Panel", "admin", None).await;
    let (dj, source) = srv.token("DJ", "source", Some(50)).await;
    let (viewer, view) = srv.token("Screen", "viewer", None).await;
    let bearer = |t: &str| format!("Bearer {t}");
    let title = r#"{"title":"T"}"#;
    // A dashboard.
    for _ in 0..12 {
        let (status, _) = srv
            .ask("127.0.0.30", "GET", "/api/v1/mounts", &bearer(&admin), "")
            .await;
        assert_eq!(status, 200);
    }
    for path in [
        "/api/v1/tokens",
        "/api/v1/mounts/live/listeners",
        "/api/v1/audit",
    ] {
        assert_eq!(
            srv.ask("127.0.0.30", "GET", path, &bearer(&admin), "")
                .await
                .0,
            200
        );
    }
    let (status, _) = srv
        .ask(
            "127.0.0.31",
            "DELETE",
            "/api/v1/mounts/live/source",
            &bearer(&admin),
            "",
        )
        .await;
    assert_eq!(status, 404);
    // Invented mounts are not told apart.
    for n in 0..7 {
        let path = format!("/api/v1/mounts/no-such-{n}/listeners");
        let (status, _) = srv
            .ask("127.0.0.33", "GET", &path, &bearer(&admin), "")
            .await;
        assert_eq!(status, 404);
    }
    // Titles, through both ways.
    for n in 0..3 {
        let path = "/api/v1/mounts/live/metadata";
        let (status, _) = srv
            .ask("127.0.0.32", "POST", path, &bearer(&source), title)
            .await;
        assert_eq!(status, 409, "no source");
        let song = format!("/admin/metadata?mode=updinfo&mount=/live&song={n}");
        srv.ask("127.0.0.32", "GET", &song, &basic(&source), "")
            .await;
    }
    // Refused: a password, sent as the user name too; a token for something else; one that is unknown.
    let user_too = "Basic d3JvbmctcGFzc3dvcmQtMTp3cm9uZy1wYXNzd29yZC0x";
    for _ in 0..3 {
        assert!(srv.source("127.0.0.40", "/live", user_too).await.is_none());
    }
    assert!(
        srv.source("127.0.0.41", "/other", &basic(&source))
            .await
            .is_none()
    );
    let (status, _) = srv
        .ask("127.0.0.42", "GET", "/api/v1/tokens", &bearer(&view), "")
        .await;
    assert_eq!(status, 403);
    let unknown = format!("cmxt_00000000_{}", "7".repeat(32));
    for _ in 0..5 {
        let (status, _) = srv
            .ask(
                "127.0.0.43",
                "GET",
                "/api/v1/mounts/no-such",
                &bearer(&unknown),
                "",
            )
            .await;
        assert_eq!(status, 401);
    }
    // Without a login, and while locked out: nothing.
    assert_eq!(
        srv.ask("127.0.0.44", "GET", "/api/v1/tokens", "", "")
            .await
            .0,
        401
    );
    assert_eq!(
        srv.ask("127.0.0.43", "GET", "/api/v1/tokens", &bearer(&admin), "")
            .await
            .0,
        429
    );

    let lines = srv.stop().await;
    let counted: Vec<Value> = lines
        .iter()
        .filter(|l| !l["count"].is_null())
        .map(short)
        .collect();
    let by = |id: &str, name: &str| json!({ "kind": "token", "id": id, "name": name });
    let expected = [
        json!({ "event": "token_used", "by": by(&id, "Panel"), "address": "127.0.0.30", "used_for": "view", "count": 12 }),
        json!({ "event": "token_used", "by": by(&id, "Panel"), "address": "127.0.0.30", "used_for": "tokens", "count": 1 }),
        json!({ "event": "token_used", "by": by(&id, "Panel"), "address": "127.0.0.30", "used_for": "listeners", "mount": "/live", "count": 1 }),
        json!({ "event": "token_used", "by": by(&id, "Panel"), "address": "127.0.0.30", "used_for": "audit", "count": 1 }),
        json!({ "event": "token_used", "by": by(&id, "Panel"), "address": "127.0.0.31", "used_for": "failed_change", "mount": "/live", "count": 1 }),
        json!({ "event": "token_used", "by": by(&id, "Panel"), "address": "127.0.0.33", "used_for": "listeners", "count": 7 }),
        json!({ "event": "token_used", "by": by(&dj, "DJ"), "address": "127.0.0.32", "used_for": "titles", "mount": "/live", "count": 6 }),
        json!({ "event": "login_refused", "address": "127.0.0.40", "mount": "/live", "reason": "wrong_password", "count": 3 }),
        json!({ "event": "login_refused", "address": "127.0.0.41", "mount": "/other", "reason": "not_allowed", "by": by(&dj, "DJ"), "count": 1 }),
        json!({ "event": "login_refused", "address": "127.0.0.42", "reason": "not_allowed", "by": by(&viewer, "Screen"), "count": 1 }),
        json!({ "event": "login_refused", "address": "127.0.0.43", "reason": "unknown_token", "count": 5 }),
        json!({ "event": "locked_out", "address": "127.0.0.43", "count": 1 }),
    ];
    for e in &expected {
        assert!(counted.contains(e), "{e:#}\nin {counted:#?}");
    }
    assert_eq!(counted.len(), expected.len(), "{counted:#?}");
    let all = format!("{lines:?}");
    for secret in [
        "wrong-password",
        PASSWORD,
        "d3JvbmctcGFzc3",
        &admin,
        &source,
        &unknown,
        "00000000",
        "no-such",
    ] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    for token in [&admin, &source, &view] {
        assert!(!all.contains(token.rsplit('_').next().unwrap()));
    }
}

#[tokio::test]
async fn the_api_answers_with_filters_and_pages() {
    let srv = start("api", "").await;
    let (_, admin) = srv.token("Panel", "admin", None).await;
    let auth = format!("Bearer {admin}");
    let (operator, operator_token) = srv.token("Desk", "operator", None).await;
    for _ in 0..4 {
        drop(srv.source("127.0.0.12", "/other", BASIC).await.unwrap());
        srv.wait_for("source_disconnected", 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    srv.wait_for("source_disconnected", 4).await;

    let get = async |query: &str| {
        let (status, body) = srv
            .ask(
                "127.0.0.1",
                "GET",
                &format!("/api/v1/audit{query}"),
                &auth,
                "",
            )
            .await;
        (status, serde_json::from_str::<Value>(&body).unwrap())
    };
    let events = |v: &Value| {
        let all = v["events"].as_array().unwrap().iter();
        all.map(|e| e["event"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let (_, all) = get("").await;
    let mut newest_first = srv.lines();
    newest_first.reverse();
    assert_eq!(all["events"], json!(newest_first));
    assert_eq!(
        (&all["next"], &all["unreadable"]),
        (&Value::Null, &json!(0))
    );

    // It is what the description says.
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    let doc = serde_json::from_str(cmx_api::OPENAPI).unwrap();
    compiler.add_resource("api.json", doc).unwrap();
    let schema = compiler
        .compile("api.json#/components/schemas/Audit", &mut schemas)
        .unwrap();
    if let Err(e) = schemas.validate(&all, schema) {
        panic!("{e}");
    }

    let (_, found) = get("?event=source_connected&mount=/other").await;
    assert_eq!(events(&found), ["source_connected"; 4]);
    let (_, found) = get(&format!("?token={operator}")).await;
    assert_eq!(events(&found), ["token_created"]);
    assert_eq!(events(&get("?mount=/live").await.1).len(), 0);
    let at = all["events"][3]["at"].as_str().unwrap();
    assert_eq!(
        get(&format!("?since={at}")).await.1["events"],
        json!(newest_first[..4])
    );
    assert_eq!(
        get(&format!("?until={at}")).await.1["events"],
        json!(newest_first[4..])
    );
    // Pages.
    let (mut seen, mut cursor) = (Vec::new(), String::new());
    loop {
        let (_, page) = get(&format!("?limit=3{cursor}")).await;
        seen.extend(page["events"].as_array().unwrap().clone());
        match page["next"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(seen, newest_first);
    for bad in [
        "?limit=0",
        "?limit=1001",
        "?limit=x",
        "?since=yesterday",
        "?until=1",
        "?event=x",
        "?cursor=../x",
        "?mounts=/live",
        "?mount=%ff",
    ] {
        let (status, answer) = get(bad).await;
        assert_eq!(
            (status, &answer["error"]),
            (400, &json!("invalid_field")),
            "{bad}"
        );
    }
    // Admins only, and nobody can delete anything.
    let auth = format!("Bearer {operator_token}");
    assert_eq!(
        srv.ask("127.0.0.1", "GET", "/api/v1/audit", &auth, "")
            .await
            .0,
        403
    );
    assert_eq!(srv.local("DELETE", "/api/v1/audit", "").await.0, 405);
    assert_eq!(
        srv.local("GET", "/api/v1/audit", "").await.1["events"],
        all["events"]
    );
}

#[tokio::test]
async fn a_relay_is_two_lines_however_often_it_reconnects() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Sends a second of audio and closes, again and again.
    let origin = tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.read(&mut [0; 4096]).await;
            let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
            frame.resize(417, 0x55);
            let _ = s
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Type: audio/mpeg\r\n\r\n")
                .await;
            let _ = s.write_all(&frame.repeat(40)).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    let relay = format!(
        "[[mount]]\npath = \"/relay\"\n[mount.relay]\nurl = \"http://127.0.0.1:{port}/a?key=very-secret\"\nreconnect_grace = \"30s\"\n"
    );
    let mut srv = start("relay", &relay).await;
    srv.wait_for("relay_started", 1).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let lines = srv.stop().await;
    origin.abort();
    let relayed: Vec<Value> = lines
        .iter()
        .filter(|l| l["mount"] == "/relay")
        .map(short)
        .collect();
    let line = |event: &str| json!({ "event": event, "mount": "/relay", "by": { "kind": "relay" }, "url": relayed[0]["url"] });
    let mut stopped = line("relay_stopped");
    stopped["reason"] = json!("server_stopped");
    assert_eq!(relayed, [line("relay_started"), stopped]);
    let url = relayed[0]["url"].as_str().unwrap();
    assert!(url.contains("/a") && !url.contains("secret"), "{url}");
}

#[tokio::test]
async fn what_happens_to_a_listen_key_is_a_line_with_its_id() {
    const MOUNT: &str = r#"
[[mount]]
path = "/k"
access = "private"
auth = ["key"]
require_tls = false
"#;
    let mut srv = start("listen-key", MOUNT).await;
    let new = json!({ "name": "site", "role": "keys", "mounts": ["/k"] });
    let (_, site) = srv.local("POST", "/api/v1/tokens", &new.to_string()).await;
    let auth = format!("Bearer {}", site["token"].as_str().unwrap());
    let ask = async |method, path: &str, body| {
        let (status, body) = srv.ask("127.0.0.20", method, path, &auth, body).await;
        assert!(status < 300, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let keys = "/api/v1/listen-keys";
    let body = r#"{"name":"radio","sub":"u123","mounts":["/k"],"expires_in":1}"#;
    let made = ask("POST", keys, body).await;
    let (id, key) = (made["id"].as_str().unwrap(), made["key"].as_str().unwrap());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Too old, and only its ID was known.
    for text in [key.to_owned(), format!("cmxk_{id}_{}", "0".repeat(32))] {
        let path = format!("/k?key={text}");
        assert_eq!(srv.ask("127.0.0.30", "GET", &path, "", "").await.0, 401);
    }
    ask("GET", keys, "").await;
    let path = format!("{keys}/{id}");
    ask("PATCH", &path, r#"{"name":"car","expires_in":null}"#).await;
    ask("DELETE", &path, "").await;
    srv.wait_for("listen_key_revoked", 1).await;
    let (status, found) = srv
        .local("GET", &format!("/api/v1/audit?token={id}"), "")
        .await;
    assert_eq!(status, 200);
    assert!(found["events"].as_array().unwrap().len() >= 3, "{found}");

    let lines: Vec<Value> = srv
        .stop()
        .await
        .iter()
        .map(short)
        .filter(|l| !l["event"].as_str().unwrap().starts_with("server_"))
        .collect();
    let by = json!({ "kind": "token", "id": site["id"], "name": "site" });
    let line = |event: &str, name: &str, more: Value| {
        let mut l = json!({ "event": event, "by": by, "address": "127.0.0.20",
            "listen_key": { "id": id, "name": name } });
        l.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        l
    };
    let mut created = lines
        .iter()
        .find(|l| l["event"] == "listen_key_created")
        .unwrap()
        .clone();
    assert!(created.as_object_mut().unwrap().remove("expires").is_some());
    assert_eq!(
        created,
        line("listen_key_created", "radio", json!({ "mounts": ["/k"] }))
    );
    let refused = |reason: &str| json!({ "event": "login_refused", "mount": "/k", "address": "127.0.0.30", "reason": reason, "count": 1 });
    let mut expired = refused("expired_listen_key");
    expired["listen_key"] = json!({ "id": id, "name": "radio" });
    for expected in [
        line(
            "listen_key_changed",
            "car",
            json!({ "mounts": ["/k"], "connections": 0 }),
        ),
        line("listen_key_revoked", "car", json!({ "connections": 0 })),
        expired,
        refused("unknown_listen_key"),
        json!({ "event": "token_used", "by": by, "address": "127.0.0.20", "used_for": "listen_keys", "count": 1 }),
    ] {
        assert!(lines.contains(&expected), "{expected:#}\nin {lines:#?}");
    }
    let all = serde_json::to_string(&lines).unwrap();
    assert!(!all.contains("cmxk_") && !all.contains("u123"), "{all}");
}

#[tokio::test]
async fn whose_streams_ended_is_a_line_with_who_ended_them() {
    const MOUNT: &str = r#"
[[mount]]
path = "/k"
source_password_env = "PW"
access = "private"
auth = ["key"]
"#;
    let mut srv = start("revoke", MOUNT).await;
    let new = json!({ "name": "site", "role": "keys", "mounts": ["/k"] });
    let (_, site) = srv.local("POST", "/api/v1/tokens", &new.to_string()).await;
    let auth = format!("Bearer {}", site["token"].as_str().unwrap());
    let path = "/api/v1/sessions/revoke";
    let (status, _) = srv
        .ask("127.0.0.20", "POST", path, &auth, r#"{"sub":"u123"}"#)
        .await;
    assert_eq!(status, 200);
    let (status, _) = srv.local("POST", path, r#"{"jti":"t-1"}"#).await;
    assert_eq!(status, 200);
    srv.wait_for("sessions_revoked", 2).await;
    let lines: Vec<Value> = srv.stop().await.iter().map(short).collect();
    let by = json!({ "kind": "token", "id": site["id"], "name": "site" });
    for expected in [
        json!({ "event": "sessions_revoked", "by": by, "address": "127.0.0.20", "sub": "u123", "mounts": ["/k"], "connections": 0 }),
        json!({ "event": "sessions_revoked", "by": { "kind": "local" }, "jti": "t-1" }),
    ] {
        assert!(lines.contains(&expected), "{expected:#}\nin {lines:#?}");
    }
}
