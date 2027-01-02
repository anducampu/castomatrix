//! Private mounts over real sockets: who gets in, what the others can find out, and what happens to
//! listeners when a reload or an operator changes something.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use cmx_auth::listener::PrivateKey;
use cmx_core::config::listener_tokens::Algorithm;
use cmx_core::config::reload::Change;
use cmx_core::config::{Config, ListenAddress};
use cmx_core::password::hash;
use cmx_server::{Mounts, ReloadRequest, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

/// `ana:anas-password-123`
const ANA: &str = "Authorization: Basic YW5hOmFuYXMtcGFzc3dvcmQtMTIz\r\n";
/// `bo:bos-password-1234`
const BO: &str = "Authorization: Basic Ym86Ym9zLXBhc3N3b3JkLTEyMzQ=\r\n";
/// `ana:wrong`
const WRONG: &str = "Authorization: Basic YW5hOndyb25n\r\n";
/// `nobody:wrong`
const NOBODY: &str = "Authorization: Basic bm9ib2R5Ondyb25n\r\n";
/// `source:a-long-source-password`
const SOURCE: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

/// `admin:a-long-source-password`
const ADMIN: &str = "Authorization: Basic YWRtaW46YS1sb25nLXNvdXJjZS1wYXNzd29yZA==\r\n";

const MOUNTS: &str = r#"
[[mount]]
path = "/p"
source_password_env = "PW"
access = "private"
auth = ["basic"]
cors_origins = ["https://a.test"]
[mount.basic.users]
ana = "ANA"
[[mount]]
path = "/q"
source_password_env = "PW"
access = "private"
auth = ["basic"]
[mount.basic.users]
ana = "ANA"
bo = "BO"
[[mount]]
path = "/open"
source_password_env = "PW"
"#;

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    secrets: PathBuf,
    config: String,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
}

impl Drop for Srv {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.secrets);
    }
}

fn write_secrets(path: &PathBuf, ana: &str, bo: &str) {
    use std::os::unix::fs::PermissionsExt;
    let line = |n: &str, pw: &str| format!("{n} = '{}'\n", hash(pw).unwrap());
    std::fs::write(path, line("ANA", ana) + &line("BO", bo)).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)).unwrap();
}

async fn start(test: &str, limits: &str, mounts: &str) -> Srv {
    start_with(test, "", "anas-password-123", limits, mounts).await
}

/// `server`: more for that block. `relay`: the secret `RELAY`.
async fn start_with(test: &str, server: &str, relay: &str, limits: &str, mounts: &str) -> Srv {
    // One for each server: it goes with the server, and tests run at the same time.
    static STARTED: AtomicU32 = AtomicU32::new(0);
    let n = STARTED.fetch_add(1, Ordering::Relaxed);
    let file = format!("cmx-private-{test}-{}-{n}", std::process::id());
    let secrets = std::env::temp_dir().join(file);
    write_secrets(&secrets, "anas-password-123", "bos-password-1234");
    let config = format!(
        r#"
[server]
admin_password_env = "PW"
secrets_file = {secrets:?}
trusted_proxies = ["127.0.0.9"]
{server}
[limits]
{limits}
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "sources", "admin", "api", "metrics"]
{mounts}"#
    );
    let relay = relay.to_owned();
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), move |v| {
        match v {
            "PW" => Some("a-long-source-password".into()),
            // A relay needs the password itself, not a hash.
            "RELAY" => Some(relay.clone()),
            _ => None,
        }
    })
    .await
    .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let mounts = server.mounts();
    let (stop, stopped) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    tokio::spawn(server.run_with_reload(
        async move {
            let _ = stopped.await;
        },
        reloads,
    ));
    Srv {
        addr,
        mounts,
        secrets,
        config,
        reload,
        _stop: stop,
    }
}

/// An answer's head, and the connection with what follows.
struct Answer {
    head: String,
    stream: TcpStream,
}

impl Answer {
    fn status(&self) -> u16 {
        self.head.split(' ').nth(1).unwrap().parse().unwrap()
    }

    async fn body(mut self) -> String {
        let mut body = Vec::new();
        let read = self.stream.read_to_end(&mut body);
        timeout(Duration::from_secs(5), read)
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&body).into_owned()
    }

    /// Whether the server ends it within a second.
    async fn ends(&mut self) -> bool {
        let mut buf = vec![0; 64 * 1024];
        let end = async { while !matches!(self.stream.read(&mut buf).await, Ok(0) | Err(_)) {} };
        timeout(Duration::from_secs(1), end).await.is_ok()
    }
}

impl Srv {
    async fn send(&self, from: &str, request: &str) -> Answer {
        let s = TcpSocket::new_v4().unwrap();
        s.bind(format!("{from}:0").parse().unwrap()).unwrap();
        let mut stream = s.connect(self.addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let byte = timeout(Duration::from_secs(20), stream.read_u8()).await;
            head.push(byte.expect("an answer within 20 s").unwrap());
        }
        Answer {
            head: String::from_utf8(head).unwrap(),
            stream,
        }
    }

    /// Over HTTPS, from the client 203.0.113.`client`.
    async fn ask(&self, client: u8, method: &str, path: &str, more: &str) -> Answer {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: radio.test\r\nX-Forwarded-For: 203.0.113.{client}\r\nX-Forwarded-Proto: https\r\n{more}\r\n"
        );
        self.send("127.0.0.9", &request).await
    }

    async fn get(&self, client: u8, path: &str, more: &str) -> Answer {
        self.ask(client, "GET", path, more).await
    }

    async fn source(&self, mount: &str) {
        let put =
            format!("PUT {mount} HTTP/1.1\r\nHost: x\r\n{SOURCE}Content-Type: audio/mpeg\r\n\r\n");
        let mut s = self.send("127.0.0.1", &put).await;
        assert_eq!(s.status(), 200);
        tokio::spawn(async move {
            let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
            frame.resize(417, 0x55);
            while s.stream.write_all(&frame).await.is_ok() {
                sleep(Duration::from_millis(20)).await;
            }
        });
        self.title(mount);
        for _ in 0..500 {
            let st = self.mounts.stats(mount).unwrap();
            if st.source_connected && st.ring.media_time > Duration::from_millis(300) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("{mount} is not live");
    }

    /// Without one, `metadata.json` has nothing to answer.
    fn title(&self, mount: &str) {
        let title = cmx_meta::Metadata {
            title: Some("Secret Song".into()),
            ..cmx_meta::Metadata::default()
        };
        self.mounts.update_metadata(mount, title).unwrap();
    }

    async fn reload(&self, config: &str) -> Vec<Change> {
        let (reply, answer) = oneshot::channel();
        let config = Config::parse(config).unwrap();
        let request = ReloadRequest { config, reply };
        self.reload.send(request).await.unwrap();
        answer.await.unwrap().unwrap()
    }

    async fn metric(&self, name: &str) -> u64 {
        let text = self
            .send("127.0.0.1", "GET /metrics HTTP/1.1\r\n\r\n")
            .await;
        let text = text.body().await;
        let line = text.lines().find_map(|l| l.strip_prefix(name)).expect(name);
        line.trim().parse().unwrap()
    }
}

fn channels(mount: &str) -> [String; 4] {
    [
        mount.to_owned(),
        format!("{mount}/metadata"),
        format!("{mount}/metadata.json"),
        format!("/api/v1/mounts{mount}/history"),
    ]
}

/// Without the date.
fn same(answer: &str) -> String {
    let lines = answer.lines().filter(|l| !l.starts_with("Date:"));
    lines.collect::<Vec<_>>().join("\n")
}

#[tokio::test]
async fn only_its_users_get_anything() {
    let srv = start("who", "auth_max_failures = 0", MOUNTS).await;
    // Off air the refusals are the same as on air, so they don't tell.
    let mut refusals = std::collections::BTreeSet::new();
    for on_air in [false, true] {
        if on_air {
            srv.source("/p").await;
        }
        for method in ["GET", "HEAD"] {
            for path in channels("/p") {
                let mut answers = std::collections::BTreeSet::new();
                for login in [
                    "",
                    NOBODY,
                    WRONG,
                    BO,
                    SOURCE,
                    "Authorization: Bearer x\r\n",
                    "Authorization: Basic !\r\n",
                ] {
                    let a = srv.ask(1, method, &path, login).await;
                    assert_eq!(a.status(), 401, "{method} {path} {login}");
                    assert!(
                        a.head.contains("\r\nWWW-Authenticate: Basic realm="),
                        "{}",
                        a.head
                    );
                    assert!(
                        a.head.contains("\r\nCache-Control: no-store\r\n"),
                        "{}",
                        a.head
                    );
                    let head = same(&a.head);
                    let body = a.body().await;
                    assert_eq!(body.is_empty(), method == "HEAD");
                    assert!(!body.contains("Secret"), "{body}");
                    answers.insert((head, body));
                }
                assert_eq!(answers.len(), 1, "{method} {path}: {answers:?}");
                refusals.insert((method, path, answers));
            }
        }
    }
    assert_eq!(refusals.len(), 8, "the same off air and on air");

    for path in channels("/p") {
        let a = srv.get(1, &path, ANA).await;
        assert_eq!(a.status(), 200, "{path}: {}", a.head);
        assert!(a.head.contains("no-store"), "{path}: {}", a.head);
        assert!(!a.head.contains("max-age"), "{path}: {}", a.head);
    }
    let mut a = srv.get(1, "/p", ANA).await;
    let mut audio = [0; 417];
    a.stream.read_exact(&mut audio).await.unwrap();
    assert_eq!(audio[..2], [0xFF, 0xFB]);
    // The user of another mount, there.
    assert_eq!(srv.get(1, "/q/metadata", BO).await.status(), 200);
    assert_eq!(srv.get(1, "/q/metadata", "").await.status(), 401);
}

#[tokio::test]
async fn a_login_is_asked_for_over_https_only() {
    let srv = start("https", "", MOUNTS).await;
    srv.source("/p").await;
    for path in channels("/p") {
        for login in ["", ANA, WRONG] {
            // From elsewhere, and from a proxy here that isn't known.
            let more = [
                "X-Forwarded-Proto: http\r\nX-Forwarded-For: 203.0.113.1\r\n",
                "",
            ];
            for (from, more) in [
                ("127.0.0.9", more[0]),
                ("127.0.0.1", more[0]),
                ("127.0.0.1", more[1]),
            ] {
                let request =
                    format!("GET {path} HTTP/1.1\r\nHost: radio.test\r\n{more}{login}\r\n");
                let a = srv.send(from, &request).await;
                assert_eq!(a.status(), 403, "{path} {from}: {}", a.head);
            }
        }
        // This machine.
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{ANA}\r\n");
        assert_eq!(
            srv.send("127.0.0.1", &request).await.status(),
            200,
            "{path}"
        );
    }
    // Nothing of that was a login.
    let failures = "castomatrix_auth_failures_total{kind=\"listener\"}";
    assert_eq!(srv.metric(failures).await, 0);
}

#[tokio::test]
async fn private_mounts_are_on_no_public_list() {
    let srv = start("lists", "", MOUNTS).await;
    for mount in ["/p", "/q", "/open"] {
        srv.source(mount).await;
    }
    for path in ["/", "/status-json.xsl"] {
        for login in ["", ANA] {
            let page = srv.get(1, path, login).await.body().await;
            assert!(page.contains("/open"), "{page}");
            assert!(!page.contains("/p\"") && !page.contains("/q\""), "{page}");
            assert!(!page.contains("/p<") && !page.contains("/q<"), "{page}");
        }
    }
    // With its name, no more than that a login is needed.
    let page = srv
        .get(1, "/status-json.xsl?mount=/p", "")
        .await
        .body()
        .await;
    assert!(!page.contains("/p\""), "{page}");
}

#[tokio::test]
async fn listed_pages_may_log_in() {
    let srv = start("cors", "", MOUNTS).await;
    srv.title("/p");
    srv.title("/open");
    let credentials = "\r\nAccess-Control-Allow-Credentials: true\r\n";
    for (origin, listed) in [("https://a.test", true), ("https://b.test", false)] {
        let origin = format!("Origin: {origin}\r\n");
        for path in &channels("/p")[1..] {
            let ask = format!("{origin}Access-Control-Request-Method: GET\r\n");
            let a = srv.ask(1, "OPTIONS", path, &ask).await;
            assert_eq!(a.status(), 204, "{path}");
            assert_eq!(a.head.contains(", Authorization\r\n"), listed, "{}", a.head);
            assert_eq!(a.head.contains(credentials), listed, "{}", a.head);
            for login in ["", ANA] {
                let a = srv.get(1, path, &format!("{origin}{login}")).await;
                assert_eq!(a.status(), if login.is_empty() { 401 } else { 200 });
                assert_eq!(a.head.contains(credentials), listed, "{path}: {}", a.head);
                let allowed = a
                    .head
                    .contains("\r\nAccess-Control-Allow-Origin: https://a.test\r\n");
                assert_eq!(allowed, listed, "{path}: {}", a.head);
                assert!(a.head.contains("\r\nVary: Origin\r\n"), "{}", a.head);
            }
        }
    }
    let a = srv
        .get(1, "/open/metadata.json", "Origin: https://a.test\r\n")
        .await;
    assert!(
        a.head.contains("Allow-Origin: *") && !a.head.contains("Credentials"),
        "{}",
        a.head
    );
}

#[tokio::test]
async fn guesses_lock_out_the_listener_and_not_the_encoder() {
    let srv = start("lockout", "auth_max_failures = 3", MOUNTS).await;
    srv.title("/p");
    srv.title("/open");
    // Without a login nobody guesses.
    for _ in 0..10 {
        assert_eq!(srv.get(7, "/p", "").await.status(), 401);
    }
    for login in [WRONG, NOBODY, WRONG] {
        assert_eq!(srv.get(7, "/p/metadata.json", login).await.status(), 401);
    }
    let a = srv.get(7, "/p/metadata.json", ANA).await;
    assert_eq!(a.status(), 429, "{}", a.head);
    assert!(a.head.contains("\r\nRetry-After: "), "{}", a.head);
    // What needs no login, other addresses, and encoders at the same one.
    assert_eq!(srv.get(7, "/open/metadata.json", "").await.status(), 200);
    assert_eq!(srv.get(8, "/p/metadata.json", ANA).await.status(), 200);
    let put = srv.ask(7, "PUT", "/p", SOURCE).await;
    assert_eq!(put.status(), 200);
    let failures = "castomatrix_auth_failures_total{kind=\"listener\"}";
    assert_eq!(srv.metric(failures).await, 3);
    assert_eq!(srv.metric("castomatrix_lockouts_total").await, 1);
}

#[tokio::test]
async fn a_relay_on_demand_is_not_started_by_a_stranger() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/x", upstream.local_addr().unwrap());
    let asked = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = upstream.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(b"HTTP/1.0 404 Not Found\r\n\r\n").await;
        }
    });
    let mounts = format!(
        "[[mount]]\npath = \"/r\"\naccess = \"private\"\nauth = [\"basic\"]\n[mount.basic.users]\nana = \"ANA\"\n[mount.relay]\nurl = {url:?}\non_demand = true\n"
    );
    let srv = start("relay", "", &mounts).await;
    for login in ["", WRONG, NOBODY] {
        assert_eq!(srv.get(1, "/r", login).await.status(), 401);
    }
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    let wait = srv.get(1, "/r", ANA);
    let _ = timeout(Duration::from_secs(3), wait).await;
    assert!(asked.load(Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn a_reload_ends_those_who_would_not_get_in() {
    let srv = start("reload", "", MOUNTS).await;
    for mount in ["/q", "/open"] {
        srv.source(mount).await;
    }
    let mut ana = [
        srv.get(1, "/q", ANA).await,
        srv.get(1, "/q/metadata", ANA).await,
    ];
    let mut bo = [
        srv.get(1, "/q", BO).await,
        srv.get(1, "/q/metadata", BO).await,
    ];
    let detail = |changes: &[Change], what: &str| {
        let c = changes.iter().find(|c| c.what == what);
        let c = c.unwrap_or_else(|| panic!("no {what} in {changes:?}"));
        assert!(c.drops, "{c:?}");
        c.detail.clone()
    };

    // Another password for bo.
    write_secrets(&srv.secrets, "anas-password-123", "bos-other-password");
    let changes = srv.reload(&srv.config).await;
    // The same password hashed again can't be told from another one.
    assert!(
        detail(&changes, "secret BO").contains("(2 connected)"),
        "{changes:?}"
    );
    assert!(
        detail(&changes, "secret ANA").contains("(2 connected)"),
        "{changes:?}"
    );
    for client in ana.iter_mut().chain(&mut bo) {
        assert!(client.ends().await, "{}", client.head);
    }
    assert_eq!(srv.get(1, "/q", BO).await.status(), 401);

    // Ana is removed from /q only.
    ana = [
        srv.get(1, "/q", ANA).await,
        srv.get(1, "/q/metadata", ANA).await,
    ];
    let mut on_p = srv.get(1, "/p/metadata", ANA).await;
    let mut open = [
        srv.get(1, "/open", "").await,
        srv.get(1, "/open/metadata", "").await,
    ];
    let without = srv.config.replace("ana = \"ANA\"\nbo", "bo");
    let changes = srv.reload(&without).await;
    let gone = detail(&changes, "mount /q: listener \"ana\"");
    assert_eq!(gone, "removed: disconnected (2 connected)");
    for client in &mut ana {
        assert!(client.ends().await);
    }
    assert!(!on_p.ends().await, "still a user of /p");
    assert!(!open[0].ends().await && !open[1].ends().await);

    // An open mount becomes private.
    let users = "access = \"private\"\nauth = [\"basic\"]\n[mount.basic.users]\nana = \"ANA\"\n";
    let changes = srv.reload(&format!("{without}{users}")).await;
    assert!(
        detail(&changes, "mount /open: access").ends_with("(2 connected)"),
        "{changes:?}"
    );
    assert!(open[0].ends().await && open[1].ends().await);
    assert_eq!(srv.get(1, "/open", "").await.status(), 401);
    // And open again: those who logged in stay.
    let mut stays = srv.get(1, "/open", ANA).await;
    let changes = srv.reload(&without).await;
    assert!(changes.iter().all(|c| !c.drops), "{changes:?}");
    assert!(!stays.ends().await);
    assert_eq!(srv.get(1, "/open", "").await.status(), 200);
}

#[tokio::test]
async fn an_operator_moves_only_those_who_may() {
    let srv = start("move", "", MOUNTS).await;
    for mount in ["/p", "/q", "/open"] {
        srv.source(mount).await;
    }
    let _ana = srv.get(1, "/q", ANA).await;
    let _bo = srv.get(2, "/q", BO).await;
    let _anybody = srv.get(3, "/open", "").await;
    let listeners = |mount: &str| srv.mounts.stats(mount).unwrap().listeners;
    let go = async |from: &str, to: &str, now: [usize; 3]| {
        let request = format!(
            "GET /admin/moveclients?mount={from}&destination={to} HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
        );
        assert_eq!(srv.send("127.0.0.1", &request).await.status(), 200);
        for _ in 0..30 {
            if ["/p", "/q", "/open"].map(listeners) == now {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        // Nor anybody later.
        sleep(Duration::from_millis(200)).await;
        assert_eq!(["/p", "/q", "/open"].map(listeners), now, "{from} to {to}");
    };
    let list = "GET /admin/listclients?mount=/q HTTP/1.1\r\nHost: localhost\r\n";
    let list = srv.send("127.0.0.1", &format!("{list}{ADMIN}\r\n")).await;
    assert_eq!(list.status(), 200, "private mounts are there for the admin");
    // Bo is no user of /p, and nobody knows who listens to /open.
    go("/q", "/p", [1, 1, 1]).await;
    go("/open", "/p", [1, 1, 1]).await;
    go("/q", "/open", [1, 0, 2]).await;
    // Who came from a private mount may go back.
    go("/open", "/q", [1, 1, 1]).await;
}

#[tokio::test]
async fn a_private_mount_falls_back_to_an_open_one() {
    let mounts = MOUNTS.replacen(
        "auth = [\"basic\"]",
        "auth = [\"basic\"]\nfallback = \"/open\"",
        1,
    );
    let srv = start("fallback", "", &mounts).await;
    srv.source("/open").await;
    // The name that is asked for decides.
    assert_eq!(srv.get(1, "/p", "").await.status(), 401);
    let mut ana = srv.get(1, "/p", ANA).await;
    assert_eq!(ana.status(), 200);
    let mut audio = [0; 417];
    ana.stream.read_exact(&mut audio).await.unwrap();
    // Also a listener who hears the open one is logged out.
    srv.reload(&mounts_without_ana(&srv.config)).await;
    assert!(ana.ends().await);
}

fn mounts_without_ana(config: &str) -> String {
    config.replacen("ana = \"ANA\"", "cy = \"BO\"", 1)
}

#[tokio::test]
async fn a_relay_logs_in_to_a_private_mount() {
    let origin = start("origin", "", MOUNTS).await;
    origin.source("/p").await;
    let relay = |name: &str| {
        format!(
            "[[mount]]\npath = \"/r\"\n[mount.relay]\nurl = \"http://{}/p\"\nusername = {name:?}\npassword_env = \"RELAY\"\n",
            origin.addr
        )
    };
    let edge = start("edge", "", &relay("ana")).await;
    let stranger = start("stranger", "", &relay("bo")).await;
    let live = |s: &Srv| s.mounts.stats("/r").unwrap().content_type.is_some();
    for _ in 0..100 {
        if live(&edge) {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    let mut a = edge.get(1, "/r", "").await;
    assert_eq!(a.status(), 200);
    let mut audio = [0; 417];
    a.stream.read_exact(&mut audio).await.unwrap();
    assert!(!live(&stranger));
}

/// A platform with a key, and a server that knows it.
struct Platform {
    pair: PrivateKey,
}

impl Platform {
    fn new() -> Self {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        Self { pair }
    }

    fn key(&self, more: &str) -> String {
        format!(
            "[[listener_tokens.key]]\nid = \"k1\"\nalgorithm = \"EdDSA\"\npublic_key = \"{}\"\n{more}\n",
            self.pair.public()
        )
    }

    /// `/t` takes tokens; `/both` also ana's password.
    fn config(&self) -> String {
        let mount = |path: &str, auth: &str| {
            format!(
                "[[mount]]\npath = \"{path}\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [{auth}]\ncors_origins = [\"https://a.test\"]\n"
            )
        };
        format!(
            "{}{}[mount.basic.users]\nana = \"ANA\"\n[[mount]]\npath = \"/open\"\nsource_password_env = \"PW\"\n[listener_tokens]\naudience = \"radio.test\"\n{}",
            mount("/t", "\"token\""),
            mount("/both", "\"token\", \"basic\""),
            self.key("")
        )
    }

    fn sign(&self, change: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut claims = serde_json::json!({
            "aud": "radio.test", "exp": cmx_auth::unix_now() + 600, "sub": "u123", "jti": "t-1",
            "mounts": ["/t", "/both"],
        });
        change(&mut claims);
        self.pair.sign("k1", &claims).unwrap()
    }

    fn good(&self) -> String {
        self.sign(|_| {})
    }

    /// Signed by the platform, and not good for `/t` now.
    fn refused(&self) -> Vec<String> {
        let now = cmx_auth::unix_now();
        vec![
            self.sign(|c| c["exp"] = (now - 3600).into()),
            self.sign(|c| c["exp"] = (now + 86_400).into()),
            self.sign(|c| c["nbf"] = (now + 300).into()),
            self.sign(|c| c["aud"] = "other.test".into()),
            self.sign(|c| c["mounts"] = "/both".into()),
            self.sign(|c| c["ip"] = "203.0.113.99".into()),
            self.sign(|c| c["max_streams"] = 0.into()),
            self.sign(|c| {
                c["tier"] = "unknown".into();
                c["mounts"] = serde_json::Value::Null;
            }),
        ]
    }

    /// Made by somebody else.
    fn forged(&self) -> Vec<String> {
        let good = self.good();
        let (rest, _) = good.rsplit_once('.').unwrap();
        vec![
            Self::new().good(),
            format!("{rest}."),
            format!("{good}x"),
            "x".into(),
            "..".into(),
        ]
    }
}

fn bearer(token: &str) -> String {
    format!("Authorization: Bearer {token}\r\n")
}

#[tokio::test]
async fn a_token_opens_every_channel_of_its_mount() {
    let platform = Platform::new();
    let srv = start("token", "auth_max_failures = 0", &platform.config()).await;
    srv.source("/t").await;
    let good = platform.good();
    for path in channels("/t") {
        for (path, header) in [
            (format!("{path}?token={good}"), String::new()),
            // Other parameters stay what they are.
            (
                format!("{path}?session=abcdefgh&token={good}"),
                String::new(),
            ),
            (path.clone(), bearer(&good)),
            // The address counts, not what the browser sends everywhere.
            (format!("{path}?token={good}"), WRONG.to_owned()),
        ] {
            let a = srv.get(1, &path, &header).await;
            assert_eq!(a.status(), 200, "{path} {header}: {}", a.head);
            assert!(a.head.contains("no-store"), "{}", a.head);
        }
    }
    let mut a = srv.get(1, &format!("/t?token={good}"), "").await;
    let mut audio = [0; 417];
    a.stream.read_exact(&mut audio).await.unwrap();
    assert_eq!(audio[..2], [0xFF, 0xFB]);
    let list = "GET /api/v1/mounts/t/listeners HTTP/1.1\r\nHost: localhost\r\n";
    assert_eq!(
        srv.send("127.0.0.1", &format!("{list}\r\n")).await.status(),
        401
    );

    // The refusals: always the same, whoever signed it.
    for path in channels("/t") {
        let mut answers = std::collections::BTreeSet::new();
        let none = srv.get(1, &path, "").await;
        assert_eq!(none.status(), 401);
        assert!(
            none.head
                .contains("\r\nWWW-Authenticate: Bearer realm=\"Castomatrix\"\r\n")
        );
        assert!(!none.head.contains("Basic"), "no login window");
        answers.insert((same(&none.head), none.body().await));
        for token in platform.refused().iter().chain(&platform.forged()) {
            for (path, header) in [
                (format!("{path}?token={token}"), String::new()),
                (path.clone(), bearer(token)),
                // The first thing that is shown counts.
                (format!("{path}?token={token}"), bearer(&good)),
            ] {
                let a = srv.get(1, &path, &header).await;
                assert_eq!(a.status(), 401, "{path} {header}");
                answers.insert((same(&a.head), a.body().await));
            }
        }
        for login in [ANA, SOURCE, "Authorization: Bearer cmxt_x\r\n"] {
            let a = srv.get(1, &path, login).await;
            answers.insert((same(&a.head), a.body().await));
        }
        assert_eq!(answers.len(), 1, "{path}: {answers:?}");
    }
    // Not where no token is taken, and both ways where both are.
    assert_eq!(srv.get(1, "/open/metadata", "").await.status(), 200);
    for (path, login) in [
        (format!("/both/metadata?token={good}"), ""),
        ("/both/metadata".to_owned(), ANA),
    ] {
        assert_eq!(srv.get(1, &path, login).await.status(), 200, "{path}");
    }
    let both = srv.get(1, "/both", "").await;
    assert!(
        both.head.contains(": Basic realm") && both.head.contains(": Bearer realm"),
        "{}",
        both.head
    );
}

#[tokio::test]
async fn an_old_link_locks_nobody_out() {
    let platform = Platform::new();
    let srv = start("old-link", "auth_max_failures = 3", &platform.config()).await;
    srv.title("/t");
    let good = format!("/t/metadata.json?token={}", platform.good());
    for token in platform.refused().iter().cycle().take(20) {
        let a = srv
            .get(7, &format!("/t/metadata.json?token={token}"), "")
            .await;
        assert_eq!(a.status(), 401);
    }
    assert_eq!(srv.get(7, &good, "").await.status(), 200);
    for token in &platform.forged()[..3] {
        let a = srv.get(7, "/t/metadata.json", &bearer(token)).await;
        assert_eq!(a.status(), 401);
    }
    assert_eq!(srv.get(7, &good, "").await.status(), 429);
    assert_eq!(srv.get(8, &good, "").await.status(), 200);
    assert_eq!(srv.ask(7, "PUT", "/t", SOURCE).await.status(), 200);
    // Over plain HTTP it isn't even looked at.
    let ask = format!("GET {good} HTTP/1.1\r\nHost: radio.test\r\n\r\n");
    assert_eq!(srv.send("127.0.0.1", &ask).await.status(), 403);
}

#[tokio::test]
async fn a_reload_ends_those_whose_key_is_gone() {
    let platform = Platform::new();
    let srv = start("keys", "", &platform.config()).await;
    for mount in ["/t", "/both"] {
        srv.source(mount).await;
    }
    let good = platform.good();
    let t = format!("/t?token={good}");
    let both = format!("/both/metadata?token={good}");
    let drops = |changes: &[Change]| {
        let drops = changes.iter().filter(|c| c.drops);
        drops
            .map(|c| format!("{} {}", c.what, c.detail))
            .collect::<Vec<_>>()
    };
    let mut on_t = srv.get(1, &t, "").await;
    let mut on_both = srv.get(1, &both, "").await;
    let mut ana = srv.get(1, "/both", ANA).await;
    for a in [&on_t, &on_both, &ana] {
        assert_eq!(a.status(), 200);
    }

    // A second key, and less time: nobody has to go.
    let second = Platform::new().key("").replace("k1", "k2");
    let more = srv
        .config
        .replace("\"radio.test\"\n", "\"radio.test\"\nmax_ttl = \"1m\"\n")
        + &second;
    assert_eq!(drops(&srv.reload(&more).await), [""; 0]);
    assert!(!on_t.ends().await && !on_both.ends().await);
    assert_eq!(srv.get(1, &t, "").await.status(), 401, "too long now");

    // Only for /both.
    let less = srv
        .config
        .replace(&platform.key(""), &platform.key("mounts = [\"/both\"]"))
        .replace("path = \"/t\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"token\"]",
                 "path = \"/t\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"token\", \"basic\"]\nbasic = { users = { ana = \"ANA\" } }");
    let less = less.replace("mounts = [\"/both\"]", "mounts = [\"/both\", \"/t/none\"]") + &second;
    let changes = srv.reload(&less).await;
    let gone = drops(&changes);
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert!(
        gone[0].starts_with("listener_tokens.key k1") && gone[0].ends_with("(2 connected)"),
        "{gone:?}"
    );
    assert!(on_t.ends().await);
    assert!(!on_both.ends().await);

    // No tokens on /both any more: ana stays.
    let none = less.replacen(
        "path = \"/both\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"token\", \"basic\"]",
        "path = \"/both\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"basic\"]",
        1,
    );
    let gone = drops(&srv.reload(&none).await);
    assert_eq!(
        gone,
        [
            "mount /both: auth token, basic → basic (those with a token are disconnected) (1 connected)"
        ]
    );
    assert!(on_both.ends().await);
    assert!(!ana.ends().await);

    // The first key again, and then it goes.
    srv.reload(&srv.config).await;
    let mut on_t = srv.get(1, &t, "").await;
    assert_eq!(on_t.status(), 200);
    let other = srv.config.replace(&platform.key(""), &second);
    let gone = drops(&srv.reload(&other).await);
    assert_eq!(
        gone,
        ["listener_tokens.key k1 removed: its listeners are disconnected (1 connected)"]
    );
    assert!(on_t.ends().await);
    assert_eq!(srv.get(1, &t, "").await.status(), 401);
}

#[tokio::test]
async fn a_token_goes_where_it_is_for() {
    let platform = Platform::new();
    let config = platform.config().replacen(
        "auth = [\"token\"]",
        "auth = [\"token\"]\nfallback = \"/both\"",
        1,
    );
    let srv = start("token-move", "", &config).await;
    srv.source("/both").await;
    // What /t plays while nobody is on air there.
    let only_t = platform.sign(|c| c["mounts"] = "/t".into());
    let mut a = srv.get(1, &format!("/t?token={only_t}"), "").await;
    assert_eq!(a.status(), 200);
    let mut audio = [0; 417];
    a.stream.read_exact(&mut audio).await.unwrap();
    let asked = srv.get(1, &format!("/both?token={only_t}"), "").await;
    assert_eq!(asked.status(), 401);

    // An operator moves the one whose token names the other mount too.
    let _both = srv
        .get(2, &format!("/t?token={}", platform.good()), "")
        .await;
    let request = format!(
        "GET /admin/moveclients?mount=/t&destination=/both HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
    );
    assert_eq!(srv.send("127.0.0.1", &request).await.status(), 200);
    let now = || ["/t", "/both"].map(|m| srv.mounts.stats(m).unwrap().listeners);
    for _ in 0..30 {
        if now() == [1, 1] {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    sleep(Duration::from_millis(200)).await;
    assert_eq!(now(), [1, 1]);
}

/// The cookie of an answer as a browser sends it, and its attributes.
#[tokio::test]
async fn a_token_can_limit_how_long_one_listens() {
    let platform = Platform::new();
    let srv = start("ttl", "", &platform.config()).await;
    srv.source("/t").await;
    let short = bearer(&platform.sign(|c| c["session_ttl"] = 1.into()));
    let mut limited = srv.get(1, "/t", &short).await;
    let mut free = srv.get(2, "/t", &bearer(&platform.good())).await;
    assert_eq!((limited.status(), free.status()), (200, 200));
    assert!(!limited.ends().await, "not before its time");
    sleep(Duration::from_secs(1)).await;
    assert!(limited.ends().await && !free.ends().await);
    // A new connection has a time of its own.
    assert_eq!(srv.get(1, "/t", &short).await.status(), 200);
    let wrong = bearer(&platform.sign(|c| c["session_ttl"] = "1".into()));
    assert_eq!(srv.get(1, "/t", &wrong).await.status(), 401);
}

fn cookie(a: &Answer) -> (String, String) {
    let line = a.head.lines().find_map(|l| l.strip_prefix("Set-Cookie: "));
    let (pair, attributes) = line.expect("a cookie").split_once("; ").unwrap();
    (format!("Cookie: a=b; {pair}\r\n"), attributes.to_owned())
}

#[tokio::test]
async fn a_web_player_changes_its_token_for_a_cookie() {
    let platform = Platform::new();
    let srv = start("cookie", "auth_max_failures = 3", &platform.config()).await;
    srv.source("/t").await;
    let good = platform.good();
    let session = "/auth/session";
    let origin = "Origin: https://a.test\r\n";

    let a = srv
        .ask(1, "POST", session, &format!("{origin}{}", bearer(&good)))
        .await;
    assert_eq!(a.status(), 204, "{}", a.head);
    for line in [
        "Access-Control-Allow-Origin: https://a.test",
        "Access-Control-Allow-Credentials: true",
        "Vary: Origin",
        "Cache-Control: no-store",
    ] {
        assert!(
            a.head.contains(&format!("\r\n{line}\r\n")),
            "{line}: {}",
            a.head
        );
    }
    let (sent, attributes) = cookie(&a);
    let (age, rest) = attributes
        .strip_prefix("Path=/; Max-Age=")
        .and_then(|r| r.split_once("; "))
        .unwrap();
    assert!((590..=600).contains(&age.parse::<u32>().unwrap()), "{age}");
    assert_eq!(rest, "Secure; HttpOnly; SameSite=Lax");
    for path in channels("/t") {
        assert_eq!(srv.get(1, &path, &sent).await.status(), 200, "{path}");
        // What a browser sends for another mount of this server.
        let more = format!("{ANA}{sent}");
        assert_eq!(srv.get(1, &path, &more).await.status(), 200, "{path}");
    }
    assert_eq!(srv.get(1, "/open/metadata.json", &sent).await.status(), 204);

    // Out again.
    let a = srv.ask(1, "DELETE", session, origin).await;
    assert_eq!(a.status(), 204);
    let (empty, attributes) = cookie(&a);
    assert!(
        attributes.contains("Path=/; Max-Age=0; Secure"),
        "{attributes}"
    );
    assert_eq!(srv.get(1, "/t", &empty).await.status(), 401);

    // A page that no mount lists.
    for (origin, ok) in [("https://a.test", true), ("https://b.test", false)] {
        let ask = format!("Origin: {origin}\r\nAccess-Control-Request-Method: POST\r\n");
        let a = srv.ask(1, "OPTIONS", session, &ask).await;
        assert_eq!(a.status(), 204);
        let allows = a.head.contains("Allow-Methods: POST, DELETE\r\n")
            && a.head.contains("Allow-Headers: Authorization\r\n");
        assert_eq!(allows, ok, "{}", a.head);
        assert_eq!(a.head.contains("Allow-Origin"), ok, "{}", a.head);
    }

    // Old ones, and what is not in the header. No cookie, and nobody is locked out.
    let mut answers = std::collections::BTreeSet::new();
    let long = platform.sign(|c| c["note"] = "x".repeat(2900).into());
    for token in platform.refused().iter().chain([&long]) {
        // One that is for another mount gets its cookie.
        let a = srv.ask(1, "POST", session, &bearer(token)).await;
        if a.status() == 204 {
            let (sent, _) = cookie(&a);
            assert_eq!(srv.get(1, "/t", &sent).await.status(), 401);
            continue;
        }
        answers.insert((same(&a.head), a.body().await));
    }
    for (path, header) in [
        (session.to_owned(), String::new()),
        (session.to_owned(), ANA.to_owned()),
        (format!("{session}?token={good}"), String::new()),
        (session.to_owned(), sent.clone()),
    ] {
        let a = srv.ask(1, "POST", &path, &header).await;
        answers.insert((same(&a.head), a.body().await));
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    let (head, _) = answers.first().unwrap();
    assert!(
        head.contains(" 401 ") && !head.contains("Set-Cookie"),
        "{head}"
    );
    // A bad cookie is the same as none: browsers send it with everything.
    for _ in 0..5 {
        let bad = format!("Cookie: __Host-cmx_listener={}\r\n", Platform::new().good());
        assert_eq!(srv.get(1, "/t", &bad).await.status(), 401);
    }
    assert_eq!(srv.get(1, "/t", &sent).await.status(), 200);
    // Forgeries count here too.
    for token in &platform.forged()[..3] {
        let a = srv.ask(7, "POST", session, &bearer(token)).await;
        assert_eq!(a.status(), 401);
    }
    let a = srv.ask(7, "POST", session, &bearer(&good)).await;
    assert_eq!(a.status(), 429);

    // Not over plain HTTP, and not where nobody takes tokens.
    let ask = format!(
        "POST {session} HTTP/1.1\r\nHost: radio.test\r\n{}\r\n",
        bearer(&good)
    );
    let a = srv.send("127.0.0.1", &ask).await;
    assert_eq!(a.status(), 403);
    assert!(!a.head.contains("Set-Cookie"));
    assert_eq!(srv.get(1, session, "").await.status(), 405);
    let plain = start("no-cookie", "", MOUNTS).await;
    let a = plain.ask(1, "POST", session, &bearer(&good)).await;
    assert_eq!(a.status(), 404);
}

/// A state file with listen keys, made before the server starts.
struct Keys {
    dir: PathBuf,
    text: std::collections::HashMap<&'static str, String>,
}

impl Drop for Keys {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const KEYED: &str = r#"
[[mount]]
path = "/k"
source_password_env = "PW"
access = "private"
auth = ["key"]
[[mount]]
path = "/old"
source_password_env = "PW"
access = "private"
auth = ["key", "basic"]
require_tls = false
[mount.basic.users]
ana = "ANA"
[[mount]]
path = "/open"
source_password_env = "PW"
"#;

impl Keys {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cmx-keys-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keys = cmx_auth::Tokens::load(cmx_auth::Store::open(&dir).unwrap()).unwrap();
        let mut text = std::collections::HashMap::new();
        let now = cmx_auth::unix_now();
        for (name, mounts, made, expires) in [
            ("good", &["/k", "/old"][..], now, None),
            ("all", &["/*"], now, None),
            ("k", &["/k"], now, None),
            ("expired", &["/k", "/old"], now - 100, Some(now - 50)),
            ("elsewhere", &["/open", "/kk"], now, None),
            ("revoked", &["/k"], now, None),
        ] {
            let new = cmx_auth::NewListenKey {
                max_streams: None,
                name: name.into(),
                sub: Some("u123".into()),
                mounts: mounts.iter().map(|m| (*m).to_owned()).collect(),
                expires,
            };
            let (key, secret) = keys.create_key(None, new, made).unwrap();
            if name == "revoked" {
                keys.revoke_key(None, &key.id, now).unwrap();
            }
            text.insert(name, secret.reveal().to_owned());
        }
        Self { dir, text }
    }

    async fn start(&self, test: &str, limits: &str, mounts: &str) -> Srv {
        let server = format!("state_dir = {:?}", self.dir);
        start_with(test, &server, "", limits, mounts).await
    }

    /// Right in form, and not good for `/k`.
    fn refused(&self) -> Vec<String> {
        let good = &self.text["good"];
        let mut out: Vec<String> = ["expired", "elsewhere", "revoked"]
            .map(|n| self.text[n].clone())
            .into();
        out.push(format!("{}{}", &good[..14], "0".repeat(32)));
        out.push(format!("cmxk_00000000_{}", &good[14..]));
        out
    }
}

/// As the password of a login.
fn login(user: &str, password: &str) -> String {
    let text = cmx_icy::auth::basic(user, password);
    format!("Authorization: {text}\r\n")
}

/// Over plain HTTP through the proxy, from the client 203.0.113.`client`.
async fn plain(srv: &Srv, client: u8, path: &str, more: &str) -> Answer {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: radio.test\r\nX-Forwarded-For: 203.0.113.{client}\r\nX-Forwarded-Proto: http\r\n{more}\r\n"
    );
    srv.send("127.0.0.9", &request).await
}

const BROWSER: &str = "User-Agent: Mozilla/5.0 (X11)\r\nAccept-Language: ro\r\n";

#[tokio::test]
async fn a_listen_key_opens_every_channel_of_its_mounts() {
    let keys = Keys::new("open");
    let srv = keys.start("k-open", "auth_max_failures = 3", KEYED).await;
    srv.source("/k").await;
    for name in ["good", "all", "k"] {
        let good = &keys.text[name];
        for path in channels("/k") {
            for (path, header) in [
                (format!("{path}?key={good}"), String::new()),
                (format!("{path}?session=abcdefgh&key={good}"), WRONG.into()),
                (path.clone(), bearer(good)),
                (path.clone(), login("", good)),
                (path.clone(), login("whoever", good)),
            ] {
                let a = srv.get(1, &path, &header).await;
                assert_eq!(a.status(), 200, "{path} {header}: {}", a.head);
                assert!(a.head.contains("no-store"), "{}", a.head);
            }
        }
    }

    // One answer for all the others, and nobody is locked out by any number of them.
    for path in channels("/k") {
        let mut answers = std::collections::BTreeSet::new();
        for bad in keys.refused() {
            for (path, header) in [
                (format!("{path}?key={bad}"), String::new()),
                (path.clone(), bearer(&bad)),
                (path.clone(), login("x", &bad)),
            ] {
                let a = srv.get(1, &path, &header).await;
                answers.insert((same(&a.head), a.body().await));
            }
        }
        // Passed over: this mount has no such logins.
        for header in ["", ANA, WRONG] {
            let a = srv.get(1, &path, header).await;
            answers.insert((same(&a.head), a.body().await));
        }
        assert_eq!(answers.len(), 1, "{path}: {answers:?}");
        let (head, _) = answers.first().unwrap();
        assert!(head.contains(" 401 ") && head.contains("WWW-Authenticate: Basic "));
    }
    let good = format!("/k?key={}", keys.text["good"]);
    assert_eq!(srv.get(1, &good, "").await.status(), 200);
    // A browser doesn't ask its user for a name and a password that don't exist.
    let a = srv.get(1, "/k", BROWSER).await;
    assert!(a.head.contains("WWW-Authenticate: Bearer ") && !a.head.contains("Basic "));

    // What isn't even one counts as a guess.
    for bad in [
        "hackme",
        "cmxk_",
        "cmxt_7KQ2M9XA_0123456789ABCDEFGHJKMNPQRSTVWXYZ",
    ] {
        let a = srv.get(7, &format!("/k?key={bad}"), "").await;
        assert_eq!(a.status(), 401, "{bad}");
    }
    assert_eq!(srv.get(7, &good, "").await.status(), 429);

    // A mount that takes no keys passes them over, and so does the door for web players.
    let platform = Platform::new();
    let other = start("k-none", "auth_max_failures = 1", &platform.config()).await;
    for _ in 0..3 {
        let a = other.get(1, "/t", &bearer(&keys.text["good"])).await;
        assert_eq!(a.status(), 401);
    }
    let t = format!("/t?token={}", platform.good());
    assert_ne!(other.get(1, &t, "").await.status(), 429);
}

#[tokio::test]
async fn old_radios_come_over_plain_http_with_a_key_only() {
    let keys = Keys::new("plain");
    let srv = keys.start("k-plain", "auth_max_failures = 1", KEYED).await;
    for mount in ["/k", "/old"] {
        srv.source(mount).await;
    }
    let good = &keys.text["good"];
    for path in channels("/old") {
        for (path, header) in [
            (format!("{path}?key={good}"), String::new()),
            (path.clone(), bearer(good)),
            (path.clone(), login("x", good)),
        ] {
            let a = plain(&srv, 1, &path, &header).await;
            assert_eq!(a.status(), 200, "{path} {header}: {}", a.head);
        }
        // Nothing else is looked at, right or wrong, so nothing is counted or given away.
        for (path, header) in [
            (path.clone(), ANA.to_owned()),
            (path.clone(), WRONG.to_owned()),
            (path.clone(), bearer("x")),
            (format!("{path}?token=x"), String::new()),
        ] {
            let a = plain(&srv, 2, &path, &header).await;
            assert_eq!(a.status(), 403, "{path} {header}: {}", a.head);
        }
        for bad in keys.refused() {
            let a = plain(&srv, 2, &format!("{path}?key={bad}"), "").await;
            assert_eq!(a.status(), 401, "{bad}");
        }
        assert_eq!(plain(&srv, 2, &path, "").await.status(), 401);
        // It must not ask for ana's password here.
        let a = plain(&srv, 2, &path, BROWSER).await;
        assert!(
            a.status() == 401 && !a.head.contains("Basic "),
            "{}",
            a.head
        );
        assert_eq!(srv.get(2, &path, ANA).await.status(), 200);
    }
    // The other mount has not asked for that.
    for path in channels("/k") {
        let a = plain(&srv, 1, &format!("{path}?key={good}"), "").await;
        assert_eq!(a.status(), 403, "{path}");
    }
}

#[tokio::test]
async fn a_reload_ends_those_whose_keys_are_not_taken_any_more() {
    let keys = Keys::new("reload");
    let srv = keys.start("k-reload", "", KEYED).await;
    for mount in ["/k", "/old"] {
        srv.source(mount).await;
    }
    let good = &keys.text["good"];
    let old = format!("/old?key={good}");
    let mut by_http = plain(&srv, 1, &old, "").await;
    let mut titles = plain(&srv, 1, &format!("/old/metadata?key={good}"), "").await;
    let mut by_https = srv.get(1, &old, "").await;
    let mut ana = srv.get(1, "/old", ANA).await;
    let mut on_k = srv.get(1, &format!("/k?key={good}"), "").await;
    for a in [&by_http, &titles, &by_https, &ana, &on_k] {
        assert_eq!(a.status(), 200);
    }
    let drops = |changes: &[Change]| {
        let drops = changes.iter().filter(|c| c.drops);
        let text = drops.map(|c| format!("{} {}", c.what, c.detail));
        text.collect::<Vec<_>>()
    };
    let https = srv.config.replace("require_tls = false\n", "");
    assert_eq!(
        drops(&srv.reload(&https).await),
        [
            "mount /old: require_tls false → true (those who came over plain HTTP are disconnected) (2 connected)"
        ]
    );
    assert!(by_http.ends().await && titles.ends().await);
    assert!(!by_https.ends().await);
    assert_eq!(plain(&srv, 1, &old, "").await.status(), 403);

    let none = https.replace("auth = [\"key\", \"basic\"]", "auth = [\"basic\"]");
    assert_eq!(
        drops(&srv.reload(&none).await),
        [
            "mount /old: auth key, basic → basic (those with a listen key are disconnected) (1 connected)"
        ]
    );
    assert!(by_https.ends().await);
    assert!(!ana.ends().await && !on_k.ends().await);
    assert_eq!(srv.get(1, &old, "").await.status(), 401);
}

#[tokio::test]
async fn a_listen_key_goes_where_it_is_for() {
    let keys = Keys::new("move");
    let config = KEYED.replacen(
        "auth = [\"key\"]",
        "auth = [\"key\"]\nfallback = \"/old\"",
        1,
    );
    let srv = keys.start("k-move", "", &config).await;
    srv.source("/old").await;
    // What /k plays while nobody is on air there.
    let mut stays = srv.get(1, &format!("/k?key={}", keys.text["k"]), "").await;
    let goes = srv
        .get(2, &format!("/k?key={}", keys.text["good"]), "")
        .await;
    for a in [&stays, &goes] {
        assert_eq!(a.status(), 200);
    }
    let asked = srv
        .get(1, &format!("/old?key={}", keys.text["k"]), "")
        .await;
    assert_eq!(asked.status(), 401);
    let request = format!(
        "GET /admin/moveclients?mount=/k&destination=/old HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
    );
    assert_eq!(srv.send("127.0.0.1", &request).await.status(), 200);
    let now = || ["/k", "/old"].map(|m| srv.mounts.stats(m).unwrap().listeners);
    for _ in 0..30 {
        if now() == [1, 1] {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(now(), [1, 1]);
    assert!(!stays.ends().await);
    // It counts where it is now.
    let none = srv
        .config
        .replace(
            "auth = [\"key\", \"basic\"]\nrequire_tls = false",
            "auth = [\"basic\"]",
        )
        .replace("\nfallback = \"/old\"", "");
    let changes = srv.reload(&none).await;
    let auth = changes
        .iter()
        .find(|c| c.what == "mount /old: auth")
        .unwrap();
    assert!(auth.detail.ends_with("(1 connected)"), "{}", auth.detail);
}

#[tokio::test]
async fn without_a_state_file_no_key_gets_in() {
    let keys = Keys::new("broken");
    std::fs::write(keys.dir.join("state.redb"), "This is not a database.").unwrap();
    let broken = keys.start("k-broken", "", KEYED).await;
    let none = start("k-off", "", KEYED).await;
    for srv in [broken, none] {
        srv.source("/old").await;
        for bad in [&keys.text["good"], &keys.text["revoked"]] {
            let a = srv.get(1, &format!("/old?key={bad}"), "").await;
            assert_eq!(a.status(), 503, "{}", a.head);
            assert!(a.head.contains("Retry-After"), "{}", a.head);
        }
        assert_eq!(srv.get(1, "/old", ANA).await.status(), 200);
    }
}

#[tokio::test]
async fn a_relay_pulls_with_a_listen_key() {
    let keys = Keys::new("relay");
    let origin = keys.start("k-origin", "", KEYED).await;
    origin.source("/k").await;
    let config = format!(
        "[[mount]]\npath = \"/r\"\n[mount.relay]\nurl = \"http://{}/k\"\nusername = \"edge\"\npassword_env = \"RELAY\"\n",
        origin.addr
    );
    let edge = start_with("k-edge", "", &keys.text["k"], "", &config).await;
    for _ in 0..100 {
        if edge.mounts.stats("/r").unwrap().content_type.is_some() {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(edge.get(1, "/r", "").await.status(), 200);
}

/// `/t` and `/both` with `more` in each.
fn limited(platform: &Platform, more: &str) -> String {
    let auth = ["auth = [\"token\"]\n", "auth = [\"token\", \"basic\"]\n"];
    let mut config = platform.config();
    for line in auth {
        config = config.replace(line, &format!("{line}{more}\n"));
    }
    config
}

const REPLACED: &str = "castomatrix_stream_limit_total{mount=\"/t\",result=\"replaced\"}";
const REFUSED: &str = "castomatrix_stream_limit_total{mount=\"/t\",result=\"refused\"}";

#[tokio::test]
async fn a_user_plays_on_as_many_devices_as_they_may() {
    let platform = Platform::new();
    let srv = start("streams", "", &limited(&platform, "max_streams = 2")).await;
    for mount in ["/t", "/both"] {
        srv.source(mount).await;
    }
    let good = bearer(&platform.good());
    let other = bearer(&platform.sign(|c| c["sub"] = "u9".into()));
    let mut first = srv.get(1, "/t", &good).await;
    let mut titles = srv.get(1, "/t/metadata", &good).await;
    let mut somebody = srv.get(1, "/t", &other).await;
    // The name "u123" with a password would be somebody else.
    let mut ana = srv.get(1, "/both", ANA).await;
    let mut second = srv.get(2, "/both", &good).await;
    // Neither titles nor questions are streams.
    for path in ["/t/metadata", "/t/metadata.json"] {
        assert_eq!(srv.get(3, path, &good).await.status(), 200);
    }
    assert_eq!(srv.ask(3, "HEAD", "/t", &good).await.status(), 200);
    assert!(!first.ends().await);

    let mut third = srv.get(3, "/t", &good).await;
    assert_eq!(third.status(), 200);
    assert!(first.ends().await, "the oldest goes");
    for a in [
        &mut second,
        &mut third,
        &mut titles,
        &mut somebody,
        &mut ana,
    ] {
        assert!(!a.ends().await, "{}", a.head);
    }
    // The first one comes again at once, as players do.
    let back = srv.get(1, "/t", &good).await;
    assert_eq!(back.status(), 429);
    assert!(
        back.head.contains("\r\nRetry-After: 30\r\n") && !back.head.contains("WWW-Auth"),
        "{}",
        back.head
    );
    // From the same device the older one goes, whichever is the oldest.
    let mut again = srv.get(3, "/t", &good).await;
    assert!(third.ends().await && !second.ends().await && !again.ends().await);
    assert_eq!(srv.metric(REPLACED).await, 2);
    assert_eq!(srv.metric(REFUSED).await, 1);
    // A place that is free is free.
    drop(second);
    sleep(Duration::from_millis(300)).await;
    assert_eq!(srv.get(1, "/t", &good).await.status(), 200);
}

#[tokio::test]
async fn whose_number_counts() {
    let platform = Platform::new();
    let config = limited(&platform, "max_streams = 1").replace(
        "ana = \"ANA\"\n",
        "ana = \"ANA\"\n[[mount]]\npath = \"/more\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"token\"]\nuser_group = \"b\"\nmax_streams = 1\n",
    );
    let srv = start("streams-number", "auth_max_failures = 2", &config).await;
    for mount in ["/t", "/both", "/more"] {
        srv.source(mount).await;
    }
    // The token's, before the mount's.
    let two = bearer(&platform.sign(|c| {
        c["max_streams"] = 2.into();
        c["mounts"] = "/*".into();
    }));
    let mut a = srv.get(1, "/t", &two).await;
    let mut b = srv.get(2, "/both", &two).await;
    // Another group has places of its own.
    let mut c = srv.get(3, "/more", &two).await;
    assert!(!a.ends().await && !b.ends().await && !c.ends().await);
    // The mount's, for a token that has none: both have to go.
    let mut one = srv.get(4, "/t", &bearer(&platform.good())).await;
    assert!(a.ends().await && b.ends().await && !one.ends().await && !c.ends().await);
    // A password, by its name.
    let mut ana = srv.get(1, "/both", ANA).await;
    let _ana = srv.get(2, "/both", ANA).await;
    assert!(ana.ends().await);
    // Without a name nobody could say whose streams to count.
    let nameless = bearer(&platform.sign(|c| c["sub"] = serde_json::Value::Null));
    for path in channels("/t") {
        assert_eq!(srv.get(5, &path, &nameless).await.status(), 401, "{path}");
    }
    // The platform signed it, so that is no guess.
    assert_eq!(srv.get(5, "/more", &two).await.status(), 200);
}

#[tokio::test]
async fn many_at_once_get_no_more_places() {
    let platform = Platform::new();
    for (on_limit, test) in [("kick_oldest", "race-kick"), ("reject_new", "race-reject")] {
        let more = format!("max_streams = 3\non_limit = \"{on_limit}\"");
        let srv = Arc::new(start(test, "", &limited(&platform, &more)).await);
        srv.source("/t").await;
        let good = bearer(&platform.good());
        let mut all = tokio::task::JoinSet::new();
        for client in 1..=50 {
            let (srv, good) = (Arc::clone(&srv), good.clone());
            all.spawn(async move { srv.get(client, "/t", &good).await });
        }
        let all = all.join_all().await;
        let playing = all.iter().filter(|a| a.status() == 200).count();
        assert!(all.iter().all(|a| matches!(a.status(), 200 | 429)));
        assert_eq!(playing, if on_limit == "reject_new" { 3 } else { 50 });
        let listeners = || srv.mounts.stats("/t").unwrap().listeners;
        for _ in 0..50 {
            if listeners() == 3 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        sleep(Duration::from_millis(300)).await;
        assert_eq!(listeners(), 3, "{on_limit}");
    }
}

#[tokio::test]
async fn a_new_device_can_be_refused_instead() {
    let platform = Platform::new();
    let more = "max_streams = 1\non_limit = \"reject_new\"";
    let srv = start("reject", "auth_max_failures = 2", &limited(&platform, more)).await;
    srv.source("/t").await;
    let good = bearer(&platform.good());
    let mut first = srv.get(1, "/t", &good).await;
    for _ in 0..5 {
        let a = srv.get(2, "/t", &good).await;
        assert_eq!(a.status(), 429);
        assert!(a.body().await.contains("as many devices"));
    }
    assert!(!first.ends().await);
    // No lockout: the titles go on, and as soon as there is room the sound too.
    assert_eq!(srv.get(2, "/t/metadata", &good).await.status(), 200);
    // The same player takes its own place.
    let same = srv.get(1, "/t", &good).await;
    assert_eq!(same.status(), 200);
    assert!(first.ends().await);
    drop(same);
    sleep(Duration::from_millis(300)).await;
    assert_eq!(srv.get(2, "/t", &good).await.status(), 200);
}

#[tokio::test]
async fn a_listener_is_found_wherever_it_hears() {
    let platform = Platform::new();
    let config = limited(&platform, "max_streams = 1").replacen(
        "auth = [\"token\"]",
        "auth = [\"token\"]\nfallback = \"/open\"",
        1,
    );
    let srv = start("streams-move", "", &config).await;
    for mount in ["/both", "/open"] {
        srv.source(mount).await;
    }
    let good = bearer(&platform.good());
    // /t is off air, so this one hears /open.
    let mut first = srv.get(1, "/t", &good).await;
    let mut audio = [0; 417];
    first.stream.read_exact(&mut audio).await.unwrap();
    let mut second = srv.get(2, "/both", &good).await;
    assert!(first.ends().await && !second.ends().await);

    // An operator moves it, and it still has the user's only place.
    let request = format!(
        "GET /admin/moveclients?mount=/both&destination=/open HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
    );
    assert_eq!(srv.send("127.0.0.1", &request).await.status(), 200);
    let listeners = |m: &str| srv.mounts.stats(m).unwrap().listeners;
    for _ in 0..30 {
        if listeners("/open") == 1 {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!((listeners("/both"), listeners("/open")), (0, 1));
    let mut third = srv.get(3, "/both", &good).await;
    assert!(second.ends().await && !third.ends().await);
}

#[tokio::test]
async fn a_relay_on_demand_is_not_started_for_one_too_many() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/x", upstream.local_addr().unwrap());
    let asked = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((_s, _)) = upstream.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let login = "access = \"private\"\nauth = [\"basic\"]\nmax_streams = 1\non_limit = \"reject_new\"\nbasic = { users = { ana = \"ANA\" } }\n";
    let mounts = format!(
        "[[mount]]\npath = \"/a\"\nsource_password_env = \"PW\"\n{login}[[mount]]\npath = \"/r\"\n{login}[mount.relay]\nurl = {url:?}\non_demand = true\n"
    );
    let srv = start("relay-limit", "", &mounts).await;
    srv.source("/a").await;
    let _first = srv.get(1, "/a", ANA).await;
    assert_eq!(srv.get(2, "/r", ANA).await.status(), 429);
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_new_limit_sends_nobody_away() {
    let platform = Platform::new();
    let srv = start("streams-reload", "", &limited(&platform, "")).await;
    srv.source("/t").await;
    let good = bearer(&platform.good());
    let mut old = Vec::new();
    for client in 1..=3 {
        old.push(srv.get(client, "/t", &good).await);
    }
    let changes = srv
        .reload(&srv.config.replace(
            "auth = [\"token\"]\n",
            "auth = [\"token\"]\nmax_streams = 2\n",
        ))
        .await;
    assert!(
        changes.iter().any(|c| c.what == "mount /t: max_streams"),
        "{changes:?}"
    );
    assert!(changes.iter().all(|c| c.applied && !c.drops), "{changes:?}");
    for a in &mut old {
        assert!(!a.ends().await);
    }
    // It holds for the next one, and those before count.
    let mut next = srv.get(4, "/t", &good).await;
    assert!(old[0].ends().await && old[1].ends().await);
    assert!(!old[2].ends().await && !next.ends().await);
}

#[tokio::test]
async fn a_tier_opens_what_the_config_says() {
    let platform = Platform::new();
    let tier = |mounts: &str| format!("[[tier]]\nname = \"gold\"\nmounts = [{mounts}]\n");
    let base = platform.config();
    let srv = start("tier", "", &format!("{base}{}", tier("\"/t\", \"/both\""))).await;
    for mount in ["/t", "/both"] {
        srv.source(mount).await;
    }
    let gold = bearer(&platform.sign(|c| {
        c["tier"] = "gold".into();
        c["mounts"] = serde_json::Value::Null;
    }));
    let named = bearer(&platform.sign(|c| c["tier"] = "gold".into()));
    let mut on_t = srv.get(1, "/t", &gold).await;
    let mut on_both = srv.get(1, "/both", &gold).await;
    let mut by_name = srv.get(2, "/t", &named).await;
    for a in [&on_t, &on_both, &by_name] {
        assert_eq!(a.status(), 200, "{}", a.head);
    }
    let with = |mounts: &str| {
        srv.config
            .replace(&tier("\"/t\", \"/both\""), &tier(mounts))
    };
    let changes = srv.reload(&with("\"/*\"")).await;
    assert!(changes.iter().all(|c| !c.drops), "{changes:?}");
    let changes = srv.reload(&with("\"/both\"")).await;
    let change = changes.iter().find(|c| c.what == "tier gold").unwrap();
    assert!(
        change.drops && change.detail.ends_with("(3 connected)"),
        "{change:?}"
    );
    assert!(on_t.ends().await);
    assert!(!on_both.ends().await && !by_name.ends().await);
    assert_eq!(srv.get(1, "/t", &gold).await.status(), 401);
    let changes = srv
        .reload(&srv.config.replace(&tier("\"/t\", \"/both\""), ""))
        .await;
    assert!(changes.iter().any(|c| c.what == "tier gold" && c.drops));
    assert!(on_both.ends().await && !by_name.ends().await);
}

#[tokio::test]
async fn a_listen_key_can_have_a_limit_of_its_own() {
    let mut keys = Keys::new("streams");
    let store = cmx_auth::Tokens::load(cmx_auth::Store::open(&keys.dir).unwrap()).unwrap();
    for name in ["radio", "car"] {
        let new = cmx_auth::NewListenKey {
            max_streams: Some(1),
            name: name.into(),
            sub: None,
            mounts: vec!["/k".into()],
            expires: None,
        };
        let (_, secret) = store.create_key(None, new, cmx_auth::unix_now()).unwrap();
        keys.text.insert(name, secret.reveal().to_owned());
    }
    drop(store);
    let srv = keys.start("k-streams", "", KEYED).await;
    srv.source("/k").await;
    let mut radio = srv.get(1, "/k", &bearer(&keys.text["radio"])).await;
    let mut car = srv.get(2, "/k", &bearer(&keys.text["car"])).await;
    let mut free = srv.get(3, "/k", &bearer(&keys.text["good"])).await;
    let mut found = srv.get(4, "/k", &bearer(&keys.text["radio"])).await;
    assert_eq!(found.status(), 200);
    assert!(radio.ends().await);
    assert!(!car.ends().await && !free.ends().await && !found.ends().await);
}

#[tokio::test]
async fn a_stream_can_end_with_its_token() {
    let platform = Platform::new();
    let config = platform.config().replacen(
        "auth = [\"token\"]",
        "auth = [\"token\"]\nenforce_expiry = true",
        1,
    );
    let srv = start("expiry", "", &config).await;
    for mount in ["/t", "/both"] {
        srv.source(mount).await;
    }
    // Good for 3 s more, as clocks may differ by a minute.
    let soon = cmx_auth::unix_now() - 57;
    let old = bearer(&platform.sign(|c| c["exp"] = soon.into()));
    let mut ending = [
        srv.get(1, "/t", &old).await,
        srv.get(1, "/t/metadata", &old).await,
    ];
    let mut going_on = [
        srv.get(2, "/t", &bearer(&platform.good())).await,
        srv.get(2, "/both", &old).await,
        srv.get(2, "/both/metadata", &old).await,
    ];
    for a in ending.iter().chain(&going_on) {
        assert_eq!(a.status(), 200, "{}", a.head);
    }
    sleep(Duration::from_millis(3200)).await;
    for a in &mut ending {
        assert!(a.ends().await, "{}", a.head);
    }
    for a in &mut going_on {
        assert!(!a.ends().await, "{}", a.head);
    }
    assert_eq!(srv.get(1, "/t", &old).await.status(), 401);
}

/// `/t` and `/k`, where who is refused hears `/msg`.
fn with_message(platform: &Platform, more: &str) -> String {
    format!(
        "{}[[mount]]\npath = \"/t\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"token\", \"key\"]\non_denied = \"/msg\"\n{more}\n\
         [[mount]]\npath = \"/msg\"\nsource_password_env = \"PW\"\n{MSG}\n\
         [listener_tokens]\naudience = \"radio.test\"\n{}",
        "",
        platform.key("")
    )
}

/// Replaced in a test that needs something else there.
const MSG: &str = "max_listeners = 50";

fn denied(a: &Answer) -> Option<&str> {
    a.head
        .lines()
        .find_map(|l| l.strip_prefix("Castomatrix-Denied: "))
}

#[tokio::test]
async fn who_is_refused_hears_the_other_mount() {
    let platform = Platform::new();
    let srv = start(
        "denied",
        "auth_max_failures = 3",
        &with_message(&platform, ""),
    )
    .await;
    srv.source("/t").await;
    let mut all: Vec<String> = platform.refused().iter().map(|t| bearer(t)).collect();
    all.extend([String::new(), login("ana", "x")]);

    // Nobody plays the message: the refusal as without it.
    for sent in &all {
        let a = srv.get(1, "/t", sent).await;
        assert_eq!((a.status(), denied(&a)), (401, None), "{sent}");
        assert!(a.head.contains("WWW-Authenticate: Bearer"), "{}", a.head);
    }
    srv.source("/msg").await;
    let without_ids = |head: &str| {
        let lines = head.lines().filter(|l| {
            !["Date", "Castomatrix-Session", "Castomatrix-Start"]
                .iter()
                .any(|h| l.starts_with(h))
        });
        lines.collect::<Vec<_>>().join("\n")
    };
    let mut answers = std::collections::BTreeSet::new();
    for sent in &all {
        for method in ["GET", "HEAD"] {
            let mut a = srv.ask(1, method, "/t", sent).await;
            assert_eq!((a.status(), denied(&a)), (200, Some("login")), "{sent}");
            answers.insert(without_ids(&a.head));
            if method == "GET" {
                let mut audio = [0; 417];
                a.stream.read_exact(&mut audio).await.unwrap();
            }
        }
        // Titles stay closed: so a page can tell.
        for path in &channels("/t")[1..] {
            let a = srv.get(1, path, sent).await;
            assert_eq!((a.status(), denied(&a)), (401, None), "{path}");
        }
    }
    assert_eq!(answers.len(), 1, "the same for every reason: {answers:?}");
    let played = "castomatrix_denied_played_total{mount=\"/t\",why=\"login\"}";
    assert_eq!(srv.metric(played).await, all.len() as u64);

    // Who is let in hears what they asked for.
    let mut good = srv.get(1, "/t", &bearer(&platform.good())).await;
    assert_eq!((good.status(), denied(&good)), (200, None));
    let listening = srv.get(1, "/t", "").await;
    let here = || ["/t", "/msg"].map(|m| srv.mounts.stats(m).unwrap().listeners);
    for _ in 0..50 {
        if here() == [1, 1] {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(here(), [1, 1], "a listener of the mount that plays");
    drop(listening);

    // Guesses count as ever, and a lockout is no missing subscription.
    for forged in platform.forged() {
        srv.get(9, "/t", &bearer(&forged)).await;
    }
    let a = srv.get(9, "/t", &bearer(&platform.good())).await;
    assert_eq!((a.status(), denied(&a)), (429, None));

    // Who loses the access is cut, and hears the message when the player comes again.
    let other = srv
        .config
        .replace(&platform.key(""), &Platform::new().key(""));
    srv.reload(&other).await;
    assert!(good.ends().await);
    let a = srv.get(1, "/t", &bearer(&platform.good())).await;
    assert_eq!(denied(&a), Some("login"));
}

#[tokio::test]
async fn a_message_that_cannot_be_played_changes_nothing() {
    let platform = Platform::new();
    let base = with_message(&platform, "");
    for (test, more, from, status) in [
        ("full", "max_listeners = 1", 2, 401),
        ("address", "allow_cidrs = [\"198.51.100.0/24\"]", 1, 401),
        ("http", "transport = \"http_only\"", 1, 401),
    ] {
        let config = base.replace(MSG, more);
        let srv = start(&format!("denied-{test}"), "", &config).await;
        srv.source("/msg").await;
        let _full = srv.get(1, "/msg", "").await;
        let a = srv.get(from, "/t", "").await;
        assert_eq!((a.status(), denied(&a)), (status, None), "{test}");
        assert!(a.head.contains("WWW-Authenticate"), "{test}: {}", a.head);
    }
    // Over plain HTTP it says what is wrong, not that somebody should subscribe.
    let srv = start("denied-plain", "", &base).await;
    srv.source("/msg").await;
    let a = plain(&srv, 1, "/t", "").await;
    assert_eq!((a.status(), denied(&a)), (403, None));
}

#[tokio::test]
async fn one_device_too_many_hears_that() {
    let platform = Platform::new();
    let more = "max_streams = 1\non_limit = \"reject_new\"\non_too_many = \"/many\"";
    let config = with_message(&platform, more)
        + "[[mount]]\npath = \"/many\"\nsource_password_env = \"PW\"\n";
    let srv = start("too-many", "", &config).await;
    srv.source("/t").await;
    let good = bearer(&platform.good());
    let mut first = srv.get(1, "/t", &good).await;
    assert_eq!(srv.get(2, "/t", &good).await.status(), 429, "off air");
    srv.source("/many").await;
    let second = srv.get(2, "/t", &good).await;
    assert_eq!((second.status(), denied(&second)), (200, Some("too_many")));
    assert_eq!(srv.mounts.stats("/many").unwrap().listeners, 1);
    assert!(!first.ends().await);
    drop(first);
    sleep(Duration::from_millis(300)).await;
    // It isn't counted for the message.
    let again = srv.get(2, "/t", &good).await;
    assert_eq!((again.status(), denied(&again)), (200, None));
    drop(second);

    // With the other rule it is the one that was there.
    let kick = config.replace("\non_limit = \"reject_new\"", "");
    let srv = start("too-many-kick", "", &kick).await;
    for mount in ["/t", "/many"] {
        srv.source(mount).await;
    }
    let mut first = srv.get(1, "/t", &good).await;
    let mut second = srv.get(2, "/t", &good).await;
    assert!(first.ends().await);
    let back = srv.get(1, "/t", &good).await;
    assert_eq!(denied(&back), Some("too_many"));
    assert!(!second.ends().await);
}

#[tokio::test]
async fn a_relay_does_not_pass_the_message_on() {
    let platform = Platform::new();
    let origin = start("denied-origin", "", &with_message(&platform, "")).await;
    for mount in ["/t", "/msg"] {
        origin.source(mount).await;
    }
    let relay = |mount: &str, query: &str| {
        format!(
            "[[mount]]\npath = \"{mount}\"\n[mount.relay]\nurl = \"http://{}/t{query}\"\n",
            origin.addr
        )
    };
    let good = format!("?token={}", platform.good());
    let edge = start(
        "denied-edge",
        "",
        &(relay("/good", &good) + &relay("/bad", "?token=x")),
    )
    .await;
    let live = |m: &str| edge.mounts.stats(m).unwrap().content_type.is_some();
    for _ in 0..100 {
        if live("/good") {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(live("/good"));
    assert!(!live("/bad"));
    let refused = "castomatrix_relay_failures_total{mount=\"/bad\",reason=\"refused\"}";
    assert!(edge.metric(refused).await > 0);
}

#[tokio::test]
async fn a_radio_with_a_revoked_key_hears_why() {
    let keys = Keys::new("denied");
    let mounts = KEYED.replacen(
        "auth = [\"key\"]",
        "auth = [\"key\"]\non_denied = \"/open\"",
        1,
    );
    let srv = keys.start("k-denied", "", &mounts).await;
    for mount in ["/k", "/open"] {
        srv.source(mount).await;
    }
    for key in keys.refused() {
        for a in [
            srv.get(1, &format!("/k?key={key}"), "").await,
            srv.get(1, "/k", &login("radio", &key)).await,
        ] {
            assert_eq!((a.status(), denied(&a)), (200, Some("login")));
        }
    }
    let a = srv
        .get(1, &format!("/k?key={}", keys.text["good"]), "")
        .await;
    assert_eq!((a.status(), denied(&a)), (200, None));
}

/// How many hear `/t`, and how many the message.
fn hear(srv: &Srv) -> [usize; 2] {
    ["/t", "/msg"].map(|m| srv.mounts.stats(m).unwrap().listeners)
}

/// Reads for so many seconds: whether it went on until then, and how many bytes came.
async fn hears(a: &mut Answer, seconds: f32) -> (bool, usize) {
    let (mut buf, mut sum) = (vec![0; 64 * 1024], 0);
    let end = tokio::time::Instant::now() + Duration::from_secs_f32(seconds);
    loop {
        match tokio::time::timeout_at(end, a.stream.read(&mut buf)).await {
            Err(_) => return (true, sum),
            Ok(Ok(n)) if n > 0 => sum += n,
            Ok(_) => return (false, sum),
        }
    }
}

const SHORT: &str = "preview = \"5s\"\npreview_every = \"1m\"";

#[tokio::test]
async fn after_a_preview_the_message_goes_on() {
    let platform = Platform::new();
    let srv = start("preview", "", &with_message(&platform, SHORT)).await;
    for mount in ["/t", "/msg"] {
        srv.source(mount).await;
    }
    // Who shows something that is not good is no newcomer.
    for token in platform.refused() {
        let a = srv.get(1, "/t", &bearer(&token)).await;
        assert_eq!(denied(&a), Some("login"));
        let a = srv.get(1, &format!("/t?token={token}"), "").await;
        assert_eq!(denied(&a), Some("login"));
    }
    let head = srv.ask(1, "HEAD", "/t", "").await;
    assert_eq!((head.status(), denied(&head)), (200, Some("preview")));
    for path in &channels("/t")[1..] {
        assert_eq!(srv.get(1, path, "").await.status(), 401, "{path}");
    }
    sleep(Duration::from_millis(300)).await;
    let began = "castomatrix_previews_total{mount=\"/t\"}";
    assert_eq!((srv.metric(began).await, hear(&srv)), (0, [0, 0]));

    let mut a = srv.get(1, "/t?session=preview-1", "").await;
    assert_eq!((a.status(), denied(&a)), (200, Some("preview")));
    let (on, _) = hears(&mut a, 3.0).await;
    assert!(on && hear(&srv) == [1, 0], "{:?}", hear(&srv));
    // The same player again: the rest, some two seconds.
    let mut again = srv.get(1, "/t", "").await;
    assert_eq!(denied(&again), Some("preview"));
    let ((first, _), (second, heard)) = tokio::join!(hears(&mut a, 5.0), hears(&mut again, 5.0));
    assert!(first && second, "both go on on the same connection");
    assert_eq!(hear(&srv), [0, 2]);
    assert!(heard > 417 * 100, "{heard}");
    assert_eq!(srv.metric(began).await, 1);
    let played = "castomatrix_denied_played_total{mount=\"/t\",why=\"login\"}";
    let before = srv.metric(played).await;
    let a = srv.get(1, "/t", "").await;
    assert_eq!(denied(&a), Some("login"), "no second one");
    assert_eq!(srv.metric(played).await, before + 1);
    // Another one behind the same address, and who has a login.
    let a = srv.get(1, "/t", "User-Agent: other\r\n").await;
    assert_eq!(denied(&a), Some("preview"));
    let a = srv.get(1, "/t", &bearer(&platform.good())).await;
    assert_eq!((a.status(), denied(&a)), (200, None));
}

#[tokio::test]
async fn a_preview_ends_the_connection_if_nothing_can_go_on() {
    let platform = Platform::new();
    let base = with_message(&platform, SHORT);
    let silent = base.replace("on_denied = \"/msg\"\n", "");
    // Off air, full, and none at all.
    let full = base.replace(MSG, "max_listeners = 1");
    let (off, full, none) = (
        start("preview-off", "", &base).await,
        start("preview-full", "", &full).await,
        start("preview-none", "", &silent).await,
    );
    full.source("/msg").await;
    let _takes_it = full.get(7, "/msg", "").await;
    for srv in [&off, &full, &none] {
        srv.source("/t").await;
    }
    let one = async |srv: &Srv| {
        let mut a = srv.get(1, "/t", "").await;
        assert_eq!(denied(&a), Some("preview"));
        assert!(hears(&mut a, 4.5).await.0, "not too early");
        assert!(!hears(&mut a, 3.0).await.0, "not too late");
        let a = srv.get(1, "/t", "").await;
        assert_eq!((a.status(), denied(&a)), (401, None));
        assert!(a.head.contains("WWW-Authenticate"));
    };
    tokio::join!(one(&off), one(&full), one(&none));
}

#[tokio::test]
async fn previews_leave_half_of_the_places() {
    let platform = Platform::new();
    let config = with_message(&platform, &format!("{SHORT}\nmax_listeners = 5"));
    let srv = start("preview-half", "", &config).await;
    for mount in ["/t", "/msg"] {
        srv.source(mount).await;
    }
    let mut here = Vec::new();
    for (client, hears) in [(1, "preview"), (2, "preview"), (3, "login")] {
        let a = srv.get(client, "/t", "").await;
        assert_eq!(denied(&a), Some(hears), "{client}");
        here.push(a);
    }
    for client in 4..7 {
        let a = srv.get(client, "/t", &bearer(&platform.good())).await;
        assert_eq!((a.status(), denied(&a)), (200, None), "{client}");
        here.push(a);
    }
    assert_eq!(hear(&srv), [5, 1]);
    drop(here.remove(0));
    sleep(Duration::from_millis(300)).await;
    // Refused for the lack of a place, it has not had its preview.
    assert_eq!(denied(&srv.get(3, "/t", "").await), Some("preview"));

    // The server's half is for all mounts together.
    let limits = "max_listeners = 3\nmax_connections = 50";
    let config = with_message(&platform, SHORT).replace(MSG, "max_listeners = 3");
    let srv = start("preview-half-all", limits, &config).await;
    for mount in ["/t", "/msg"] {
        srv.source(mount).await;
    }
    let _first = srv.get(1, "/t", "").await;
    assert_eq!(denied(&srv.get(2, "/t", "").await), Some("login"));
}

#[tokio::test]
async fn reloads_moves_and_fallbacks_of_a_preview() {
    let platform = Platform::new();
    let more = "preview = \"30s\"\nfallback = \"/b\"";
    let other = "[[mount]]\npath = \"/b\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"token\", \"key\"]\npreview = \"30s\"\n";
    let srv = start(
        "preview-reload",
        "",
        &(with_message(&platform, more) + other),
    )
    .await;
    for mount in ["/b", "/msg"] {
        srv.source(mount).await;
    }
    let mut a = srv.get(1, "/t", "").await;
    assert_eq!(denied(&a), Some("preview"), "on the fallback");
    srv.source("/t").await;
    assert!(hears(&mut a, 0.5).await.0);

    let moved = async |to: &str| {
        let request = format!(
            "GET /admin/moveclients?mount=/t&destination={to} HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
        );
        srv.send("127.0.0.1", &request).await;
        hear(&srv)
    };
    assert_eq!(moved("/b").await, [1, 0], "that one is private");
    assert_eq!(moved("/msg").await, [0, 1]);

    // Without `preview` there, nobody without a login may stay.
    let mut a = srv.get(2, "/t", "").await;
    let mut good = srv.get(3, "/t", &bearer(&platform.good())).await;
    let without = srv.config.replace("preview = \"30s\"\n", "");
    let changes = srv.reload(&without).await;
    let change = changes
        .iter()
        .find(|c| c.what == "mount /t: preview")
        .unwrap();
    assert!(change.drops && change.detail.contains("1 "), "{change:?}");
    assert!(a.ends().await && !good.ends().await);
    assert_eq!(denied(&srv.get(2, "/t", "").await), Some("login"));

    // A change of the length is for the next ones, and a mount that opens is open.
    let short = srv.config.replace(
        "preview = \"30s\"",
        "preview = \"5s\"\npreview_every = \"1m\"",
    );
    srv.reload(&short).await;
    let mut a = srv.get(4, "/t", "").await;
    assert_eq!(denied(&a), Some("preview"));
    let tail = short.find("[[mount]]\npath = \"/t\"").unwrap();
    let end = short.find("fallback = \"/b\"").unwrap();
    let mut open = short.clone();
    open.replace_range(
        tail..end + "fallback = \"/b\"".len(),
        "[[mount]]\npath = \"/t\"\nsource_password_env = \"PW\"",
    );
    srv.reload(&open).await;
    assert!(hears(&mut a, 8.0).await.0, "nobody has to go now");
    assert_eq!(hear(&srv)[0], 2);
}

#[tokio::test]
async fn a_relay_without_a_login_gets_no_preview() {
    let platform = Platform::new();
    let origin = start("preview-origin", "", &with_message(&platform, SHORT)).await;
    for mount in ["/t", "/msg"] {
        origin.source(mount).await;
    }
    let relay = format!(
        "[[mount]]\npath = \"/r\"\n[mount.relay]\nurl = \"http://{}/t\"\n",
        origin.addr
    );
    // Over plain HTTP from this machine, which is private.
    let edge = start("preview-edge", "", &relay).await;
    sleep(Duration::from_secs(1)).await;
    assert!(edge.mounts.stats("/r").unwrap().content_type.is_none());
    let refused = "castomatrix_relay_failures_total{mount=\"/r\",reason=\"refused\"}";
    assert!(edge.metric(refused).await > 0);
}

#[tokio::test]
async fn the_message_can_be_a_relay_on_demand() {
    let platform = Platform::new();
    let origin = start("message-origin", "", MOUNTS).await;
    origin.source("/open").await;
    let more = format!(
        "[mount.relay]\nurl = \"http://{}/open\"\non_demand = true",
        origin.addr
    );
    let config = with_message(&platform, "").replace(MSG, &more).replace(
        "path = \"/msg\"\nsource_password_env = \"PW\"",
        "path = \"/msg\"",
    );
    let srv = start("message-edge", "", &config).await;
    let mut a = srv.get(1, "/t", "").await;
    assert_eq!((a.status(), denied(&a)), (200, Some("login")));
    assert!(hears(&mut a, 0.5).await.1 > 417);
}

/// Somebody who may end streams, with tokens for the API and a listen key of `u123`.
struct Desk {
    dir: PathBuf,
    admin: String,
    /// Of the website: for `/t` only.
    site: String,
    viewer: String,
    /// For `/t` only.
    operator: String,
    /// The ID and the text.
    key: (String, String),
}

impl Desk {
    fn new(test: &str) -> Self {
        use cmx_auth::Role;
        let dir = std::env::temp_dir().join(format!("cmx-desk-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tokens = cmx_auth::Tokens::load(cmx_auth::Store::open(&dir).unwrap()).unwrap();
        let now = cmx_auth::unix_now();
        let token = |role, mounts: &[&str]| {
            let new = cmx_auth::NewToken {
                name: "x".into(),
                role,
                mounts: mounts.iter().map(|m| (*m).to_owned()).collect(),
                priority: None,
                expires: None,
            };
            let (_, secret) = tokens.create(new, now).unwrap();
            secret.reveal().to_owned()
        };
        let new = cmx_auth::NewListenKey {
            max_streams: None,
            name: "radio".into(),
            sub: Some("u123".into()),
            mounts: vec!["/k".into()],
            expires: None,
        };
        let (key, secret) = tokens.create_key(None, new, now).unwrap();
        Self {
            admin: token(Role::Admin, &[]),
            site: token(Role::Keys, &["/t"]),
            viewer: token(Role::Viewer, &[]),
            operator: token(Role::Operator, &["/t"]),
            key: (key.id.clone(), secret.reveal().to_owned()),
            dir,
        }
    }

    async fn start(&self, platform: &Platform, more: &str) -> Srv {
        let server = format!("state_dir = {:?}", self.dir);
        let key = "[[mount]]\npath = \"/k\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"key\"]\n";
        let config = platform
            .config()
            .replacen("[[mount]]", &format!("{key}[[mount]]"), 1);
        start_with(
            "desk",
            &server,
            "",
            "auth_max_failures = 3",
            &(config + more),
        )
        .await
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn end(srv: &Srv, token: &str, body: &str) -> (u16, serde_json::Value) {
    let request = format!(
        "POST /api/v1/sessions/revoke HTTP/1.1\r\nHost: localhost\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        bearer(token),
        body.len()
    );
    let a = srv.send("127.0.0.1", &request).await;
    let status = a.status();
    (status, serde_json::from_str(&a.body().await).unwrap())
}

#[tokio::test]
async fn all_streams_of_a_user_end_at_once() {
    let (platform, desk) = (Platform::new(), Desk::new("sub"));
    let srv = desk.start(&platform, "").await;
    for mount in ["/t", "/both", "/k"] {
        srv.source(mount).await;
    }
    let now = cmx_auth::unix_now();
    let old = bearer(&platform.sign(|c| c["iat"] = now.into()));
    let undated = bearer(&platform.good());
    let other = bearer(&platform.sign(|c| c["sub"] = "u9".into()));
    let key = format!("/k?key={}", desk.key.1);

    let mut gone = vec![
        srv.get(1, "/t", &old).await,
        srv.get(2, "/both", &undated).await,
        srv.get(2, "/t/metadata", &old).await,
        srv.get(3, &key, "").await,
    ];
    let mut stay = vec![
        srv.get(4, "/t", &other).await,
        srv.get(4, "/both", ANA).await,
    ];
    for a in gone.iter().chain(&stay) {
        assert_eq!(a.status(), 200, "{}", a.head);
    }
    let (status, answer) = end(&srv, &desk.admin, r#"{"sub": "u123"}"#).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["disconnected"], 3, "titles are no stream: {answer}");
    assert_eq!(answer["listen_keys_left"], 1);
    assert_eq!(answer["listen_keys_revoked"], 0);
    assert!(answer["remembered_until"].is_string());
    for a in &mut gone {
        assert!(a.ends().await, "{}", a.head);
    }
    for a in &mut stay {
        assert!(!a.ends().await, "{}", a.head);
    }

    // The old links are dead on every channel, and lock nobody out.
    for path in channels("/t") {
        for token in [&old, &undated] {
            assert_eq!(srv.get(1, &path, token).await.status(), 401, "{path}");
        }
    }
    // A new one works, and so does the key, which was left.
    let new = bearer(&platform.sign(|c| c["iat"] = (now + 30).into()));
    assert_eq!(srv.get(1, "/t", &new).await.status(), 200);
    let mut radio = srv.get(3, &key, "").await;
    assert_eq!(radio.status(), 200);
    assert_eq!(srv.metric("castomatrix_revocations").await, 1);

    let (status, answer) = end(&srv, &desk.admin, r#"{"sub": "u123", "listen_keys": true}"#).await;
    assert_eq!((status, &answer["listen_keys_revoked"]), (200, &1.into()));
    assert_eq!(answer["listen_keys_left"], 0);
    assert!(radio.ends().await);
    assert_eq!(srv.get(3, &key, "").await.status(), 401);
    // Nobody of that name is there.
    let (status, answer) = end(&srv, &desk.admin, r#"{"sub": "nobody"}"#).await;
    assert_eq!((status, &answer["disconnected"]), (200, &0.into()));
}

#[tokio::test]
async fn one_token_or_listen_key_ends() {
    let (platform, desk) = (Platform::new(), Desk::new("jti"));
    let srv = desk.start(&platform, "").await;
    for mount in ["/t", "/k"] {
        srv.source(mount).await;
    }
    let now = cmx_auth::unix_now();
    let sign = |jti: &str| {
        bearer(&platform.sign(|c| {
            c["jti"] = jti.into();
            c["iat"] = (now + 30).into();
        }))
    };
    let (one, two) = (sign("t-1"), sign("t-2"));
    let mut first = srv.get(1, "/t", &one).await;
    let mut second = srv.get(1, "/t", &two).await;
    let (status, answer) = end(&srv, &desk.admin, r#"{"jti": "t-1"}"#).await;
    assert_eq!(status, 200);
    assert!(answer["disconnected"].is_null(), "{answer}");
    assert!(first.ends().await && !second.ends().await);
    assert_eq!(srv.get(1, "/t", &one).await.status(), 401);
    assert_eq!(srv.get(1, "/t", &two).await.status(), 200);

    let key = format!("/k?key={}", desk.key.1);
    let mut radio = srv.get(3, &key, "").await;
    let body = format!(r#"{{"listen_key": "{}"}}"#, desk.key.0);
    // Not one of the website's.
    assert_eq!(end(&srv, &desk.site, &body).await.0, 404);
    let (status, answer) = end(&srv, &desk.admin, &body).await;
    assert_eq!((status, &answer["disconnected"]), (200, &1.into()));
    assert!(answer["remembered_until"].is_null());
    assert!(radio.ends().await);
    assert_eq!(srv.get(3, &key, "").await.status(), 401);
    assert_eq!(end(&srv, &desk.admin, &body).await.0, 404);
}

#[tokio::test]
async fn a_website_ends_streams_on_its_own_mounts_only() {
    let (platform, desk) = (Platform::new(), Desk::new("site"));
    let srv = desk.start(&platform, "").await;
    for mount in ["/t", "/both", "/k"] {
        srv.source(mount).await;
    }
    let old = bearer(&platform.sign(|c| c["iat"] = cmx_auth::unix_now().into()));
    let mut own = srv.get(1, "/t", &old).await;
    let mut others = srv.get(1, "/both", &old).await;
    let (status, answer) = end(&srv, &desk.site, r#"{"sub": "u123", "listen_keys": true}"#).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["disconnected"], 1);
    assert_eq!(answer["listen_keys_revoked"], 0, "it is another's");
    assert!(own.ends().await && !others.ends().await);
    assert_eq!(srv.get(1, "/t", &old).await.status(), 401);
    assert_eq!(srv.get(1, "/both", &old).await.status(), 200);
    let key = format!("/k?key={}", desk.key.1);
    assert_eq!(srv.get(3, &key, "").await.status(), 200);

    assert_eq!(end(&srv, &desk.viewer, r#"{"sub": "u123"}"#).await.0, 403);
    for bad in [
        "{}",
        r#"{"sub": "a", "jti": "b"}"#,
        r#"{"jti": "a", "listen_keys": true}"#,
        r#"{"sub": ""}"#,
        r#"{"sub": "a\u0000b"}"#,
        r#"{"sub": 1}"#,
        r#"{"user": "a"}"#,
    ] {
        assert_eq!(end(&srv, &desk.admin, bad).await.0, 400, "{bad}");
    }
}

/// The program that ended them may have been restarted for just that.
#[tokio::test]
async fn a_restart_or_reload_opens_no_old_link() {
    let (platform, desk) = (Platform::new(), Desk::new("restart"));
    let old = bearer(&platform.sign(|c| c["iat"] = cmx_auth::unix_now().into()));
    let srv = desk.start(&platform, "").await;
    srv.source("/t").await;
    assert_eq!(end(&srv, &desk.admin, r#"{"sub": "u123"}"#).await.0, 200);
    srv.reload(
        &srv.config
            .replace("auth_max_failures = 3", "auth_max_failures = 4"),
    )
    .await;
    assert_eq!(srv.get(1, "/t", &old).await.status(), 401);
    drop(srv);
    // The file is free once the old server is gone.
    let mut srv = None;
    for _ in 0..50 {
        sleep(Duration::from_millis(100)).await;
        let new = desk.start(&platform, "").await;
        if new.metric("castomatrix_revocations").await == 1 {
            srv = Some(new);
            break;
        }
    }
    let srv = srv.expect("the list is read again");
    srv.source("/t").await;
    assert_eq!(srv.get(1, "/t", &old).await.status(), 401);
}

/// Whoever is half in when the streams end must not be forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_slips_in_while_the_streams_end() {
    let (platform, desk) = (Platform::new(), Desk::new("race"));
    let srv = Arc::new(desk.start(&platform, "").await);
    srv.source("/t").await;
    let old = bearer(&platform.sign(|c| c["iat"] = cmx_auth::unix_now().into()));
    let mut coming = tokio::task::JoinSet::new();
    for i in 0..50 {
        let (srv, old) = (Arc::clone(&srv), old.clone());
        coming.spawn(async move {
            sleep(Duration::from_millis(i)).await;
            srv.get(u8::try_from(i).unwrap(), "/t", &old).await
        });
    }
    sleep(Duration::from_millis(25)).await;
    assert_eq!(end(&srv, &desk.admin, r#"{"sub": "u123"}"#).await.0, 200);
    let (mut let_in, mut refused) = (Vec::new(), 0);
    while let Some(a) = coming.join_next().await {
        let a = a.unwrap();
        match a.status() {
            200 => let_in.push(a),
            401 => refused += 1,
            n => panic!("{n}"),
        }
    }
    assert!(refused > 0);
    for a in &mut let_in {
        assert!(a.ends().await, "{}", a.head);
    }
}

#[tokio::test]
async fn a_cookie_and_a_fallback_help_nobody() {
    let (platform, desk) = (Platform::new(), Desk::new("cookie"));
    let open = "fallback = \"/open\"\n";
    let srv = start_with(
        "desk-fallback",
        &format!("state_dir = {:?}", desk.dir),
        "",
        "",
        &platform
            .config()
            .replace("path = \"/t\"\n", &format!("path = \"/t\"\n{open}")),
    )
    .await;
    srv.source("/open").await;
    let token = platform.sign(|c| c["iat"] = cmx_auth::unix_now().into());
    // `/t` is off the air, so this is the sound of `/open`.
    let mut moved = srv.get(1, "/t", &bearer(&token)).await;
    assert_eq!(moved.status(), 200, "{}", moved.head);
    let page = srv
        .ask(
            1,
            "POST",
            "/auth/session",
            &format!("{}Origin: https://a.test\r\n", bearer(&token)),
        )
        .await;
    let (cookie, _) = cookie(&page);
    let mut player = srv.get(2, "/t", &cookie).await;
    assert_eq!(player.status(), 200, "{}", player.head);
    let mut public = srv.get(3, "/open", "").await;
    let (_, answer) = end(&srv, &desk.admin, r#"{"sub": "u123"}"#).await;
    assert_eq!(answer["disconnected"], 2);
    assert!(moved.ends().await && player.ends().await);
    assert!(!public.ends().await);
    assert_eq!(srv.get(2, "/t", &cookie).await.status(), 401);
}

/// Each revocation makes everybody look again, so the next user may be gone before anybody counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_are_counted_when_many_users_end_at_once() {
    let (platform, desk) = (Platform::new(), Desk::new("many"));
    let srv = desk.start(&platform, "").await;
    srv.source("/t").await;
    let mut all = Vec::new();
    for i in 0..60_u8 {
        let token = bearer(&platform.sign(|c| c["sub"] = format!("many-{i}").into()));
        all.push(srv.get(i, "/t", &token).await);
    }
    let bodies: Vec<_> = (0..60)
        .map(|i| format!(r#"{{"sub": "many-{i}"}}"#))
        .collect();
    for some in bodies.chunks(4) {
        let (a, b, c, d) = tokio::join!(
            end(&srv, &desk.admin, &some[0]),
            end(&srv, &desk.admin, &some[1]),
            end(&srv, &desk.admin, &some[2]),
            end(&srv, &desk.admin, &some[3])
        );
        for (status, answer) in [a, b, c, d] {
            assert_eq!((status, &answer["disconnected"]), (200, &1.into()));
        }
    }
    for a in &mut all {
        assert!(a.ends().await);
    }
}

/// Reads for that long, and then closes: how many bytes came.
async fn hears_bytes(mut a: Answer, ms: u64) -> u64 {
    let (mut buf, mut all) = (vec![0; 64 * 1024], 0);
    let read = async {
        while let Ok(n @ 1..) = a.stream.read(&mut buf).await {
            all += n as u64;
        }
    };
    let _ = timeout(Duration::from_millis(ms), read).await;
    all
}

#[tokio::test]
async fn each_stay_on_a_mount_has_one_record() {
    let (platform, desk) = (Platform::new(), Desk::new("records"));
    let on = "\n[sessions]\nenabled = true\naddresses = \"full\"\n";
    let srv = desk.start(&platform, on).await;
    for mount in ["/t", "/both", "/k", "/open"] {
        srv.source(mount).await;
    }
    let token = platform.good();
    let a = srv.get(1, "/t?session=by-token", &bearer(&token)).await;
    let heard = hears_bytes(a, 400).await;
    assert!(heard > 1000);
    // These are no listeners.
    srv.ask(1, "HEAD", "/t", &bearer(&token)).await;
    srv.get(1, "/t/metadata", &bearer(&token)).await;
    assert_eq!(srv.get(1, "/t", "").await.status(), 401);

    let key = format!("/k?session=by-key--&key={}", desk.key.1);
    let mut radio = srv.get(3, &key, "User-Agent: Radio \"X\"\r\n").await;
    let body = format!(r#"{{"listen_key": "{}"}}"#, desk.key.0);
    assert_eq!(end(&srv, &desk.admin, &body).await.0, 200);
    assert!(radio.ends().await);

    let ana = srv.get(4, "/both?session=by-password", ANA).await;
    let request = format!(
        "GET /admin/moveclients?mount=/both&destination=/open HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
    );
    assert_eq!(srv.send("127.0.0.1", &request).await.status(), 200);
    for _ in 0..50 {
        if srv.mounts.stats("/open").unwrap().listeners == 1 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    hears_bytes(ana, 400).await;
    // Still there when the server stops.
    let _last = srv.get(5, "/open?session=the-last-one", "").await;
    sleep(Duration::from_millis(1500)).await;
    drop(srv);

    let (text, lines) = records_of(&desk.dir, "server_stopped").await;
    for secret in [
        &*token,
        &desk.key.1,
        "ana",
        "anas-password-123",
        &desk.admin,
    ] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    let short = |l: &serde_json::Value| {
        let field = |k: &str| l[k].as_str().unwrap_or("-").to_owned();
        let all = ["session", "mount", "reason", "login", "sub", "address"].map(field);
        all.join(" ")
    };
    let key = lines.iter().find(|l| l["mount"] == "/k").unwrap();
    assert_eq!(key["listen_key"], *desk.key.0);
    assert_eq!(key["player"], "Radio \"X\"");
    assert_eq!(
        (&key["https"], &key["preview"]),
        (&true.into(), &false.into())
    );
    let mut got: Vec<_> = lines.iter().map(short).collect();
    got.sort();
    assert_eq!(
        got,
        [
            "by-key-- /k logged_out key u123 203.0.113.3",
            "by-password /both moved password - 203.0.113.4",
            "by-password /open closed password - 203.0.113.4",
            "by-token /t closed token u123 203.0.113.1",
            "the-last-one /open server_stopped - - 203.0.113.5",
        ]
    );
    let sum = |field: &str| {
        lines
            .iter()
            .map(|l| l[field].as_u64().unwrap())
            .sum::<u64>()
    };
    let of_token = lines.iter().find(|l| l["mount"] == "/t").unwrap();
    assert!(of_token["bytes"].as_u64().unwrap() >= heard);

    // The hours say the same, although nobody compares them.
    let stats = async {
        loop {
            match cmx_auth::stats::Stats::open(&desk.dir) {
                Ok(s) => break s,
                Err(_) => sleep(Duration::from_millis(50)).await,
            }
        }
    };
    let stats = timeout(Duration::from_secs(5), stats).await.unwrap();
    let mut all = cmx_auth::stats::Totals::default();
    stats.hours(0, u64::MAX, |h| all.add(&h.totals)).unwrap();
    assert_eq!((all.starts, all.bytes), (5, sum("bytes")));
    let (ms, of_records) = (all.ms, sum("duration_ms"));
    assert!(ms.abs_diff(of_records) <= 50, "{ms} and {of_records}");
}

/// The session records, once there is one with this text in it.
async fn records_of(dir: &std::path::Path, last: &str) -> (String, Vec<serde_json::Value>) {
    let read = || {
        let files = std::fs::read_dir(dir.join("sessions"))
            .into_iter()
            .flatten();
        let files = files.map(|f| f.unwrap().path());
        let files = files.filter(|p| p.extension().is_some_and(|e| e == "jsonl"));
        let text = files.map(|p| std::fs::read_to_string(p).unwrap());
        text.collect::<String>()
    };
    for _ in 0..100 {
        if read().contains(last) {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    let text = read();
    let lines = text.lines().map(|l| serde_json::from_str(l).unwrap());
    let lines = lines.collect();
    (text, lines)
}

#[tokio::test]
async fn a_fallback_is_the_same_stay_and_after_a_preview_it_is_another() {
    let (platform, desk) = (Platform::new(), Desk::new("records-moves"));
    let more = "[[mount]]\npath = \"/off-air\"\nsource_password_env = \"PW\"\nfallback = \"/msg\"\n[sessions]\nenabled = true\n";
    let mounts = format!("{}\n{more}", with_message(&platform, SHORT));
    let server = format!("state_dir = {:?}", desk.dir);
    let srv = start_with("records-moves", &server, "", "", &mounts).await;
    for mount in ["/t", "/msg"] {
        srv.source(mount).await;
    }
    let fallback = srv.get(1, "/off-air", "").await;
    let preview = srv.get(1, "/t", "").await;
    assert_eq!(denied(&preview), Some("preview"));
    tokio::join!(hears_bytes(fallback, 7000), hears_bytes(preview, 7000));
    sleep(Duration::from_millis(1500)).await;
    drop(srv);

    let (text, lines) = records_of(&desk.dir, "/off-air").await;
    assert!(!text.contains("203.0.113"), "{text}");
    let what = |l: &serde_json::Value| {
        let (mount, reason) = (l["mount"].as_str().unwrap(), l["reason"].as_str().unwrap());
        format!("{mount} {reason} {}", l["preview"])
    };
    let mut got: Vec<_> = lines.iter().map(what).collect();
    got.sort();
    assert_eq!(
        got,
        [
            "/msg closed false",
            "/off-air closed false",
            "/t moved true"
        ]
    );
    let of = |mount: &str| lines.iter().find(|l| l["mount"] == mount).unwrap();
    assert_eq!(of("/t")["session"], of("/msg")["session"]);
    assert_ne!(of("/t")["id"], of("/msg")["id"]);
    assert!(of("/t")["address_hash"].is_string());
    assert_eq!(of("/t")["address_hash"], of("/off-air")["address_hash"]);
    for mount in ["/t", "/msg"] {
        assert!(of(mount)["bytes"].as_u64() > Some(1000), "{mount}");
    }
}

async fn ask_json(srv: &Srv, token: &str, path: &str) -> (u16, serde_json::Value) {
    let request = format!(
        "GET /api/v1{path} HTTP/1.1\r\nHost: localhost\r\n{}\r\n",
        bearer(token)
    );
    let a = srv.send("127.0.0.1", &request).await;
    let status = a.status();
    (status, serde_json::from_str(&a.body().await).unwrap())
}

fn fits(answer: &serde_json::Value, name: &str) {
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    let doc = serde_json::from_str(cmx_api::OPENAPI).unwrap();
    compiler.add_resource("api.json", doc).unwrap();
    let at = format!("api.json#/components/schemas/{name}");
    let schema = compiler.compile(&at, &mut schemas).unwrap();
    if let Err(e) = schemas.validate(answer, schema) {
        panic!("{answer}: {e}");
    }
}

#[tokio::test]
async fn records_and_hours_are_there_at_once_for_those_who_may() {
    let (platform, desk) = (Platform::new(), Desk::new("records-api"));
    let srv = desk
        .start(&platform, "\n[sessions]\nenabled = true\n")
        .await;
    for mount in ["/t", "/k"] {
        srv.source(mount).await;
    }
    let token = bearer(&platform.good());
    let other = bearer(&platform.sign(|c| c["sub"] = "u9".into()));
    for (i, login) in [&token, &token, &other].into_iter().enumerate() {
        let a = srv.get(1, &format!("/t?session=session-{i}"), login).await;
        assert!(hears_bytes(a, 300).await > 0);
    }
    let a = srv
        .get(3, &format!("/k?session=the-radio&key={}", desk.key.1), "")
        .await;
    assert!(hears_bytes(a, 300).await > 0);
    // The server sees with its next write that they are gone.
    for _ in 0..50 {
        if ["/t", "/k"]
            .iter()
            .all(|m| srv.mounts.stats(m).unwrap().listeners == 0)
        {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }

    let found = async |who: &str, query: &str| {
        let (status, answer) = ask_json(&srv, who, &format!("/sessions{query}")).await;
        assert_eq!(status, 200, "{answer}");
        fits(&answer, "Sessions");
        let all = answer["sessions"].as_array().unwrap().iter();
        let ids: Vec<_> = all
            .map(|s| s["session"].as_str().unwrap().to_owned())
            .collect();
        (ids.join(" "), answer["next"].as_str().map(str::to_owned))
    };
    let all = "the-radio session-2 session-1 session-0";
    assert_eq!(found(&desk.admin, "").await, (all.into(), None));
    assert_eq!(
        found(&desk.operator, "").await.0,
        "session-2 session-1 session-0"
    );
    assert_eq!(
        found(&desk.operator, "?mount=/t&sub=u9").await.0,
        "session-2"
    );
    assert_eq!(
        found(&desk.operator, "?sub=u123").await.0,
        "session-1 session-0"
    );
    assert_eq!(found(&desk.admin, "?until=2027-01-01").await.0, "");
    let (first, next) = found(&desk.admin, "?limit=3").await;
    let rest = format!("?limit=3&cursor={}", next.unwrap());
    let (rest, next) = found(&desk.admin, &rest).await;
    assert_eq!((format!("{first} {rest}"), next), (all.into(), None));

    let (status, hours) = ask_json(&srv, &desk.viewer, "/stats/hours?by=month&mount=/t").await;
    assert_eq!(status, 200, "{hours}");
    fits(&hours, "Hours");
    let periods = hours["periods"].as_array().unwrap();
    let sum = |k: &str| periods.iter().map(|p| p[k].as_u64().unwrap()).sum::<u64>();
    assert_eq!((sum("starts"), sum("short")), (3, 3));
    assert!(sum("listened_ms") >= 600 && sum("bytes") > 1000, "{hours}");

    // Another station's numbers are none of its business.
    for (path, list) in [("/stats/hours", "periods"), ("/stats/songs", "songs")] {
        for (who, own_only) in [(&desk.operator, true), (&desk.viewer, false)] {
            let (status, answer) = ask_json(&srv, who, path).await;
            assert_eq!(status, 200, "{answer}");
            let all = answer[list].as_array().unwrap();
            assert!(all.iter().any(|p| p["mount"] == "/t"), "{answer}");
            assert_eq!(all.iter().all(|p| p["mount"] == "/t"), own_only, "{answer}");
        }
    }

    for (who, path, status, error) in [
        (
            &desk.operator,
            "/stats/hours?mount=/k",
            404,
            "unknown_mount",
        ),
        (
            &desk.operator,
            "/stats/songs?mount=/k",
            404,
            "unknown_mount",
        ),
        (&desk.viewer, "/sessions", 403, "forbidden"),
        (&desk.site, "/sessions", 403, "forbidden"),
        (&desk.site, "/stats/hours", 403, "forbidden"),
        (&desk.operator, "/sessions?mount=/k", 404, "unknown_mount"),
        (&desk.admin, "/sessions?limit=0", 400, "invalid_field"),
        (&desk.admin, "/sessions?user=u1", 400, "invalid_field"),
        (&desk.admin, "/sessions?cursor=../x", 400, "invalid_field"),
        (&desk.admin, "/stats/hours?by=week", 400, "invalid_field"),
        (
            &desk.admin,
            "/stats/hours?since=monday",
            400,
            "invalid_field",
        ),
    ] {
        let (got, answer) = ask_json(&srv, who, path).await;
        assert_eq!((got, &answer["error"]), (status, &error.into()), "{path}");
    }
}

#[tokio::test]
async fn without_records_the_answer_says_so() {
    let (platform, desk) = (Platform::new(), Desk::new("records-off"));
    let srv = desk.start(&platform, "").await;
    srv.source("/open").await;
    hears_bytes(srv.get(1, "/open", "").await, 300).await;
    let (status, answer) = ask_json(&srv, &desk.admin, "/sessions").await;
    assert_eq!((status, &answer["enabled"]), (200, &false.into()));
    assert_eq!(answer["sessions"], serde_json::json!([]));
    assert!(!desk.dir.join("sessions").exists());
}

#[tokio::test]
async fn songs_have_the_listeners_who_heard_them() {
    let (platform, desk) = (Platform::new(), Desk::new("songs"));
    let more =
        "[[mount]]\npath = \"/off-air\"\nsource_password_env = \"PW\"\nfallback = \"/open\"\n";
    let srv = desk.start(&platform, more).await;
    srv.source("/open").await;
    let set = |artist: &str, title: &str, isrc: Option<&str>| {
        let mut m = cmx_meta::Metadata {
            artist: Some(artist.into()),
            title: Some(title.into()),
            ..cmx_meta::Metadata::default()
        };
        m.tags
            .extend(isrc.map(|i| ("ISRC".to_owned(), i.to_owned())));
        srv.mounts.update_metadata("/open", m).unwrap();
    };
    set("Ana", "First", Some("RO-X01-27-00001"));
    sleep(Duration::from_millis(1100)).await;
    let _one = srv.get(1, "/open", "").await;
    let _fallback = srv.get(2, "/off-air", "").await;
    sleep(Duration::from_millis(1100)).await;
    set("Bo", "Second", None);
    sleep(Duration::from_millis(1500)).await;
    let _two = srv.get(3, "/open", "").await;
    sleep(Duration::from_millis(300)).await;

    let songs = async |query: &str| {
        let (status, answer) = ask_json(&srv, &desk.viewer, &format!("/stats/songs{query}")).await;
        assert_eq!(status, 200, "{answer}");
        fits(&answer, "Songs");
        answer
    };
    let short = |answer: &serde_json::Value| {
        let all = answer["songs"].as_array().unwrap().iter();
        // The title that the test's source starts with is there for a moment.
        let all = all.filter(|s| s["display_title"] != "Secret Song");
        all.map(|s| {
            format!("{} {} {}", s["mount"], s["display_title"], s["listeners"]).replace('"', "")
        })
        .collect::<Vec<_>>()
    };
    let open = songs("?mount=/open").await;
    assert_eq!(short(&open), ["/open Bo - Second 2", "/open Ana - First 1"]);
    assert_eq!(
        short(&songs("?mount=/off-air").await),
        ["/off-air Bo - Second 1", "/off-air Ana - First 1"],
        "what they heard, not what the mount would send"
    );
    let first = &open["songs"][1];
    assert_eq!(
        (&first["artist"], &first["isrc"]),
        (&"Ana".into(), &"RO-X01-27-00001".into())
    );
    assert_eq!(first["end"], open["songs"][0]["start"]);
    let ms = first["listened_ms"].as_u64().unwrap();
    assert!((500..3000).contains(&ms), "{ms}");
    // In pages, the same.
    let (mut all, mut cursor) = (Vec::new(), String::new());
    loop {
        let page = songs(&format!("?limit=1&mount=/open{cursor}")).await;
        all.extend(short(&page));
        match page["next"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(all, short(&open));
    for bad in ["?cursor=x", "?limit=0", "?by=day", "?since=x"] {
        let (status, answer) = ask_json(&srv, &desk.viewer, &format!("/stats/songs{bad}")).await;
        assert_eq!(
            (status, &answer["error"]),
            (400, &"invalid_field".into()),
            "{bad}"
        );
    }
    let (status, _) = ask_json(&srv, &desk.site, "/stats/songs").await;
    assert_eq!(status, 403);
}
