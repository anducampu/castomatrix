//! Private mounts over real sockets: who gets in, what the others can find out, and what happens to
//! listeners when a reload or an operator changes something.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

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
    let secrets = std::env::temp_dir().join(format!("cmx-private-{test}-{}", std::process::id()));
    write_secrets(&secrets, "anas-password-123", "bos-password-1234");
    let config = format!(
        r#"
[server]
admin_password_env = "PW"
secrets_file = {secrets:?}
trusted_proxies = ["127.0.0.9"]
[limits]
{limits}
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "sources", "admin", "api", "metrics"]
{mounts}"#
    );
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), |v| {
        match v {
            "PW" => Some("a-long-source-password".into()),
            // A relay needs the password itself, not a hash.
            "RELAY" => Some("anas-password-123".into()),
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
