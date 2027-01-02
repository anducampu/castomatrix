//! `[[webhook]]`: what a station's website is told, by a server over real sockets, with a website that can also
//! be slow, wrong or gone.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use cmx_core::config::reload::Change;
use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, ReloadRequest, Server};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

/// `source:a-long-source-password`
const SOURCE: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const WAIT: Duration = Duration::from_secs(20);

#[derive(Clone)]
enum Reply {
    /// As it is.
    Raw(String),
    /// A good status, and then a byte now and then for ever.
    Drip,
    Hang,
    Close,
}

fn status(line: &str, more: &str) -> Reply {
    Reply::Raw(format!(
        "HTTP/1.1 {line}\r\n{more}Content-Length: 2\r\n\r\nok"
    ))
}

#[derive(Clone, Debug)]
struct Request {
    head: String,
    body: String,
    at: Instant,
    /// Whether it was answered as taken.
    taken: bool,
}

const SCHEMAS: [(&str, &str); 2] = [
    (
        "https://schemas.test/webhook-v1.json",
        include_str!("../../../docs/schema/webhook-v1.json"),
    ),
    (
        "https://schemas.test/metadata-v1.json",
        include_str!("../../../docs/schema/metadata-v1.json"),
    ),
];

/// Compiled once: the tests look at every request again and again.
static SCHEMA: LazyLock<(boon::Schemas, boon::SchemaIndex)> = LazyLock::new(|| {
    let mut schemas = boon::Schemas::new();
    let mut c = boon::Compiler::new();
    c.enable_format_assertions();
    for (at, text) in SCHEMAS {
        let mut schema: Value = serde_json::from_str(text).unwrap();
        // Not the one on GitHub.
        schema["$id"] = at.into();
        c.add_resource(at, schema).unwrap();
    }
    let index = c.compile(SCHEMAS[0].0, &mut schemas).unwrap();
    (schemas, index)
});

fn validate(request: &Value) {
    let (schemas, index) = &*SCHEMA;
    if let Err(e) = schemas.validate(request, *index) {
        panic!("{request}: {e}");
    }
}

impl Request {
    fn events(&self) -> Vec<Value> {
        let all: Value = serde_json::from_str(&self.body).unwrap();
        assert_eq!((&all["v"], &all["webhook"]), (&json!(1), &json!("website")));
        validate(&all);
        all["events"].as_array().unwrap().clone()
    }
}

/// A station's website. Answers with what `replies` has, one after the other, and then `200`.
#[derive(Clone)]
struct Website {
    port: u16,
    got: Arc<Mutex<Vec<Request>>>,
    replies: Arc<Mutex<VecDeque<Reply>>>,
}

impl Website {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site = Self {
            port: listener.local_addr().unwrap().port(),
            got: Arc::default(),
            replies: Arc::default(),
        };
        let s = site.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let s = s.clone();
                tokio::spawn(async move { s.serve(stream).await });
            }
        });
        site
    }

    async fn serve(&self, mut s: TcpStream) {
        loop {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                match s.read_u8().await {
                    Ok(b) => head.push(b),
                    Err(_) => return,
                }
            }
            let head = String::from_utf8(head).unwrap();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "));
            let mut body = vec![0; length.unwrap().parse().unwrap()];
            s.read_exact(&mut body).await.unwrap();
            let reply = self.replies.lock().unwrap().pop_front();
            let reply = reply.unwrap_or_else(|| status("200 OK", ""));
            self.got.lock().unwrap().push(Request {
                head,
                body: String::from_utf8(body).unwrap(),
                at: Instant::now(),
                taken: match &reply {
                    Reply::Raw(r) => r.starts_with("HTTP/1.1 2"),
                    Reply::Drip => true,
                    _ => false,
                },
            });
            match reply {
                Reply::Raw(r) => {
                    if s.write_all(r.as_bytes()).await.is_err() {
                        return;
                    }
                }
                Reply::Drip => {
                    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n";
                    s.write_all(head).await.unwrap();
                    while s.write_all(b"x").await.is_ok() {
                        sleep(Duration::from_millis(50)).await;
                    }
                    return;
                }
                Reply::Hang => {
                    let _ = s.read_u8().await;
                    return;
                }
                Reply::Close => return,
            }
        }
    }

    fn then(&self, replies: &[Reply]) {
        self.replies.lock().unwrap().extend(replies.iter().cloned());
    }

    fn requests(&self) -> Vec<Request> {
        self.got.lock().unwrap().clone()
    }

    /// Waits for so many requests.
    async fn asked(&self, times: usize) {
        let start = Instant::now();
        while self.requests().len() < times {
            assert!(start.elapsed() < WAIT, "{} requests", self.requests().len());
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// What it has taken, each event once: `event mount title`.
    fn told(&self) -> Vec<String> {
        let taken = self.requests().into_iter().filter(|r| r.taken);
        taken.flat_map(|r| r.events()).map(|e| short(&e)).collect()
    }

    async fn until(&self, what: &str, done: impl Fn(&[String]) -> bool) -> Vec<String> {
        let start = Instant::now();
        loop {
            let told = self.told();
            if done(&told) {
                return told;
            }
            assert!(start.elapsed() < WAIT, "{what}: {told:#?}");
            sleep(Duration::from_millis(10)).await;
        }
    }

    fn hook(&self, more: &str) -> String {
        format!(
            "[[webhook]]\nname = \"website\"\nurl = \"http://127.0.0.1:{}/hook?site=1\"\nsecret_env = \"HOOK\"\n{more}\n",
            self.port
        )
    }
}

fn short(e: &Value) -> String {
    let data = &e["data"];
    let text = |v: &Value| v.as_str().unwrap_or("-").to_owned();
    format!(
        "{} {} {}",
        text(&e["event"]),
        text(&data["mount"]),
        text(&data["title"])
    )
}

const ALL: &str = "events = [\"metadata\", \"on_air\", \"off_air\"]\nmounts = [\"/live\"]";

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    reload: mpsc::Sender<ReloadRequest>,
    stop: oneshot::Sender<()>,
    ended: tokio::task::JoinHandle<()>,
}

fn config(hooks: &str) -> Config {
    let mounts: String = ["/live", "/other"]
        .iter()
        .map(|m| format!("[[mount]]\npath = \"{m}\"\nsource_password_env = \"PW\"\n"))
        .collect();
    Config::parse(&format!(
        "[[listen]]\naddress = \"127.0.0.1:0\"\ntrusted_proxies = [\"127.0.0.1\"]\nroles = [\"listeners\", \"sources\", \"metrics\", \"admin\"]\n{mounts}{hooks}"
    ))
    .unwrap()
}

/// `faster`: how much sooner it tries again.
async fn start(hooks: &str, faster: u32) -> Srv {
    let server = Server::bind_with_env(config(hooks), |v| match v {
        "PW" => Some("a-long-source-password".into()),
        "HOOK" => Some(SECRET.into()),
        "ADMIN" => Some("a-long-admin-password".into()),
        "ANA" => Some("ana-long-password".into()),
        _ => None,
    })
    .await
    .unwrap()
    .hurry_webhooks(faster);
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let mounts = server.mounts();
    let (stop, stopped) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    let ended = tokio::spawn(server.run_with_reload(
        async move {
            let _ = stopped.await;
        },
        reloads,
    ));
    let srv = Srv {
        addr,
        mounts,
        reload,
        stop,
        ended,
    };
    // It answers: then it also knows its webhooks.
    srv.metrics().await;
    srv
}

impl Srv {
    /// Plays until the other end is dropped.
    async fn source(&self, mount: &str) -> oneshot::Sender<()> {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let put = format!(
            "PUT {mount} HTTP/1.1\r\nHost: x\r\n{SOURCE}Content-Type: audio/mpeg\r\nice-bitrate: 128\r\n\r\n"
        );
        s.write_all(put.as_bytes()).await.unwrap();
        let (on, mut off) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
            frame.resize(417, 0x55);
            loop {
                if s.write_all(&frame).await.is_err() {
                    return;
                }
                if timeout(Duration::from_millis(20), &mut off).await.is_ok() {
                    return;
                }
            }
        });
        let start = Instant::now();
        while self.mounts.stats(mount).unwrap().content_type.is_none() {
            assert!(start.elapsed() < WAIT, "{mount} is not on air");
            sleep(Duration::from_millis(10)).await;
        }
        on
    }

    fn title(&self, mount: &str, title: &str) {
        let title = cmx_meta::Metadata {
            title: Some(title.into()),
            ..cmx_meta::Metadata::default()
        };
        self.mounts.update_metadata(mount, title).unwrap();
    }

    async fn reload(&self, hooks: &str) -> Vec<Change> {
        let (reply, answer) = oneshot::channel();
        let config = config(hooks);
        let request = ReloadRequest { config, reply };
        self.reload.send(request).await.unwrap();
        let changes = timeout(WAIT, answer).await.unwrap().unwrap().unwrap();
        changes
            .into_iter()
            .filter(|c| c.what.starts_with("webhook"))
            .collect()
    }

    /// Asks for `target` and hears a little.
    async fn listener(&self, target: &str, more: &str) -> TcpStream {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let get = format!("GET {target} HTTP/1.0\r\nUser-Agent: Player \"1\"\r\n{more}\r\n");
        s.write_all(get.as_bytes()).await.unwrap();
        let mut some = Vec::new();
        while some.len() < 600 {
            let n = timeout(WAIT, s.read_buf(&mut some)).await.unwrap().unwrap();
            assert!(n > 0, "{target}: {}", String::from_utf8_lossy(&some));
        }
        assert!(String::from_utf8_lossy(&some).contains(" 200 OK"));
        s
    }

    async fn metrics(&self) -> String {
        self.get("/metrics", "").await
    }

    async fn get(&self, target: &str, more: &str) -> String {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let get = format!("GET {target} HTTP/1.0\r\n{more}\r\n");
        s.write_all(get.as_bytes()).await.unwrap();
        let mut all = String::new();
        s.read_to_string(&mut all).await.unwrap();
        all
    }

    async fn stop(self) {
        drop(self.stop);
        timeout(WAIT, self.ended).await.unwrap().unwrap();
    }
}

/// As `examples` tell a website to check it.
fn is_signed(r: &Request) -> bool {
    let line = r
        .head
        .lines()
        .find_map(|l| l.strip_prefix("Castomatrix-Signature: "));
    let (t, v1) = line.unwrap().split_once(",v1=").unwrap();
    let t = t.strip_prefix("t=").unwrap();
    let now = cmx_auth::unix_now();
    assert!(now.abs_diff(t.parse().unwrap()) < 60, "{t}");
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, SECRET.as_bytes());
    let tag: Vec<u8> = (0..v1.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&v1[i..i + 2], 16).unwrap())
        .collect();
    aws_lc_rs::hmac::verify(&key, format!("{t}.{}", r.body).as_bytes(), &tag).is_ok()
}

#[tokio::test]
async fn titles_and_going_on_and_off_air_are_told_in_order() {
    let site = Website::start().await;
    let srv = start(&site.hook(ALL), 100).await;
    let source = srv.source("/live").await;
    // Not one of its mounts.
    let _other = srv.source("/other").await;
    srv.title("/other", "Nobody's business");
    for title in ["One", "Two \"quoted\"", "Trei ș"] {
        srv.title("/live", title);
    }
    drop(source);
    let told = site
        .until("the end", |t| t.len() == 6 && t[5] == "metadata /live -")
        .await;
    assert_eq!(
        told,
        [
            "on_air /live -",
            "metadata /live One",
            "metadata /live Two \"quoted\"",
            "metadata /live Trei ș",
            "off_air /live -",
            "metadata /live -",
        ]
    );
    let requests = site.requests();
    assert!(requests.iter().all(is_signed));
    assert!(
        requests[0]
            .head
            .starts_with("POST /hook?site=1 HTTP/1.1\r\n")
    );
    assert!(
        requests[0]
            .head
            .contains("\r\nContent-Type: application/json\r\n")
    );
    let events: Vec<_> = requests.iter().flat_map(Request::events).collect();
    assert_eq!(
        events[0]["data"],
        json!({"mount": "/live", "content_type": "audio/mpeg", "bitrate_kbps": 128})
    );
    assert_eq!(events[1]["data"]["v"], 1);
    assert_eq!(
        events[2]["data"]["seq"].as_u64(),
        events[1]["data"]["seq"].as_u64().map(|n| n + 1)
    );
    let mut ids: Vec<_> = events.iter().map(|e| e["id"].as_str().unwrap()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 6);

    let metrics = srv.metrics().await;
    for line in [
        "castomatrix_webhook_events_total{webhook=\"website\",result=\"sent\"} 6",
        "castomatrix_webhook_events_total{webhook=\"website\",result=\"lost\"} 0",
        "castomatrix_webhook_waiting{webhook=\"website\"} 0",
    ] {
        assert!(metrics.contains(line), "{line}\n{metrics}");
    }
}

#[tokio::test]
async fn what_is_not_answered_comes_again_and_the_rest_waits_for_it() {
    let site = Website::start().await;
    site.then(&[
        Reply::Close,
        status("500 Oops", ""),
        Reply::Hang,
        status("429 Slow down", "Retry-After: 100\r\n"),
        status("408 Late", ""),
        Reply::Raw("nonsense\r\n\r\n".into()),
    ]);
    let srv = start(&site.hook(ALL), 100).await;
    srv.title("/live", "First");
    site.asked(1).await;
    for i in 0..1100 {
        srv.title("/live", &format!("{i}"));
    }
    let told = site
        .until("the last title", |t| {
            t.last().is_some_and(|l| l == "metadata /live 1099")
        })
        .await;
    let requests = site.requests();
    // A closed connection counts as never used, if the server had kept it: so perhaps one more.
    assert!(requests.len() >= 9, "{}", requests.len());
    let first: Vec<_> = requests.iter().take(7).collect();
    for r in &first {
        assert_eq!(r.body, first[0].body, "the same again");
        assert!(is_signed(r));
    }
    assert_eq!(first[0].events().len(), 1);
    // 100 s, in this test 1 s and a little less or more.
    let waited = first[4].at - first[3].at;
    assert!(waited >= Duration::from_millis(850), "{waited:?}");
    // 1,000 may wait. The others are missing, and it is said.
    assert_eq!(told[0], "metadata /live First");
    assert_eq!(told[1], "events_lost - -");
    assert_eq!(requests[7].events()[0]["data"]["count"], 100);
    let titles: Vec<_> = (100..1100).map(|i| format!("metadata /live {i}")).collect();
    assert_eq!(told[2..], titles);
    assert_eq!(requests[7].events().len(), 501);
    let metrics = srv.metrics().await;
    assert!(metrics.contains("result=\"sent\"} 1001\n"), "{metrics}");
    assert!(metrics.contains("result=\"lost\"} 100\n"), "{metrics}");
}

#[tokio::test]
async fn what_the_website_refuses_does_not_block_the_rest() {
    let (site, elsewhere) = (Website::start().await, Website::start().await);
    let to = format!("Location: http://127.0.0.1:{}/\r\n", elsewhere.port);
    site.then(&[
        status("302 Found", &to),
        status("404 Not Found", ""),
        status("401 Unauthorized", ""),
        status("400 Bad Request", ""),
        status("413 Too Large", ""),
    ]);
    let srv = start(&site.hook(ALL), 100).await;
    srv.title("/live", "Refused");
    site.asked(5).await;
    sleep(Duration::from_millis(200)).await;
    assert_eq!(site.requests().len(), 5, "no more of that");
    srv.title("/live", "Taken");
    let told = site.until("the next", |t| t.len() == 2).await;
    assert_eq!(told, ["events_lost - -", "metadata /live Taken"]);
    let lost = &site.requests()[5].events()[0]["data"];
    assert_eq!(*lost, json!({"count": 1, "events": {"metadata": 1}}));
    assert!(elsewhere.requests().is_empty(), "redirects lead nowhere");
}

#[tokio::test]
async fn only_the_status_of_an_answer_counts() {
    let site = Website::start().await;
    let huge = "x".repeat(3_000_000);
    let huge = format!("HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n{huge}");
    site.then(&[Reply::Drip, Reply::Raw(huge), status("204 No Content", "")]);
    let srv = start(&site.hook(ALL), 100).await;
    for title in ["One", "Two", "Three"] {
        srv.title("/live", title);
        site.until(title, |t| t.last().is_some_and(|l| l.ends_with(title)))
            .await;
    }
    sleep(Duration::from_millis(700)).await;
    assert_eq!(site.requests().len(), 3, "none came twice");

    // An answer without a body is at its end at once.
    let none = Reply::Raw("HTTP/1.1 204 No Content\r\n\r\n".into());
    site.then(&vec![none; 20]);
    let start = Instant::now();
    for i in 0..20 {
        srv.title("/live", &format!("no body {i}"));
        let last = format!("no body {i}");
        site.until(&last, |t| t.last().is_some_and(|l| l.ends_with(&last)))
            .await;
    }
    // Half a second each, if it waited for one.
    let took = start.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[tokio::test]
async fn a_reload_takes_waiting_events_to_the_new_address() {
    let (old, new) = (Website::start().await, Website::start().await);
    old.then(&vec![status("503 Gone", ""); 10_000]);
    let srv = start(&old.hook(ALL), 100).await;
    srv.title("/live", "One");
    srv.title("/live", "Two");
    old.asked(1).await;
    assert!(srv.reload(&old.hook(ALL)).await.is_empty());
    let changes = srv.reload(&new.hook(ALL)).await;
    assert_eq!(changes.len(), 1);
    let detail = &changes[0].detail;
    assert!(
        detail.contains("→") && !detail.contains("site=1"),
        "{detail}"
    );
    let told = new.until("both", |t| t.len() == 2).await;
    assert_eq!(told, ["metadata /live One", "metadata /live Two"]);

    // Removed: it is told nothing more, and nobody else is.
    let changes = srv.reload("").await;
    assert!(changes[0].detail.contains("removed"), "{changes:?}");
    srv.title("/live", "Three");
    assert!(!srv.metrics().await.contains("castomatrix_webhook"));
    // And there again, for other mounts.
    let other = ALL.replace("/live", "/*");
    srv.reload(&new.hook(&other)).await;
    srv.title("/other", "Four");
    let told = new.until("the last", |t| t.len() == 3).await;
    assert_eq!(told[2], "metadata /other Four");
}

#[tokio::test]
async fn a_server_that_stops_sends_what_waits() {
    let site = Website::start().await;
    site.then(&[status("500 Oops", ""), status("500 Oops", "")]);
    // As in earnest: the second try would be after a second, the third after five.
    let srv = start(&site.hook(ALL), 1).await;
    let _source = srv.source("/live").await;
    site.asked(1).await;
    srv.title("/live", "Last");
    let start = Instant::now();
    srv.stop().await;
    assert!(start.elapsed() < Duration::from_secs(5));
    let told = site.told();
    assert_eq!(
        told,
        [
            "on_air /live -",
            "metadata /live Last",
            "off_air /live -",
            "metadata /live -",
        ]
    );

    // A website that isn't there can't hold it up.
    let site = Website::start().await;
    site.then(&vec![Reply::Hang; 100]);
    let srv = start_at(&site).await;
    let start = Instant::now();
    srv.stop().await;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(8), "{took:?}");
}

async fn start_at(site: &Website) -> Srv {
    let srv = start(&site.hook(ALL), 1).await;
    srv.title("/live", "Lost");
    site.asked(1).await;
    srv
}

/// A listener behind a proxy that speaks HTTPS.
const PROXY: &str = "X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Proto: https\r\n";
const STAYS: &str = "events = [\"session_started\", \"session_ended\"]\nmounts = [\"/*\"]";

fn all_events(site: &Website) -> Vec<Value> {
    let taken = site.requests().into_iter().filter(|r| r.taken);
    taken.flat_map(|r| r.events()).collect()
}

#[tokio::test]
async fn listeners_who_come_and_leave_are_told() {
    let dir = std::env::temp_dir().join(format!("cmx-webhooks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let pair = cmx_auth::listener::PrivateKey::generate(
        cmx_core::config::listener_tokens::Algorithm::EdDsa,
    )
    .unwrap();
    let more = format!(
        "{STAYS}\n[server]\nstate_dir = {dir:?}\nadmin_password_env = \"ADMIN\"\n[sessions]\nenabled = true\n\
         [[mount]]\npath = \"/private\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"token\", \"basic\"]\n\
         [mount.basic.users]\nana = \"ANA\"\n[listener_tokens]\naudience = \"radio.test\"\n\
         [[listener_tokens.key]]\nid = \"k1\"\nalgorithm = \"EdDSA\"\npublic_key = \"{}\"",
        pair.public()
    );
    let site = Website::start().await;
    let srv = start(&site.hook(&more), 1).await;
    let _live = srv.source("/live").await;
    let _other = srv.source("/other").await;
    let _private = srv.source("/private").await;

    let claims = json!({"aud": "radio.test", "exp": cmx_auth::unix_now() + 600, "sub": "u123",
        "jti": "t-1", "mounts": ["/private"]});
    let token = pair.sign("k1", &claims).unwrap();
    let a = srv
        .listener(&format!("/private?token={token}&session=abcdefgh"), PROXY)
        .await;
    site.until("one came", |t| t.len() == 1).await;
    drop(a);
    site.until("they left", |t| t.len() == 2).await;
    // ana:ana-long-password
    let ana = format!("{PROXY}Authorization: Basic YW5hOmFuYS1sb25nLXBhc3N3b3Jk\r\n");
    let b = srv.listener("/private", &ana).await;
    site.until("ana came", |t| t.len() == 3).await;
    drop(b);
    site.until("ana left", |t| t.len() == 4).await;
    // Nobody listens who only asks.
    srv.get("/status-json.xsl", "").await;

    let c = srv.listener("/live", "").await;
    site.until("one more came", |t| t.len() == 5).await;
    // admin:a-long-admin-password
    let admin = "Authorization: Basic YWRtaW46YS1sb25nLWFkbWluLXBhc3N3b3Jk\r\n";
    let moved = srv
        .get("/admin/moveclients?mount=/live&destination=/other", admin)
        .await;
    assert!(moved.contains(" 200 OK"), "{moved}");
    let told = site.until("moved", |t| t.len() == 7).await;
    srv.stop().await;
    drop(c);
    assert_eq!(
        told[4..],
        [
            "session_started /live -",
            "session_ended /live -",
            "session_started /other -",
        ]
    );
    let events = all_events(&site);
    assert_eq!(events.len(), 8);
    for (i, reason) in [
        (0, "closed"),
        (2, "closed"),
        (4, "moved"),
        (6, "server_stopped"),
    ] {
        let (start, end) = (&events[i]["data"], &events[i + 1]["data"]);
        assert_eq!(events[i + 1]["event"], "session_ended");
        assert_eq!(start["id"], end["id"], "one stay");
        assert_ne!(events[i]["id"], events[i + 1]["id"], "two events");
        assert_eq!(
            (&end["reason"], &end["preview"]),
            (&json!(reason), &json!(false))
        );
        // The server may stop before there is sound on the other mount.
        let least = if i == 6 { 0 } else { 400 };
        assert!(end["bytes"].as_u64().unwrap() >= least, "{end}");
        assert!(end["duration_ms"].is_u64());
        for only_at_the_end in ["reason", "bytes", "duration_ms", "start"] {
            assert!(start.get(only_at_the_end).is_none(), "{start}");
        }
    }
    let first = &events[0]["data"];
    let about = json!({"id": first["id"], "session": "abcdefgh", "mount": "/private",
        "sub": "u123", "login": "token", "player": "Player \"1\"", "https": true,
        "preview": false});
    assert_eq!(*first, about);
    assert_eq!(events[2]["data"]["login"], "password");
    for r in site.requests() {
        for secret in ["ana", "127.0.0.1", "203.0.113", "address", &token] {
            assert!(!r.body.contains(secret), "{secret}: {}", r.body);
        }
    }

    // The records are about the same stays, with the same IDs.
    let mut records = String::new();
    for f in std::fs::read_dir(dir.join("sessions")).unwrap() {
        let path = f.unwrap().path();
        if path.extension().is_some_and(|e| e == "jsonl") {
            records += &std::fs::read_to_string(path).unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(records.lines().count(), 4);
    for (i, line) in records.lines().enumerate() {
        let record: Value = serde_json::from_str(line).unwrap();
        for (name, value) in events[2 * i + 1]["data"].as_object().unwrap() {
            assert_eq!(&record[name], value, "{name}");
        }
    }
}

#[tokio::test]
async fn who_connects_again_and_again_is_counted() {
    let site = Website::start().await;
    // A minute is six seconds.
    let srv = start(&site.hook(STAYS), 10).await;
    let _live = srv.source("/live").await;
    for _ in 0..70 {
        drop(srv.listener("/live", "").await);
    }
    let told = site
        .until("the count", |t| {
            t.iter().any(|t| t.starts_with("sessions_counted")) && t.len() >= 121
        })
        .await;
    let of = |event: &str| told.iter().filter(|t| t.starts_with(event)).count();
    let counted: u64 = all_events(&site)
        .iter()
        .filter(|e| e["event"] == "sessions_counted")
        .map(|e| e["data"]["count"].as_u64().unwrap())
        .sum();
    assert_eq!(of("session_started") as u64 + counted, 70);
    assert_eq!(of("session_started"), of("session_ended"));
    assert!(counted > 0);
}

#[tokio::test]
async fn a_test_event_shows_what_the_website_answers() {
    let dir = std::env::temp_dir().join(format!("cmx-webhook-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("control.sock");
    let site = Website::start().await;
    let off = site
        .hook(ALL)
        .replace("website", "off")
        .replace("HOOK", "NONE");
    let more = format!(
        "{}{off}[server]\ncontrol_socket = {socket:?}\n",
        site.hook(ALL)
    );
    let _srv = start(&more, 1).await;
    let ask = async |name: &str| {
        let mut s = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let post = format!("POST /api/v1/webhooks/{name}/test HTTP/1.0\r\n\r\n");
        s.write_all(post.as_bytes()).await.unwrap();
        let mut all = String::new();
        timeout(WAIT, s.read_to_string(&mut all))
            .await
            .unwrap()
            .unwrap();
        let (head, body) = all.split_once("\r\n\r\n").unwrap();
        let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str::<Value>(body).unwrap())
    };
    site.then(&[
        status("204 No Content", ""),
        status("401 Unauthorized", ""),
        Reply::Close,
    ]);
    let (status, a) = ask("website").await;
    assert!(a["ms"].is_u64());
    assert_eq!(
        (status, &a["delivered"], &a["status"]),
        (200, &json!(true), &json!(204))
    );
    let (_, a) = ask("website").await;
    assert_eq!(
        (&a["delivered"], &a["status"]),
        (&json!(false), &json!(401))
    );
    assert_eq!(a["error"], "status 401");
    let before = site.requests().len();
    assert_eq!(before, 2, "each once");
    let (_, a) = ask("website").await;
    assert!(
        a["webhook"] == "website" && a["delivered"].is_boolean(),
        "{a}"
    );
    let requests = site.requests();
    assert!(requests.iter().all(is_signed));
    let event = &requests[0].events()[0];
    assert_eq!(event["event"], "test");
    assert_eq!(event["data"]["mounts"], json!(["/live"]));
    let (status, a) = ask("nobody").await;
    assert_eq!((status, &a["error"]), (404, &json!("unknown_webhook")));
    let (status, a) = ask("off").await;
    assert_eq!((status, &a["error"]), (409, &json!("webhook_off")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listeners_lose_nothing_when_the_website_is_dead() {
    let site = Website::start().await;
    site.then(&vec![Reply::Hang; 1000]);
    let hook = site.hook(&STAYS.replace("[\"session", "[\"metadata\", \"on_air\", \"session"));
    let srv = start(&hook, 1).await;
    let _live = srv.source("/live").await;
    let mut all = Vec::new();
    for _ in 0..200 {
        all.push(srv.listener("/live", "").await);
    }
    for i in 0..3000 {
        srv.title("/live", &i.to_string());
    }
    // The same sound for all: whole frames, one after the other.
    let hear = all.into_iter().map(|mut s| {
        tokio::spawn(async move {
            let mut sound = vec![0; 417 * 50];
            timeout(WAIT, s.read_exact(&mut sound))
                .await
                .unwrap()
                .unwrap();
            let first = sound.iter().position(|b| *b == 0xFF).unwrap();
            let whole = sound[first..].chunks_exact(417);
            assert!(whole.len() >= 49);
            for frame in whole {
                assert!(frame.starts_with(&[0xFF, 0xFB, 0x90, 0x00]));
                assert!(frame[4..].iter().all(|b| *b == 0x55));
            }
        })
    });
    for task in hear.collect::<Vec<_>>() {
        task.await.unwrap();
    }
    let metrics = srv.metrics().await;
    assert!(metrics.contains("castomatrix_webhook_waiting{webhook=\"website\"}"));
    let line = metrics
        .lines()
        .find(|l| l.contains("slow_client_skips_total{"));
    assert!(line.is_none_or(|l| l.ends_with(" 0")), "{line:?}");
    assert!(site.told().is_empty());
}
