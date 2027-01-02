//! Private mounts whose listeners a station's own backend decides about, over real sockets, with a
//! backend that can also be slow, wrong or gone.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cmx_core::config::reload::Change;
use cmx_core::config::{Config, ListenAddress};
use cmx_server::{Mounts, ReloadRequest, Server};
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

/// `source:a-long-source-password`
const SOURCE: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// `admin:a-long-source-password`
const ADMIN: &str = "Authorization: Basic YWRtaW46YS1sb25nLXNvdXJjZS1wYXNzd29yZA==\r\n";
const BROWSER: &str = "User-Agent: Mozilla/5.0 (X11)\r\nAccept-Language: ro\r\n";

enum Reply {
    Json(Value),
    Raw(Vec<u8>),
    /// So many milliseconds late.
    Late(u64, Value),
    /// The same for an answer as it is.
    LateRaw(u64, Box<Reply>),
    /// A byte every 50 ms.
    Drip(Value),
    Hang,
    Close,
}

fn raw(status: &str, more: &str, body: &str) -> Reply {
    let len = body.len();
    Reply::Raw(
        format!("HTTP/1.1 {status}\r\nContent-Length: {len}\r\n{more}\r\n{body}").into_bytes(),
    )
}

/// A request as it came: the head, and the body.
type Asked = Arc<Mutex<Vec<(String, Value)>>>;

#[derive(Clone)]
struct Backend {
    port: u16,
    asked: Asked,
    connections: Arc<AtomicUsize>,
}

impl Backend {
    async fn start(reply: impl Fn(&Value) -> Reply + Send + Sync + 'static) -> Self {
        Self::with_tls(None, reply).await
    }

    async fn with_tls(
        tls: Option<Arc<rustls::ServerConfig>>,
        reply: impl Fn(&Value) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = Self {
            port: listener.local_addr().unwrap().port(),
            asked: Arc::default(),
            connections: Arc::default(),
        };
        let (b, reply) = (backend.clone(), Arc::new(reply));
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                b.connections.fetch_add(1, Ordering::SeqCst);
                let (b, reply, tls) = (b.clone(), Arc::clone(&reply), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        None => b.serve(s, &*reply).await,
                        Some(c) => {
                            if let Ok(s) = tokio_rustls::TlsAcceptor::from(c).accept(s).await {
                                b.serve(s, &*reply).await;
                            }
                        }
                    }
                });
            }
        });
        backend
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut s: S,
        reply: &(impl Fn(&Value) -> Reply + ?Sized),
    ) {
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
            let question: Value = if head.contains("x-www-form-urlencoded") {
                let fields = cmx_icy::query::parse(std::str::from_utf8(&body).unwrap());
                let text = |v: Vec<u8>| Value::from(String::from_utf8(v).unwrap());
                fields.into_iter().map(|(k, v)| (k, text(v))).collect()
            } else {
                serde_json::from_slice(&body).unwrap()
            };
            self.asked.lock().unwrap().push((head, question.clone()));
            let ok = |v: &Value| match raw("200 OK", "", &v.to_string()) {
                Reply::Raw(b) => b,
                _ => unreachable!(),
            };
            let bytes = match reply(&question) {
                Reply::Json(v) => ok(&v),
                Reply::Raw(b) => b,
                Reply::Late(ms, v) => {
                    sleep(Duration::from_millis(ms)).await;
                    ok(&v)
                }
                Reply::LateRaw(ms, r) => {
                    sleep(Duration::from_millis(ms)).await;
                    let Reply::Raw(b) = *r else { unreachable!() };
                    b
                }
                Reply::Drip(v) => {
                    for b in ok(&v) {
                        if s.write_all(&[b]).await.is_err() {
                            return;
                        }
                        sleep(Duration::from_millis(50)).await;
                    }
                    continue;
                }
                Reply::Hang => {
                    let _ = s.read_u8().await;
                    return;
                }
                Reply::Close => return,
            };
            if s.write_all(&bytes).await.is_err() {
                return;
            }
        }
    }

    fn questions(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    fn last(&self) -> (String, Value) {
        self.asked.lock().unwrap().last().unwrap().clone()
    }

    fn mount(&self, path: &str, more: &str) -> String {
        format!(
            "[[mount]]\npath = \"{path}\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"callback\"]\n\
             [mount.callback]\nurl = \"http://127.0.0.1:{}/ask?site=1\"\nsecret_env = \"SECRET\"\n{more}\n",
            self.port
        )
    }
}

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    config: String,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
}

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

    async fn ends(&mut self) -> bool {
        let mut buf = vec![0; 64 * 1024];
        let end = async { while !matches!(self.stream.read(&mut buf).await, Ok(0) | Err(_)) {} };
        timeout(Duration::from_secs(1), end).await.is_ok()
    }
}

async fn start(limits: &str, mounts: &str) -> Srv {
    trusting(limits, mounts, None).await
}

async fn trusting(limits: &str, mounts: &str, root: Option<CertificateDer<'static>>) -> Srv {
    start_with("", limits, mounts, root).await
}

/// `server`: more for that block.
async fn start_with(
    server: &str,
    limits: &str,
    mounts: &str,
    root: Option<CertificateDer<'static>>,
) -> Srv {
    let config = format!(
        r#"
[server]
admin_password_env = "PW"
trusted_proxies = ["127.0.0.9"]
{server}
[limits]
{limits}
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "sources", "admin", "api", "metrics"]
{mounts}"#
    );
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), |v| match v {
        "PW" => Some("a-long-source-password".into()),
        "SECRET" => Some("the-backends-secret".into()),
        _ => None,
    })
    .await
    .unwrap();
    let server = match root {
        Some(root) => server.trust_for_relays(root),
        None => server,
    };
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
        config,
        reload,
        _stop: stop,
    }
}

async fn send(addr: SocketAddr, from: &str, request: &str) -> Answer {
    let s = TcpSocket::new_v4().unwrap();
    s.bind(format!("{from}:0").parse().unwrap()).unwrap();
    let mut stream = s.connect(addr).await.unwrap();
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

/// Over HTTPS, from the client 203.0.`client`.
async fn get(addr: SocketAddr, client: &str, path: &str, more: &str) -> Answer {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: radio.test\r\nX-Forwarded-For: 203.0.{client}\r\nX-Forwarded-Proto: https\r\n{more}\r\n"
    );
    send(addr, "127.0.0.9", &request).await
}

impl Srv {
    async fn get(&self, client: u8, path: &str, more: &str) -> Answer {
        get(self.addr, &format!("113.{client}"), path, more).await
    }

    async fn source(&self, mount: &str) {
        let put =
            format!("PUT {mount} HTTP/1.1\r\nHost: x\r\n{SOURCE}Content-Type: audio/mpeg\r\n\r\n");
        let mut s = send(self.addr, "127.0.0.1", &put).await;
        assert_eq!(s.status(), 200);
        tokio::spawn(async move {
            let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
            frame.resize(417, 0x55);
            while s.stream.write_all(&frame).await.is_ok() {
                sleep(Duration::from_millis(20)).await;
            }
        });
        let title = cmx_meta::Metadata {
            title: Some("Secret Song".into()),
            ..cmx_meta::Metadata::default()
        };
        self.mounts.update_metadata(mount, title).unwrap();
        for _ in 0..500 {
            let st = self.mounts.stats(mount).unwrap();
            if st.source_connected && st.ring.media_time > Duration::from_millis(300) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("{mount} is not live");
    }

    async fn reload(&self, config: &str) -> Vec<Change> {
        let (reply, answer) = oneshot::channel();
        let config = Config::parse(config).unwrap();
        let request = ReloadRequest { config, reply };
        self.reload.send(request).await.unwrap();
        answer.await.unwrap().unwrap()
    }

    async fn metrics(&self) -> String {
        let request = "GET /metrics HTTP/1.1\r\n\r\n";
        send(self.addr, "127.0.0.1", request).await.body().await
    }
}

fn login(user: &str, password: &str) -> String {
    let text = cmx_icy::auth::basic(user, password);
    format!("Authorization: {text}\r\n")
}

/// Without what differs between two answers to the same thing.
fn same(answer: &str) -> String {
    let lines = answer.lines().filter(|l| !l.starts_with("Date:"));
    lines.collect::<Vec<_>>().join("\n")
}

fn yes(_: &Value) -> Reply {
    Reply::Json(json!({"allow": true}))
}

#[tokio::test]
async fn the_backend_is_told_what_the_listener_shows() {
    let backend = Backend::start(|q| {
        let allow = q["credential"]["password"] == "pass wörd" || q["query"] == "ticket=a%26b&x";
        Reply::Json(json!({"allow": allow, "sub": "u123", "cache_seconds": 0}))
    })
    .await;
    let srv = start("", &backend.mount("/p", "")).await;
    srv.source("/p").await;

    let more = format!("User-Agent: Radio/1\r\n{}", login("ana", "pass wörd"));
    let ana = srv.get(7, "/p?session=abcdefghijklmnop", &more).await;
    assert_eq!(ana.status(), 200, "{}", ana.head);
    let (head, question) = backend.last();
    assert!(head.starts_with("POST /ask?site=1 HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains("\r\nAuthorization: Bearer the-backends-secret\r\n"),
        "{head}"
    );
    assert_eq!(
        question,
        json!({"version": 1, "mount": "/p", "channel": "audio", "session": "abcdefghijklmnop",
            "ip": "203.0.113.7", "user_agent": "Radio/1", "query": null,
            "credential": {"type": "basic", "user": "ana", "password": "pass wörd"}})
    );
    // The listener's session is the one that the backend knows, and the list has its `sub`.
    let ticket = srv.get(8, "/p?ticket=a%26b&x", "").await;
    assert_eq!(ticket.status(), 200);
    let (_, question) = backend.last();
    assert_eq!(question["credential"], Value::Null);
    let session = question["session"].as_str().unwrap();
    assert!(
        ticket
            .head
            .contains(&format!("Castomatrix-Session: {session}\r\n")),
        "{}",
        ticket.head
    );
    let list =
        format!("GET /admin/listclients?mount=/p HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n");
    let list = send(srv.addr, "127.0.0.1", &list).await;
    assert_eq!(list.status(), 200);

    // Each time other clients: a refusal is remembered.
    for (i, (path, channel)) in [
        ("/p/metadata", "metadata"),
        ("/p/metadata.json", "metadata"),
        ("/api/v1/mounts/p/history", "metadata"),
        ("/p", "audio"),
    ]
    .into_iter()
    .enumerate()
    {
        let client = 20 + 10 * u8::try_from(i).unwrap();
        let a = srv.get(client, path, &login("ana", "pass wörd")).await;
        assert_eq!(a.status(), 200, "{path}");
        let (_, question) = backend.last();
        assert_eq!(question["channel"], channel, "{path}");
        assert_eq!(question["session"].is_null(), channel == "metadata");
        // One refusal, whatever was wrong.
        let none = srv.get(client + 1, path, "").await;
        assert_eq!(none.status(), 401, "{path}");
        assert_eq!(backend.last().1["credential"], Value::Null);
        let none = same(&none.head) + &none.body().await;
        for wrong in [login("ana", "x"), "Authorization: Bearer abc\r\n".into()] {
            let a = srv.get(client + 2, path, &wrong).await;
            assert_eq!(same(&a.head) + &a.body().await, none, "{path} {wrong}");
        }
        assert_eq!(
            backend.last().1["credential"],
            json!({"type": "bearer", "token": "abc"})
        );
    }
    // A browser asks for a password, but not if the page brought a ticket.
    let asks = |a: &Answer| a.head.contains("\r\nWWW-Authenticate: Basic ");
    assert!(asks(&srv.get(12, "/p", BROWSER).await));
    assert!(!asks(&srv.get(12, "/p?ticket=old", BROWSER).await));
    // Nobody reads a login on the way: over plain HTTP nobody is asked.
    let before = backend.questions();
    let plain = format!(
        "GET /p HTTP/1.1\r\nHost: radio.test\r\nX-Forwarded-For: 203.0.113.13\r\nX-Forwarded-Proto: http\r\n{}\r\n",
        login("ana", "pass wörd")
    );
    assert_eq!(send(srv.addr, "127.0.0.9", &plain).await.status(), 403);
    assert_eq!(backend.questions(), before);
}

#[tokio::test]
async fn our_own_tokens_and_keys_are_not_shown_to_it() {
    let backend = Backend::start(yes).await;
    let mount = backend.mount("/p", "");
    let both = mount
        .replace("/p\"", "/both\"")
        .replace("[\"callback\"]", "[\"key\", \"callback\"]");
    let srv = start("", &(mount + &both)).await;
    srv.source("/p").await;
    let (key, token) = (
        format!("cmxk_7KQ2M9XA_{}", "A".repeat(32)),
        format!("cmxt_7KQ2M9XA_{}", "A".repeat(32)),
    );
    for mount in ["/p", "/both"] {
        for secret in [&key, &token] {
            for (path, more) in [
                (format!("{mount}?key={secret}"), String::new()),
                (format!("{mount}?a=1&b={secret}"), String::new()),
                (mount.into(), format!("Authorization: Bearer {secret}\r\n")),
                (mount.into(), login("x", secret)),
            ] {
                let a = srv.get(1, &path, &more).await;
                // 503: there is no state file to look a key up in.
                assert!(matches!(a.status(), 401 | 503), "{path} {more}");
            }
        }
    }
    assert_eq!(backend.questions(), 0);
    assert_eq!(srv.get(1, "/p", "").await.status(), 200);
    // A key of the station's own is for its backend.
    srv.source("/both").await;
    assert_eq!(srv.get(1, "/both?key=abc", "").await.status(), 200);
    assert_eq!(backend.last().1["query"], "key=abc");
}

#[tokio::test]
async fn answers_are_remembered_for_each_login_and_address() {
    let backend = Backend::start(|q| {
        let seconds = if q["query"] == "never" { 0 } else { 1 };
        let allow = q["query"] != "no";
        Reply::Late(200, json!({"allow": allow, "cache_seconds": seconds}))
    })
    .await;
    let srv = start("auth_max_failures = 0", &backend.mount("/p", "")).await;
    srv.source("/p").await;
    // Twenty at once: one question.
    let all: Vec<_> = (0..20)
        .map(|_| {
            let addr = srv.addr;
            tokio::spawn(async move { get(addr, "113.1", "/p?a", "").await.status() })
        })
        .collect();
    for a in all {
        assert_eq!(a.await.unwrap(), 200);
    }
    assert_eq!(backend.questions(), 1);
    srv.get(1, "/p?a", "").await;
    assert_eq!(backend.questions(), 1);
    // Somebody else, something else, another channel.
    srv.get(2, "/p?a", "").await;
    srv.get(1, "/p?b", "").await;
    srv.get(1, "/p/metadata.json?a", "").await;
    srv.get(1, "/p?a", &login("a", "")).await;
    assert_eq!(backend.questions(), 5);
    sleep(Duration::from_millis(1100)).await;
    srv.get(1, "/p?a", "").await;
    assert_eq!(backend.questions(), 6);
    for _ in 0..2 {
        assert_eq!(srv.get(1, "/p?never", "").await.status(), 200);
    }
    assert_eq!(backend.questions(), 8);
    for _ in 0..3 {
        assert_eq!(srv.get(1, "/p?no", "").await.status(), 401);
    }
    assert_eq!(backend.questions(), 9);
    // One after the other, over one connection; it may have been closed while waiting above.
    assert!(backend.connections.load(Ordering::SeqCst) <= 3);
    let metrics = srv.metrics().await;
    for line in [
        "castomatrix_callback_answers_total{mount=\"/p\",result=\"allowed\"} 8",
        "castomatrix_callback_answers_total{mount=\"/p\",result=\"refused\"} 1",
        "castomatrix_callback_answers_total{mount=\"/p\",result=\"remembered\"} 22",
        "castomatrix_callback_waiting{mount=\"/p\"} 0",
    ] {
        assert!(metrics.contains(line), "{line}\n{metrics}");
    }
}

/// What a backend can do wrong, by the query of the question.
fn trouble(q: &Value) -> Reply {
    let good = json!({"allow": true});
    match q["query"].as_str().unwrap_or_default() {
        "500" => raw("500 Oops", "", &good.to_string()),
        "502" => raw("502 Bad Gateway", "", "<html>"),
        "404" => raw("404 Not Found", "", "{\"allow\":false}"),
        "moved" => raw("302 Found", "Location: /other\r\n", ""),
        "html" => raw("200 OK", "", "<html>"),
        "empty" => raw("200 OK", "", ""),
        "list" => raw("200 OK", "", "[true]"),
        "twice" => raw("200 OK", "", "{\"allow\":true,\"allow\":true}"),
        "text" => Reply::Json(json!({"allow": "yes"})),
        "sub" => Reply::Json(json!({"allow": true, "sub": 7})),
        "limit" => Reply::Json(json!({"allow": true, "max_streams": 1})),
        "ttl" => Reply::Json(json!({"allow": true, "session_ttl": "60"})),
        "big" => Reply::Json(json!({"allow": true, "x": "y".repeat(20_000)})),
        "cut" => Reply::Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{\"allow\":true}".into()),
        "noise" => Reply::Raw(vec![0xFF; 100]),
        "drip" => Reply::Drip(good),
        "hang" => Reply::Hang,
        "close" => Reply::Close,
        "chunked" => Reply::Raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"all\r\n9\r\now\":true}\r\n0\r\n\r\n"
                .into(),
        ),
        "no" => Reply::Json(json!({"allow": false, "sub": 7, "max_streams": 1})),
        _ => Reply::Json(good),
    }
}

const WRONG: [&str; 17] = [
    "500", "404", "moved", "html", "empty", "list", "twice", "text", "sub", "limit", "ttl", "big",
    "cut", "noise", "drip", "hang", "close",
];

#[tokio::test]
async fn no_answer_is_not_a_no() {
    let backend = Backend::start(trouble).await;
    let fast = "timeout = \"500ms\"";
    let mounts = backend.mount("/p", fast)
        + &backend.mount("/open", &format!("{fast}\ncallback_fail = \"allow\""));
    let gone = backend
        .mount("/gone", fast)
        .replace(&format!(":{}/", backend.port), ":1/");
    let srv = start("auth_max_failures = 3", &(mounts + &gone)).await;
    srv.source("/p").await;
    srv.source("/open").await;
    let busy = srv.get(1, "/gone?a", "").await;
    assert_eq!(busy.status(), 503);
    assert!(busy.head.contains("\r\nRetry-After: "), "{}", busy.head);
    let busy = same(&busy.head) + &busy.body().await;
    for wrong in WRONG {
        let started = Instant::now();
        let a = srv.get(1, &format!("/p?{wrong}"), "").await;
        assert!(started.elapsed() < Duration::from_millis(1500), "{wrong}");
        assert_eq!(same(&a.head) + &a.body().await, busy, "{wrong}");
    }
    // None of that counts as a wrong login, nor is it remembered.
    for good in ["fine", "chunked"] {
        assert_eq!(srv.get(1, &format!("/p?{good}"), "").await.status(), 200);
    }
    assert_eq!(srv.get(1, "/p?no", "").await.status(), 401);

    // Nobody gets in by making it stumble.
    for wrong in ["500", "html", "ttl", "close"] {
        let a = srv.get(1, &format!("/open?{wrong}"), "").await;
        assert_eq!(a.status(), 503, "{wrong}");
    }
    assert_eq!(srv.get(1, "/open?no", "").await.status(), 401);
    assert_eq!(srv.get(1, "/open?502", "").await.status(), 200);
    // One who gets no answer in time opens it for nobody else.
    for _ in 0..4 {
        assert_eq!(srv.get(1, "/open?hang", "").await.status(), 200);
        assert_eq!(srv.get(2, "/open?no", "").await.status(), 401);
    }
    // Three from different places do: for a while nobody has to wait.
    for client in 3..6 {
        assert_eq!(srv.get(client, "/open?hang", "").await.status(), 200);
    }
    let (started, before) = (Instant::now(), backend.questions());
    assert_eq!(srv.get(6, "/open?fine", "").await.status(), 200);
    assert!(started.elapsed() < Duration::from_millis(300));
    assert_eq!(backend.questions(), before);
}

#[tokio::test]
async fn one_address_does_not_take_all_the_places() {
    let backend = Backend::start(|q| match q["query"].as_str() {
        Some("in") => Reply::Json(json!({"allow": true})),
        _ => Reply::Hang,
    })
    .await;
    let limits = "max_connections_per_ip = 0";
    let srv = start(limits, &backend.mount("/p", "timeout = \"2s\"")).await;
    srv.source("/p").await;
    // The same question, and different ones.
    let crowd: Vec<_> = (0..400)
        .map(|i| {
            let addr = srv.addr;
            let path = format!("/p?out{}", if i % 2 == 0 { 0 } else { i });
            tokio::spawn(async move { get(addr, "113.1", &path, "").await.status() })
        })
        .collect();
    sleep(Duration::from_millis(700)).await;
    let started = Instant::now();
    assert_eq!(srv.get(2, "/p?in", "").await.status(), 200);
    assert!(started.elapsed() < Duration::from_millis(500));
    for c in crowd {
        assert_eq!(c.await.unwrap(), 503);
    }
}

#[tokio::test]
async fn guesses_are_counted_and_old_radios_are_not() {
    let backend = Backend::start(|q| {
        let allow = q["credential"]["password"] == "right";
        Reply::Late(100, json!({"allow": allow}))
    })
    .await;
    let srv = start("auth_max_failures = 5", &backend.mount("/p", "")).await;
    srv.source("/p").await;
    // The same wrong login, longer than it is remembered, on every channel; and none at all.
    for i in 0..12 {
        let path = ["/p", "/p/metadata.json", "/p/metadata"][i % 3];
        assert_eq!(srv.get(1, path, &login("ana", "old")).await.status(), 401);
        assert_eq!(srv.get(1, path, "").await.status(), 401);
    }
    assert_eq!(srv.get(1, "/p", &login("ana", "right")).await.status(), 200);
    // Sixty guesses at once: hardly more of them are tried than one by one.
    let before = backend.questions();
    let guesses: Vec<_> = (0..60)
        .map(|i| {
            let (addr, guess) = (srv.addr, login("ana", &format!("guess-{i}")));
            tokio::spawn(async move { get(addr, "113.2", "/p", &guess).await.status() })
        })
        .collect();
    let mut answers = Vec::new();
    for g in guesses {
        answers.push(g.await.unwrap());
    }
    let tried = backend.questions() - before;
    assert!((5..=8).contains(&tried), "{tried}");
    assert!(
        answers.iter().all(|a| matches!(a, 401 | 429)),
        "{answers:?}"
    );
    let right = login("ana", "right");
    assert_eq!(srv.get(2, "/p", &right).await.status(), 429);
    assert_eq!(srv.get(3, "/p", &right).await.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backend_that_hangs_disturbs_nobody_who_listens() {
    let backend = Backend::start(|q| match q["query"].as_str() {
        Some("in") => Reply::Json(json!({"allow": true})),
        _ => Reply::Hang,
    })
    .await;
    let srv = start("", &backend.mount("/p", "timeout = \"1s\"")).await;
    srv.source("/p").await;
    let mut player = srv.get(1, "/p?in", "").await;
    assert_eq!(player.status(), 200);
    let listening = tokio::spawn(async move {
        let (mut longest, mut last) = (Duration::ZERO, Instant::now());
        let (mut buf, until) = (vec![0; 64 * 1024], Instant::now() + Duration::from_secs(4));
        while Instant::now() < until {
            assert!(player.stream.read(&mut buf).await.unwrap() > 0);
            longest = longest.max(last.elapsed());
            last = Instant::now();
        }
        longest
    });
    let started = Instant::now();
    let crowd: Vec<_> = (0..400)
        .map(|i| {
            let addr = srv.addr;
            let client = format!("{}.{}", 1 + i / 200, 1 + i % 200);
            tokio::spawn(async move { get(addr, &client, "/p?out", "").await.status() })
        })
        .collect();
    for c in crowd {
        assert_eq!(c.await.unwrap(), 503);
    }
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "each waits 2 s at most"
    );
    let longest = listening.await.unwrap();
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

#[tokio::test]
async fn a_reload_ends_those_whom_another_backend_let_in() {
    let (one, two) = (Backend::start(yes).await, Backend::start(yes).await);
    let srv = start("", &one.mount("/p", "")).await;
    srv.source("/p").await;
    let (mut sound, mut titles) = (
        srv.get(1, "/p", "").await,
        srv.get(2, "/p/metadata", "").await,
    );
    let change = |all: &[Change], what: &str| {
        let c = all.iter().find(|c| c.what == format!("mount /p: {what}"));
        c.map(|c| (c.drops, c.detail.clone())).unwrap()
    };
    let other = format!("{}\ntimeout = \"1s\"", srv.config);
    let (drops, _) = change(&srv.reload(&other).await, "callback");
    assert!(!drops);
    assert!(!sound.ends().await && !titles.ends().await);

    let moved = other.replace(&format!(":{}/", one.port), &format!(":{}/", two.port));
    let (drops, detail) = change(&srv.reload(&moved).await, "callback");
    assert!(drops && !detail.contains("site=1"), "{detail}");
    assert!(sound.ends().await && titles.ends().await);
    assert_eq!(srv.get(1, "/p", "").await.status(), 200);
    assert_eq!(two.questions(), 1);

    let mut sound = srv.get(1, "/p", "").await;
    let key = moved.replace("[\"callback\"]", "[\"key\"]");
    let key = key.split("[mount.callback]").next().unwrap();
    let (drops, detail) = change(&srv.reload(key).await, "auth");
    assert!(drops, "{detail}");
    assert!(sound.ends().await);
}

#[tokio::test]
async fn a_session_ends_when_its_time_is_up() {
    let backend = Backend::start(|q| {
        let ttl = if q["query"] == "short" {
            json!(2)
        } else {
            Value::Null
        };
        Reply::Json(json!({"allow": true, "session_ttl": ttl, "mounts": ["/b"]}))
    })
    .await;
    let srv = start("", &(backend.mount("/a", "") + &backend.mount("/b", ""))).await;
    srv.source("/a").await;
    srv.source("/b").await;
    let time = async |mut a: Answer| {
        let started = Instant::now();
        let mut buf = vec![0; 64 * 1024];
        while !matches!(a.stream.read(&mut buf).await, Ok(0) | Err(_)) {}
        started.elapsed()
    };
    let mut long = srv.get(1, "/a?long", "").await;
    // Also one that is in step with others, one that was moved, and one that only reads titles.
    let sound = srv.get(1, "/a?short", "").await;
    let titles = srv.get(1, "/a/metadata?short", "").await;
    let (sound, titles) = tokio::join!(time(sound), time(titles));
    for (what, took) in [("sound", sound), ("titles", titles)] {
        let took = took.as_secs_f64();
        assert!((1.8..4.5).contains(&took), "{what}: {took}");
    }
    // The answer is known, and the next connection has its own time.
    let before = backend.questions();
    let again = srv.get(1, "/a?short", "").await;
    assert_eq!((again.status(), backend.questions()), (200, before));
    let request = format!(
        "GET /admin/moveclients?mount=/a&destination=/b HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
    );
    assert_eq!(send(srv.addr, "127.0.0.1", &request).await.status(), 200);
    assert_eq!(srv.mounts.stats("/b").unwrap().listeners, 2);
    let took = time(again).await.as_secs_f64();
    assert!((1.0..4.5).contains(&took), "moved: {took}");
    assert!(!long.ends().await);
    assert_eq!(srv.mounts.stats("/b").unwrap().listeners, 1);
}

#[tokio::test]
async fn an_operator_moves_those_whose_answer_named_the_mount() {
    let backend = Backend::start(|q| {
        let mounts = if q["query"] == "two" {
            json!(["/b", "/c/*"])
        } else {
            json!([])
        };
        Reply::Json(json!({"allow": true, "mounts": mounts}))
    })
    .await;
    let srv = start("", &(backend.mount("/a", "") + &backend.mount("/b", ""))).await;
    srv.source("/a").await;
    srv.source("/b").await;
    let _one = srv.get(1, "/a?one", "").await;
    let _two = srv.get(2, "/a?two", "").await;
    let request = format!(
        "GET /admin/moveclients?mount=/a&destination=/b HTTP/1.1\r\nHost: localhost\r\n{ADMIN}\r\n"
    );
    assert_eq!(send(srv.addr, "127.0.0.1", &request).await.status(), 200);
    let listeners = || ["/a", "/b"].map(|m| srv.mounts.stats(m).unwrap().listeners);
    for _ in 0..30 {
        if listeners() == [1, 1] {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    sleep(Duration::from_millis(200)).await;
    assert_eq!(listeners(), [1, 1]);
}

#[tokio::test]
async fn passwords_go_only_to_a_backend_that_proves_its_name() {
    let params = |name: &str| rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    let mut ca = params("ca.test");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let root = ca.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let mut old = params("localhost");
    old.not_before = rcgen::date_time_ymd(2020, 1, 1);
    old.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let mut mounts = String::new();
    let mut backends = Vec::new();
    for (path, params) in [
        ("/good", params("localhost")),
        ("/other", params("other.test")),
        ("/old", old),
    ] {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        let b = Backend::with_tls(Some(Arc::new(tls)), yes).await;
        let url = format!("http://127.0.0.1:{}", b.port);
        let https = format!("https://localhost:{}", b.port);
        // The first question reads the system's certificates, which a busy disk can make slow.
        let long = "timeout = \"10s\"";
        mounts += &b.mount(path, long).replace(&url, &https);
        backends.push(b);
    }
    let srv = trusting("", &mounts, Some(root.der().clone())).await;
    srv.source("/good").await;
    for (i, (path, status)) in [("/good", 200), ("/other", 503), ("/old", 503)]
        .into_iter()
        .enumerate()
    {
        let a = srv.get(1, path, &login("ana", "secret")).await;
        assert_eq!(a.status(), status, "{path}");
        assert_eq!(backends[i].questions(), usize::from(status == 200));
    }
    srv.get(2, "/good", "").await;
    assert_eq!(backends[0].connections.load(Ordering::SeqCst), 1, "kept");
}

const LETS_IN: &str = "Icecast-Auth-User: 1\r\n";

impl Backend {
    /// A mount for a backend that was written for Icecast, also over plain HTTP.
    fn icecast(&self, path: &str, more: &str) -> String {
        let url = format!("http://127.0.0.1:{}", self.port);
        format!(
            "[[mount]]\npath = \"{path}\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"callback\"]\nrequire_tls = false\n{more}\n\
             [mount.callback]\nformat = \"icecast\"\nurl = \"{url}/add\"\nremove_url = \"{url}/gone\"\n"
        )
    }

    /// The forms for this action so far.
    fn told(&self, action: &str) -> Vec<Value> {
        let asked = self.asked.lock().unwrap();
        let those = asked.iter().filter(|(_, q)| q["action"] == action);
        those.map(|(_, q)| q.clone()).collect()
    }

    /// Waits for so many removes, and makes sure that no more come.
    async fn removes(&self, n: usize) -> Vec<Value> {
        for _ in 0..500 {
            if self.told("listener_remove").len() >= n {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        sleep(Duration::from_millis(150)).await;
        let told = self.told("listener_remove");
        assert_eq!(told.len(), n, "{told:?}");
        told
    }
}

/// As a radio: over plain HTTP, from 203.0.114.`client`.
async fn plain(srv: &Srv, client: u8, path: &str, more: &str) -> Answer {
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: radio.test:8000\r\nX-Forwarded-For: 203.0.114.{client}\r\nX-Forwarded-Proto: http\r\nUser-Agent: Old/1\r\n{more}\r\n"
    );
    send(srv.addr, "127.0.0.9", &request).await
}

#[tokio::test]
async fn a_backend_for_icecast_is_asked_and_told_who_left() {
    let backend = Backend::start(|q| {
        let wrong = q["pass"] == "wrong";
        raw("200 OK", if wrong { "" } else { LETS_IN }, "<html>")
    })
    .await;
    let mounts = backend.icecast("/a", "max_listeners = 1") + &backend.icecast("/off", "");
    let srv = start("", &mounts).await;
    srv.source("/a").await;
    let ana = login("ana", "p&w=1");
    let radio = plain(&srv, 1, "/a?x=%26", &ana).await;
    assert_eq!(radio.status(), 200);
    let (head, add) = backend.last();
    assert!(
        head.starts_with("POST /add ") && head.contains(ana.trim_end()),
        "{head}"
    );
    assert!(head.contains("Connection: close"), "{head}");
    // VLC would come a second time, without the login.
    assert!(!radio.head.contains("icy-name"), "{}", radio.head);
    for (field, value) in [
        ("action", "listener_add"),
        ("server", "radio.test"),
        ("port", "8000"),
        ("mount", "/a?x=%26"),
        ("user", "ana"),
        ("pass", "p&w=1"),
        ("ip", "203.0.114.1"),
        ("agent", "Old/1"),
    ] {
        assert_eq!(add[field], value, "{field}");
    }
    // Full, off air, only the titles, and refused: whoever was let in is counted, and leaves.
    assert_eq!(plain(&srv, 2, "/a", "").await.status(), 503);
    assert_eq!(plain(&srv, 2, "/off", "").await.status(), 404);
    assert_eq!(plain(&srv, 2, "/a/metadata.json", "").await.status(), 200);
    let refused = plain(&srv, 2, "/a", &login("ana", "wrong")).await;
    assert_eq!(refused.status(), 401);
    assert!(refused.head.contains("WWW-Authenticate: Basic"));
    let gone = backend.removes(3).await;
    assert!(gone.iter().all(|g| g["duration"] == "0" && g["user"] == ""));
    // The same one again is asked about again.
    assert_eq!(plain(&srv, 2, "/off", "").await.status(), 404);
    backend.removes(4).await;
    assert_eq!(backend.told("listener_add").len(), 6);

    sleep(Duration::from_millis(1100)).await;
    // The backend can end a session by the number that it knows.
    let client = add["client"].as_str().unwrap();
    let kill =
        format!("GET /admin/killclient?mount=/a&id={client} HTTP/1.1\r\nHost: x\r\n{ADMIN}\r\n");
    assert_eq!(send(srv.addr, "127.0.0.1", &kill).await.status(), 200);
    let gone = backend.removes(5).await.pop().unwrap();
    for field in [
        "server", "port", "client", "mount", "user", "pass", "ip", "agent",
    ] {
        assert_eq!(gone[field], add[field], "{field}");
    }
    assert!(
        ["1", "2"].contains(&gone["duration"].as_str().unwrap()),
        "{gone}"
    );
    drop(radio);
    backend.removes(5).await;
    let metrics = srv.metrics().await;
    let sent = "castomatrix_callback_removes_total{mount=\"/a\",result=\"sent\"} 3";
    assert!(metrics.contains(sent), "{metrics}");
}

#[tokio::test]
async fn icecasts_time_limit_moves_and_reloads() {
    let backend = Backend::start(|q| {
        let limited = q["mount"].as_str().unwrap().ends_with("?short");
        let limit = if limited {
            "icecast-auth-timelimit: 2\r\n"
        } else {
            ""
        };
        raw("200 OK", &format!("{LETS_IN}{limit}"), "")
    })
    .await;
    // The second may be heard by all whom this backend lets into the first.
    let fallback = "fallback = \"/b\"";
    let srv = start(
        "",
        &(backend.icecast("/a", fallback) + &backend.icecast("/b", "")),
    )
    .await;
    srv.source("/a").await;
    srv.source("/b").await;
    let mut short = plain(&srv, 1, "/a?short", "").await;
    let mut long = plain(&srv, 2, "/a", "").await;
    sleep(Duration::from_millis(4200)).await;
    assert!(short.ends().await && !long.ends().await);
    let gone = backend.removes(1).await;
    assert!(
        ["2", "3", "4"].contains(&gone[0]["duration"].as_str().unwrap()),
        "{gone:?}"
    );
    // Other settings of the same backend end nothing; another backend does.
    let other = srv
        .config
        .replace("remove_url", "timeout = \"3s\"\nremove_url");
    srv.reload(&other).await;
    assert!(!long.ends().await);
    srv.reload(&other.replace("/add", "/other")).await;
    sleep(Duration::from_millis(300)).await;
    assert!(long.ends().await);
    backend.removes(2).await;
}

#[tokio::test]
async fn logins_over_plain_http_end_when_that_is_forbidden() {
    let backend = Backend::start(|_| raw("200 OK", LETS_IN, "")).await;
    let srv = start("", &backend.icecast("/a", "")).await;
    srv.source("/a").await;
    let mut readable = plain(&srv, 1, "/a", "").await;
    let mut safe = srv.get(1, "/a", "").await;
    assert_eq!((readable.status(), safe.status()), (200, 200));
    let strict = srv.config.replace("require_tls = false", "");
    let changes = srv.reload(&strict).await;
    let change = changes
        .iter()
        .find(|c| c.what.ends_with("require_tls"))
        .unwrap();
    assert!(change.drops && change.detail.contains('1'), "{change:?}");
    sleep(Duration::from_millis(300)).await;
    assert!(readable.ends().await && !safe.ends().await);
}

#[tokio::test]
async fn the_same_session_id_hides_nobody_from_the_backend() {
    let backend = Backend::start(|_| raw("200 OK", LETS_IN, "")).await;
    let srv = start("", &backend.icecast("/a", "")).await;
    srv.source("/a").await;
    let mut both = Vec::new();
    for client in [1, 2] {
        both.push(plain(&srv, client, "/a?session=abcdefgh12345678", "").await);
        assert_eq!(both.last().unwrap().status(), 200);
    }
    let first = backend.told("listener_add")[0]["client"].clone();
    let id = first.as_str().unwrap();
    let kill = format!("GET /admin/killclient?mount=/a&id={id} HTTP/1.1\r\nHost: x\r\n{ADMIN}\r\n");
    assert_eq!(send(srv.addr, "127.0.0.1", &kill).await.status(), 200);
    assert!(both[0].ends().await);
    let gone = backend.removes(2).await;
    assert!(gone.iter().any(|g| g["client"] == first), "{gone:?}");
}

#[tokio::test]
async fn a_question_keeps_its_place_until_it_is_answered() {
    let backend = Backend::start(|_| Reply::Hang).await;
    let quick = backend.icecast("/a", "") + "timeout = \"100ms\"\n";
    let srv = start("", &quick).await;
    srv.source("/a").await;
    for _ in 0..12 {
        assert_eq!(plain(&srv, 1, "/a", "").await.status(), 503);
    }
    assert_eq!(backend.questions(), 4, "at once from one address");
}

#[tokio::test]
async fn removes_are_tried_again_and_sent_before_the_server_stops() {
    let tries = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&tries);
    let backend = Backend::start(move |q| {
        let first = q["action"] == "listener_remove" && count.fetch_add(1, Ordering::SeqCst) == 0;
        raw(if first { "500 Oops" } else { "200 OK" }, LETS_IN, "")
    })
    .await;
    let srv = start("", &backend.icecast("/a", "")).await;
    srv.source("/a").await;
    assert_eq!(plain(&srv, 1, "/a/metadata.json", "").await.status(), 200);
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(backend.removes(2).await.len(), 2, "the same one twice");
    let radios = [
        plain(&srv, 2, "/a", "").await,
        plain(&srv, 3, "/a", "").await,
    ];
    drop(srv);
    backend.removes(4).await;
    drop(radios);
}

#[tokio::test]
async fn a_late_yes_gets_its_remove() {
    let backend = Backend::start(|q| {
        let late = if q["action"] == "listener_add" {
            900
        } else {
            0
        };
        Reply::LateRaw(late, Box::new(raw("200 OK", LETS_IN, "")))
    })
    .await;
    let quick = backend.icecast("/a", "") + "timeout = \"200ms\"\n";
    let srv = start("", &quick).await;
    srv.source("/a").await;
    assert_eq!(plain(&srv, 1, "/a", "").await.status(), 503);
    backend.removes(1).await;
}

#[tokio::test]
async fn over_plain_http_only_a_backend_for_icecast_gets_logins() {
    let backend = Backend::start(|_| raw("200 OK", LETS_IN, "")).await;
    let key = cmx_auth::listener::PrivateKey::generate(
        cmx_core::config::listener_tokens::Algorithm::EdDsa,
    )
    .unwrap();
    let tokens = format!(
        "[listener_tokens]\naudience = \"radio.test\"\n[[listener_tokens.key]]\nid = \"k1\"\nalgorithm = \"EdDSA\"\npublic_key = \"{}\"\n",
        key.public()
    );
    let both = backend
        .icecast("/both", "")
        .replace("\"callback\"]", "\"callback\", \"token\"]");
    let srv = start("", &(both + &backend.mount("/json", "") + &tokens)).await;
    srv.source("/both").await;
    srv.source("/json").await;
    // Anybody could read our own tokens, and they are nobody else's business.
    assert_eq!(plain(&srv, 1, "/both?token=a.b.c", "").await.status(), 403);
    let bearer = "Authorization: Bearer a.b.c\r\n";
    assert_eq!(plain(&srv, 1, "/both", bearer).await.status(), 403);
    assert_ne!(plain(&srv, 1, "/json", "").await.status(), 200);
    assert_eq!(backend.questions(), 0);
    assert_eq!(plain(&srv, 1, "/both?token=abc", "").await.status(), 200);
    assert_eq!(backend.last().1["mount"], "/both?token=abc");
}

/// What a platform says about its users, by the query of the question.
fn plans(q: &Value) -> Reply {
    let query = q["query"].as_str().unwrap_or_default();
    Reply::Json(match query {
        "two" => json!({"allow": true, "sub": "u1", "max_streams": 2}),
        "one" => json!({"allow": true, "sub": "u1"}),
        "nameless" => json!({"allow": true}),
        "gold" => json!({"allow": true, "sub": "u2", "tier": "gold"}),
        "both" => json!({"allow": true, "sub": "u3", "tier": "gold", "mounts": ["/p"]}),
        "typo" => json!({"allow": true, "sub": "u4", "tier": "glod"}),
        _ => json!({"allow": false}),
    })
}

#[tokio::test]
async fn a_backend_says_how_many_and_which_plan() {
    let backend = Backend::start(plans).await;
    let with = |path: &str, more: &str| {
        let auth = "auth = [\"callback\"]\n";
        backend
            .mount(path, "")
            .replace(auth, &format!("{auth}{more}\n"))
    };
    let tier = "[[tier]]\nname = \"gold\"\nmounts = [\"/hq\"]\n";
    let mounts = with("/p", "max_streams = 1") + &with("/hq", "") + tier;
    let srv = start("auth_max_failures = 2", &mounts).await;
    srv.source("/p").await;
    srv.source("/hq").await;

    let mut a = srv.get(1, "/p?two", "").await;
    let mut b = srv.get(2, "/p?two", "").await;
    assert_eq!((a.status(), b.status()), (200, 200));
    assert!(!a.ends().await && !b.ends().await);
    let mut c = srv.get(3, "/hq?two", "").await;
    assert!(a.ends().await && !b.ends().await && !c.ends().await);
    let mut d = srv.get(4, "/p?one", "").await;
    assert!(b.ends().await && c.ends().await && !d.ends().await);

    // An answer without a name would get around the limit: that is no answer.
    assert_eq!(srv.get(5, "/p?nameless", "").await.status(), 503);
    assert_eq!(srv.get(5, "/hq?nameless", "").await.status(), 200);

    // A plan without the mount is a no, and no guess.
    for _ in 0..4 {
        assert_eq!(srv.get(6, "/p?gold", "").await.status(), 401);
    }
    let mut gold = srv.get(6, "/hq?gold", "").await;
    assert_eq!(gold.status(), 200);
    for path in ["/p?both", "/hq?both"] {
        assert_eq!(srv.get(7, path, "").await.status(), 200, "{path}");
    }
    assert_eq!(srv.get(8, "/hq?typo", "").await.status(), 503);

    // The tier opens something else now.
    let other = tier.replace("/hq", "/p");
    let changes = srv.reload(&srv.config.replace(tier, &other)).await;
    assert!(
        changes.iter().any(|c| c.what == "tier gold" && c.drops),
        "{changes:?}"
    );
    assert!(gold.ends().await && !d.ends().await);
    assert_eq!(srv.get(6, "/p?gold", "").await.status(), 200);
}

#[tokio::test]
async fn who_is_let_in_without_an_answer_is_not_counted() {
    let gone = "[[mount]]\npath = \"/p\"\nsource_password_env = \"PW\"\naccess = \"private\"\nauth = [\"callback\"]\nmax_streams = 1\n\
                [mount.callback]\nurl = \"http://127.0.0.1:1/\"\nsecret_env = \"SECRET\"\ncallback_fail = \"allow\"\n";
    let srv = start("", gone).await;
    srv.source("/p").await;
    let mut all = [
        srv.get(1, "/p", "").await,
        srv.get(2, "/p", "").await,
        srv.get(3, "/p", "").await,
    ];
    for a in &mut all {
        assert_eq!(a.status(), 200);
        assert!(!a.ends().await);
    }
}

#[tokio::test]
async fn only_a_no_about_nobody_leads_to_a_preview() {
    let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let is_down = Arc::clone(&down);
    let backend = Backend::start(move |q| {
        if is_down.load(Ordering::SeqCst) {
            return raw("500 Internal Server Error", "", "");
        }
        Reply::Json(json!({ "allow": q["query"] == "ticket=good" }))
    })
    .await;
    let open = "[[mount]]\npath = \"/msg\"\nsource_password_env = \"PW\"\n";
    let private = backend.mount("/p", "").replace(
        "auth = [\"callback\"]\n",
        "auth = [\"callback\"]\non_denied = \"/msg\"\npreview = \"60s\"\n",
    );
    let srv = start("", &(private + open)).await;
    for mount in ["/p", "/msg"] {
        srv.source(mount).await;
    }
    let played = async |client: u8, path: &str, more: &str| {
        let a = srv.get(client, path, more).await;
        let denied = a
            .head
            .lines()
            .find_map(|l| l.strip_prefix("Castomatrix-Denied: "));
        (a.status(), denied.map(str::to_owned))
    };
    let said = |why: &str| (200, Some(why.to_owned()));
    assert_eq!(played(1, "/p", "").await, said("preview"));
    assert_eq!(backend.questions(), 1, "it is asked first");
    assert_eq!(played(2, "/p?session=abcdefgh", "").await, said("preview"));
    assert_eq!(played(3, "/p?ticket=old", "").await, said("login"));
    let sent = login("ana", "wrong");
    assert_eq!(played(4, "/p", &sent).await, said("login"));
    assert_eq!(played(5, "/p?ticket=good", "").await, (200, None));
    // Trouble is no "no".
    down.store(true, Ordering::SeqCst);
    assert_eq!(played(6, "/p", "").await, (503, None));
}

/// A "yes" is worth nothing once the streams of its user were ended, whether it is remembered or on its way.
#[tokio::test]
async fn a_user_whose_streams_ended_is_asked_about_again() {
    let dir = std::env::temp_dir().join(format!("cmx-callback-revoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let admin = {
        let tokens = cmx_auth::Tokens::load(cmx_auth::Store::open(&dir).unwrap()).unwrap();
        let new = cmx_auth::NewToken {
            name: "x".into(),
            role: cmx_auth::Role::Admin,
            mounts: Vec::new(),
            priority: None,
            expires: None,
        };
        let (_, secret) = tokens.create(new, cmx_auth::unix_now()).unwrap();
        secret.reveal().to_owned()
    };
    let backend = Backend::start(|q| {
        let user = q["credential"]["user"].clone();
        let yes = json!({"allow": true, "sub": user, "cache_seconds": 300});
        if q["credential"]["password"] == "slow" {
            Reply::Late(600, yes)
        } else {
            Reply::Json(yes)
        }
    })
    .await;
    let state = format!("state_dir = {dir:?}");
    let srv = start_with(&state, "", &backend.mount("/p", ""), None).await;
    srv.source("/p").await;
    let asked = || backend.asked.lock().unwrap().len();
    let revoke = async |sub: &str| {
        let body = json!({ "sub": sub }).to_string();
        let request = format!(
            "POST /api/v1/sessions/revoke HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let a = send(srv.addr, "127.0.0.1", &request).await;
        let status = a.status();
        let body = a.body().await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };

    let (ana, bo) = (login("ana", "x"), login("bo", "x"));
    let mut first = srv.get(1, "/p", &ana).await;
    let mut other = srv.get(1, "/p", &bo).await;
    assert_eq!(srv.get(1, "/p", &ana).await.status(), 200);
    assert_eq!(asked(), 2, "one answer is remembered");
    assert!(revoke("ana").await["disconnected"].as_u64().unwrap() >= 1);
    assert!(first.ends().await && !other.ends().await);
    // The backend still says yes: that is for it to decide.
    let mut again = srv.get(1, "/p", &ana).await;
    assert_eq!(again.status(), 200);
    assert_eq!(asked(), 3);
    assert_eq!(srv.get(1, "/p", &bo).await.status(), 200);
    assert_eq!(asked(), 3);
    assert!(!again.ends().await);

    // Two wait for one answer, which comes too late.
    let slow = login("cleo", "slow");
    let (a, b, _) = tokio::join!(srv.get(5, "/p", &slow), srv.get(5, "/p", &slow), async {
        sleep(Duration::from_millis(250)).await;
        revoke("cleo").await
    });
    assert_eq!((a.status(), b.status()), (503, 503), "{}", a.head);
    assert_eq!(asked(), 4);
    assert_eq!(srv.get(5, "/p", &slow).await.status(), 200);
    assert_eq!(asked(), 5, "nor is it remembered");
    let _ = std::fs::remove_dir_all(&dir);
}
