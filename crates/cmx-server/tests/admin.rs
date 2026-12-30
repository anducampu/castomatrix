//! Icecast's admin endpoints over real sockets: what they answer, who may use them, and what they do.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

const WAIT: Duration = Duration::from_secs(10);
const ADMIN: &str = "admin:a-long-admin-password";
const SOURCE: &str = "source:a-long-source-password";

struct Srv {
    addr: SocketAddr,
    dir: PathBuf,
    _stop: oneshot::Sender<()>,
}

impl Drop for Srv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start(test: &str, more: &str) -> Srv {
    let dir = std::env::temp_dir().join(format!("cmx-admin-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let config = format!(
        r#"
[server]
name = "Test & FM"
location = "Cluj"
admin_password_env = "ADMIN"
state_dir = {dir:?}
control_socket = {:?}
[limits]
auth_max_failures = 100
[defaults.mount]
burst = "0s"
[[listen]]
address = "127.0.0.1:0"
{more}"#,
        dir.join("control.sock")
    );
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), |v| match v {
        "PW" => Some("a-long-source-password".into()),
        "ADMIN" => Some("a-long-admin-password".into()),
        _ => None,
    })
    .await
    .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected")
    };
    let (stop, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        addr,
        dir,
        _stop: stop,
    }
}

fn base64(text: &str) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in text.as_bytes().chunks(3) {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            let at = (n >> (18 - 6 * i)) as usize & 63;
            out.push(if i <= c.len() { ABC[at] as char } else { '=' });
        }
    }
    out
}

/// 104 bytes, 26 ms: MPEG-1 layer III, 32 kbit/s, 44.1 kHz. `fill` says whose it is.
fn mp3(fill: u8) -> Vec<u8> {
    let mut f = vec![0xFF, 0xFB, 0x10, 0x00];
    f.resize(104, fill);
    f
}

impl Srv {
    /// Status, head and body.
    async fn send(&self, method: &str, path: &str, headers: &str) -> (u16, String, String) {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let request =
            format!("{method} {path} HTTP/1.0\r\nHost: radio.example:8000\r\n{headers}\r\n");
        s.write_all(request.as_bytes()).await.unwrap();
        let mut all = Vec::new();
        timeout(WAIT, s.read_to_end(&mut all))
            .await
            .unwrap()
            .unwrap();
        let all = String::from_utf8(all).unwrap();
        let (head, body) = all.split_once("\r\n\r\n").unwrap();
        let status = head[9..12].parse().unwrap();
        (status, head.to_owned(), body.to_owned())
    }

    async fn ask(&self, target: &str, login: &str) -> (u16, String) {
        let login = format!("Authorization: Basic {}\r\n", base64(login));
        let (status, _, body) = self.send("GET", &format!("/admin/{target}"), &login).await;
        (status, body)
    }

    async fn admin(&self, target: &str) -> String {
        let (status, body) = self.ask(target, ADMIN).await;
        assert_eq!(status, 200, "{target}: {body}");
        body
    }

    /// A source that sends its frames in real time.
    async fn source(&self, mount: &str, fill: u8) -> tokio::task::JoinHandle<()> {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let head = format!(
            "PUT {mount} HTTP/1.0\r\nAuthorization: Basic {}\r\nContent-Type: audio/mpeg\r\n\
             User-Agent: Encoder/1 <x>\r\nice-name: A & B\r\n\r\n",
            base64(SOURCE)
        );
        s.write_all(head.as_bytes()).await.unwrap();
        s.write_all(&mp3(fill).repeat(20)).await.unwrap();
        let task = tokio::spawn(async move {
            while s.write_all(&mp3(fill)).await.is_ok() {
                sleep(Duration::from_millis(20)).await;
            }
        });
        let marker = format!("<source mount=\"{mount}\">");
        while !self.admin("listmounts").await.contains(&marker) {
            sleep(Duration::from_millis(20)).await;
        }
        task
    }

    async fn listen(&self, path: &str, player: &str) -> TcpStream {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.0\r\nUser-Agent: {player}\r\n\r\n");
        s.write_all(request.as_bytes()).await.unwrap();
        let mut start = [0; 12];
        s.read_exact(&mut start).await.unwrap();
        assert_eq!(&start, b"HTTP/1.0 200", "{path}");
        s
    }

    /// The ID that the endpoints show for a player.
    async fn number(&self, mount: &str, player: &str) -> String {
        let list = self.admin(&format!("listclients?mount={mount}")).await;
        let one = list.split("</listener>").find(|l| l.contains(player));
        between(one.unwrap_or_else(|| panic!("{list}")), "ID").to_owned()
    }

    async fn token(&self, body: &str) -> String {
        let mut s = UnixStream::connect(self.dir.join("control.sock"))
            .await
            .unwrap();
        let request = format!(
            "POST /api/v1/tokens HTTP/1.0\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(request.as_bytes()).await.unwrap();
        let mut all = String::new();
        s.read_to_string(&mut all).await.unwrap();
        let at = all.find("cmxt_").unwrap_or_else(|| panic!("{all}"));
        all[at..].split('"').next().unwrap().to_owned()
    }
}

fn between<'a>(xml: &'a str, name: &str) -> &'a str {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let rest = xml
        .split_once(&open)
        .unwrap_or_else(|| panic!("{name}: {xml}"));
    rest.1.split_once(&close).unwrap().0
}

async fn is_closed(s: &mut TcpStream) -> bool {
    let mut buf = [0; 4096];
    let end = async { while s.read(&mut buf).await.is_ok_and(|n| n > 0) {} };
    timeout(Duration::from_secs(2), end).await.is_ok()
}

const MOUNTS: &str = "[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\nfallback = \"/auto\"\n\
                      max_listeners = 5\n[[mount]]\npath = \"/auto\"\nsource_password_env = \"PW\"\n\
                      [[mount]]\npath = \"/off\"\nsource_password_env = \"PW\"\n";

#[tokio::test]
async fn it_shows_what_is_on_air_and_who_listens() {
    let srv = start("show", MOUNTS).await;
    let _a = srv.source("/live", 1).await;
    let _b = srv.source("/auto", 2).await;
    let _one = srv.listen("/live", "One/1.0 <x> & \"q\"").await;
    let _two = srv.listen("/live", "Two").await;

    let all = srv.admin("stats").await;
    assert!(
        all.starts_with("<?xml version=\"1.0\"?>\n<icestats><admin>"),
        "{all}"
    );
    assert_eq!(between(&all, "host"), "radio.example");
    assert_eq!(between(&all, "location"), "Cluj");
    assert_eq!(between(&all, "listeners"), "2");
    assert_eq!(between(&all, "listener_connections"), "2");
    assert_eq!(between(&all, "source_total_connections"), "2");
    assert_eq!(between(&all, "sources"), "2");
    // The names there were on Icecast, in the same order.
    let live = srv.admin("stats?mount=/live").await;
    assert_eq!(live.matches("<source ").count(), 1);
    let live = live.split_once("<source mount=\"/live\">").unwrap().1;
    let mut at = 0;
    for (name, value) in [
        ("listener_peak", "2"),
        ("listeners", "2"),
        ("listenurl", "http://radio.example:8000/live"),
        ("max_listeners", "5"),
        ("public", "0"),
        ("server_description", "Unspecified description"),
        ("server_name", "A &amp; B"),
        ("server_type", "audio/mpeg"),
        ("slow_listeners", "0"),
        ("source_ip", "127.0.0.1"),
        ("user_agent", "Encoder/1 &lt;x&gt;"),
    ] {
        assert_eq!(between(live, name), value);
        let here = live.find(&format!("<{name}>")).unwrap();
        assert!(here > at, "{name} is out of order: {live}");
        at = here;
    }
    assert!(between(live, "total_bytes_read").parse::<u64>().unwrap() > 2000);
    let auto = srv.admin("stats?mount=/auto").await;
    assert_eq!(between(&auto, "max_listeners"), "unlimited");

    let mounts = srv.admin("listmounts").await;
    assert!(
        mounts.contains(
            "<source mount=\"/live\"><fallback>/auto</fallback><listeners>2</listeners><Connected>"
        ),
        "{mounts}"
    );
    assert!(!mounts.contains("/off"));

    let list = srv.admin("listclients?mount=/live").await;
    assert_eq!(between(&list, "Listeners"), "2");
    assert!(list.contains("<IP>127.0.0.1</IP><UserAgent>One/1.0 &lt;x&gt; &amp; &quot;q&quot;</UserAgent><Connected>"), "{list}");
    let id: u64 = srv.number("/live", "Two").await.parse().unwrap();
    assert!((1..1 << 53).contains(&id));
    // On no mount with a source, but there.
    let off = srv.admin("listclients?mount=/off").await;
    assert_eq!(between(&off, "Listeners"), "0");

    for (target, why) in [
        ("listclients", "Missing parameter"),
        ("listclients?mount=/none", "Source does not exist"),
        ("stats?mount=/none", "Source does not exist"),
        ("stats?mount=/off", "Source does not exist"),
        ("killsource?mount=/off", "Source does not exist"),
        ("killclient?mount=/live", "Missing parameter"),
    ] {
        let (status, body) = srv.ask(target, ADMIN).await;
        assert_eq!((status, between(&body, "message")), (400, why), "{target}");
    }
    assert_eq!(srv.ask("managerelays", ADMIN).await.0, 404);
}

#[tokio::test]
async fn long_lists_are_complete() {
    let srv = start("long", MOUNTS).await;
    let _a = srv.source("/auto", 1).await;
    let mut all = Vec::new();
    for i in 0..1100 {
        all.push(srv.listen("/auto", &format!("P{i}.")).await);
    }
    let list = srv.admin("listclients?mount=/auto").await;
    assert_eq!(between(&list, "Listeners"), "1100");
    for i in 0..1100 {
        assert_eq!(
            list.matches(&format!("<UserAgent>P{i}.</UserAgent>"))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn it_ends_a_listener_or_a_source() {
    let srv = start("end", MOUNTS).await;
    let a = srv.source("/live", 1).await;
    let _b = srv.source("/auto", 2).await;
    let (mut one, mut two) = (
        srv.listen("/live", "One").await,
        srv.listen("/live", "Two").await,
    );
    let id = srv.number("/live", "Two").await;
    for (target, says) in [
        (
            format!("killclient?mount=/auto&id={id}"),
            format!("Client {id} not found"),
        ),
        (
            "killclient?mount=/live&id=abc".into(),
            "Client 0 not found".into(),
        ),
        (
            "killclient?mount=/live&id=99999".into(),
            "Client 99999 not found".into(),
        ),
    ] {
        let body = srv.admin(&target).await;
        assert_eq!(
            (between(&body, "message"), between(&body, "return")),
            (&*says, "0")
        );
    }
    let body = srv.admin(&format!("killclient?mount=/live&id={id}")).await;
    assert_eq!(between(&body, "message"), format!("Client {id} removed"));
    assert_eq!(between(&body, "return"), "1");
    assert!(is_closed(&mut two).await);

    let body = srv.admin("killsource?mount=/live").await;
    assert_eq!(
        (between(&body, "message"), between(&body, "return")),
        ("Source Removed", "1")
    );
    timeout(WAIT, a)
        .await
        .expect("the encoder is disconnected")
        .unwrap();
    // The other listener goes on with the fallback.
    assert!(!is_closed(&mut one).await);
}

#[tokio::test]
async fn who_may() {
    let srv = start("who", MOUNTS).await;
    let _a = srv.source("/live", 1).await;
    let _one = srv.listen("/live", "One").await;
    let all = [
        "stats",
        "listmounts",
        "listclients?mount=/live",
        "killclient?mount=/live&id=5",
        "killsource?mount=/auto",
    ];
    for target in all {
        for login in [
            "admin:wrong-password",
            SOURCE,
            "source:a-long-admin-password",
        ] {
            assert_eq!(srv.ask(target, login).await.0, 401, "{target} {login}");
        }
        let (status, head, _) = srv.send("GET", &format!("/admin/{target}"), "").await;
        assert_eq!(status, 401, "{target}");
        assert!(head.contains("WWW-Authenticate: Basic"));
    }
    // As in the API, each role gets what it may; from this machine also without HTTPS.
    let viewer = srv.token(r#"{"name":"panel","role":"viewer"}"#).await;
    let here = srv
        .token(r#"{"name":"live","role":"operator","mounts":["/live"]}"#)
        .await;
    let there = srv
        .token(r#"{"name":"auto","role":"operator","mounts":["/auto"]}"#)
        .await;
    let basic = |t: &str| {
        format!(
            "Host: localhost\r\nAuthorization: Basic {}\r\n",
            base64(&format!("any:{t}"))
        )
    };
    let ask = async |target: &str, token: &str| {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        let request = format!("GET /admin/{target} HTTP/1.0\r\n{}\r\n", basic(token));
        s.write_all(request.as_bytes()).await.unwrap();
        let mut all = String::new();
        s.read_to_string(&mut all).await.unwrap();
        (all[9..12].parse::<u16>().unwrap(), all)
    };
    let expected: [(&str, [u16; 5]); 3] = [
        (&viewer, [200, 200, 401, 401, 401]),
        (&here, [200, 200, 200, 200, 401]),
        (&there, [200, 200, 401, 401, 400]),
    ];
    for (token, expected) in expected {
        for (target, status) in all.iter().zip(expected) {
            assert_eq!(ask(target, token).await.0, status, "{target}");
        }
    }
    // Addresses only for whom they are listed.
    assert!(ask("stats", &here).await.1.contains("<source_ip>"));
    assert!(!ask("stats", &viewer).await.1.contains("<source_ip>"));
    // A token over plain HTTP from who knows where.
    let (status, _, body) = srv
        .send(
            "GET",
            "/admin/stats",
            &format!(
                "Authorization: Basic {}\r\n",
                base64(&format!("x:{viewer}"))
            ),
        )
        .await;
    assert_eq!(status, 403);
    assert!(body.contains("https://"), "{body}");
}

#[tokio::test]
async fn a_page_on_another_site_changes_nothing() {
    let srv = start("site", MOUNTS).await;
    let mut a = srv.source("/live", 1).await;
    let login = format!("Authorization: Basic {}\r\n", base64(ADMIN));
    for from in [
        "Sec-Fetch-Site: cross-site\r\n",
        "Sec-Fetch-Site: same-site\r\n",
        "Origin: https://evil.example\r\n",
        "Referer: http://evil.example/page\r\n",
        "User-Agent: Mozilla/5.0 (X11; Linux) Firefox/140.0\r\nAccept-Language: ro\r\n",
    ] {
        for method in ["GET", "POST"] {
            let (status, _, body) = srv
                .send(
                    method,
                    "/admin/killsource?mount=/live",
                    &format!("{login}{from}"),
                )
                .await;
            assert_eq!(status, 403, "{from}{body}");
        }
    }
    assert!(timeout(Duration::from_millis(500), &mut a).await.is_err());
    let own = format!("{login}Referer: http://radio.example:8000/panel\r\n");
    assert_eq!(
        srv.send("GET", "/admin/killsource?mount=/live", &own)
            .await
            .0,
        200
    );
    timeout(WAIT, a).await.unwrap().unwrap();
}
