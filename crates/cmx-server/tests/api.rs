//! The REST API over real sockets: who may do what, and that every answer is what
//! `crates/cmx-api/openapi.json` says.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use cmx_api::{Endpoint, Need};
use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::oneshot;

const PASSWORD: &str = "a-long-source-password";
/// `source:a-long-source-password`
const BASIC: &str = "Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=";

struct Srv {
    addr: SocketAddr,
    /// Believes the forwarding headers of this machine.
    proxied: SocketAddr,
    /// `sources` only.
    ingest: SocketAddr,
    dir: PathBuf,
    config: String,
    _stop: oneshot::Sender<()>,
}

impl Drop for Srv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start(test: &str, more: &str) -> Srv {
    let dir = std::env::temp_dir().join(format!("cmx-api-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    // A token that may not set titles counts as a failed login there.
    let failures = if test == "roles" { 100 } else { 5 };
    let config = format!(
        r#"
{more}
[server]
name = "Test FM"
state_dir = {dir:?}
control_socket = {:?}
[limits]
auth_max_failures = {failures}
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
[[listen]]
address = "127.0.0.2:0"
trusted_proxies = ["127.0.0.0/8"]
[[listen]]
address = "127.0.0.3:0"
roles = ["sources"]
[[mount]]
path = "/live"
source_password_env = "PW"
fallback = "/auto"
[[mount]]
path = "/auto"
source_password_env = "PW"
[[mount]]
path = "/radio/source"
source_password_env = "PW"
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
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (addr, proxied, ingest) = (tcp(0), tcp(1), tcp(2));
    let (stop, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        addr,
        proxied,
        ingest,
        dir,
        config,
        _stop: stop,
    }
}

struct Answer {
    status: u16,
    head: String,
    body: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }

    fn error(&self) -> String {
        self.json()["error"].as_str().unwrap().to_owned()
    }
}

async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> Answer {
    let length = if body.is_empty() && method != "POST" {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", body.len())
    };
    let host = if headers.contains("Host: ") {
        ""
    } else {
        "Host: localhost:8080\r\n"
    };
    let request = format!("{method} {path} HTTP/1.1\r\n{host}{headers}{length}\r\n{body}");
    s.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut answer));
    let _ = read.await.expect("no answer");
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let answer = Answer {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        head: head.to_owned(),
        body: body.to_owned(),
    };
    if method != "HEAD" {
        fits(method, path, &answer);
    }
    answer
}

/// Fails unless the description has this answer for this request.
fn fits(method: &str, path: &str, answer: &Answer) {
    let doc: Value = serde_json::from_str(cmx_api::OPENAPI).unwrap();
    let path = path.split('?').next().unwrap();
    let Some(endpoint) = Endpoint::find(path) else {
        return;
    };
    let kind = std::mem::discriminant(&endpoint);
    let (_, template) = Endpoint::ALL
        .into_iter()
        .find(|(e, _)| std::mem::discriminant(e) == kind)
        .unwrap();
    let operation = &doc["paths"][template][method.to_lowercase()];
    // Where the listener has no API at all.
    if answer.status == 404 && !answer.head.contains("application/json") {
        return;
    }
    // A method that doesn't exist, a header that ends the request early, a server that is busy.
    if operation.is_null() || matches!(answer.status, 405 | 411 | 413 | 415 | 429 | 503) {
        return;
    }
    let mut at = format!(
        "/paths/{}/{}/responses/{}",
        template.replace('/', "~1"),
        method.to_lowercase(),
        answer.status
    );
    let mut response = doc
        .pointer(&at)
        .unwrap_or_else(|| panic!("{method} {template}: {} not described", answer.status));
    if let Some(r) = response["$ref"].as_str() {
        r[1..].clone_into(&mut at);
        response = doc.pointer(&at).unwrap();
    }
    let schema = &response["content"]["application/json"]["schema"];
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler.add_resource("api.json", doc.clone()).unwrap();
    let at = match schema["$ref"].as_str() {
        Some(r) => format!("api.json{r}"),
        None => format!("api.json#{at}/content/application~1json/schema"),
    };
    let schema = compiler.compile(&at, &mut schemas).unwrap();
    let body = answer.json();
    if let Err(e) = schemas.validate(&body, schema) {
        panic!("{method} {path}: {body}\n{e}");
    }
    // Everything that is answered is described.
    let known = &doc.pointer(at.strip_prefix("api.json#").unwrap()).unwrap()["properties"];
    if let (Some(known), Some(body)) = (known.as_object(), body.as_object()) {
        for field in body.keys() {
            assert!(known.contains_key(field), "{method} {path}: {field}");
        }
    }
}

impl Srv {
    fn write_config(&self, config: &str) {
        std::fs::write(self.dir.join("config.toml"), config).unwrap();
    }

    async fn ask(&self, method: &str, path: &str, token: &str, body: &str) -> Answer {
        let login = format!("Authorization: Bearer {token}\r\n");
        self.send(self.addr, method, path, &login, body).await
    }

    async fn send(
        &self,
        to: SocketAddr,
        method: &str,
        path: &str,
        headers: &str,
        body: &str,
    ) -> Answer {
        let s = TcpStream::connect(to).await.unwrap();
        exchange(s, method, path, headers, body).await
    }

    async fn local(&self, method: &str, path: &str, body: &str) -> Answer {
        let s = UnixStream::connect(self.dir.join("control.sock"))
            .await
            .unwrap();
        exchange(s, method, path, "", body).await
    }

    async fn make(&self, body: Value) -> (String, String) {
        let made = self
            .local("POST", "/api/v1/tokens", &body.to_string())
            .await;
        assert_eq!(made.status, 201, "{}", made.body);
        let made = made.json();
        let text = |k: &str| made[k].as_str().unwrap().to_owned();
        (text("id"), text("token"))
    }

    /// One token of every role; `operator-live` is limited to `/live`.
    async fn one_of_each(&self) -> HashMap<&'static str, String> {
        let mut out = HashMap::new();
        for (name, role, mounts) in [
            ("admin", "admin", json!([])),
            ("operator", "operator", json!([])),
            ("operator-live", "operator", json!(["/live"])),
            ("operator-auto", "operator", json!(["/auto"])),
            ("source", "source", json!(["/live"])),
            ("metadata", "metadata", json!(["/live"])),
            ("viewer", "viewer", json!([])),
        ] {
            let (_, token) = self
                .make(json!({ "name": name, "role": role, "mounts": mounts }))
                .await;
            out.insert(name, token);
        }
        out
    }

    /// Puts a source on air that sends MP3 for as long as the test runs.
    async fn source(&self, mount: &str, login: &str) {
        let mut s = TcpStream::connect(self.ingest).await.unwrap();
        let head = format!(
            "SOURCE {mount} HTTP/1.0\r\nAuthorization: {login}\r\nContent-Type: audio/mpeg\r\nice-bitrate: 128\r\n\r\n"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.unwrap();
        let answer = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(answer.contains(" 200 "), "{answer}");
        let (mut read, mut write) = s.into_split();
        tokio::spawn(async move {
            let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
            frame.resize(417, 0x55);
            let mut end = [0u8; 1];
            loop {
                for _ in 0..4 {
                    if write.write_all(&frame).await.is_err() {
                        return;
                    }
                }
                let wait = tokio::time::timeout(Duration::from_millis(80), read.read(&mut end));
                if wait.await.is_ok() {
                    return;
                }
            }
        });
        let path = cmx_api::mount_url(mount);
        self.until(&path, |m| m["on_air"] == true).await;
    }

    /// Waits until the local answer for `path` is as wanted.
    async fn until(&self, path: &str, wanted: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..300 {
            let a = self.local("GET", path, "").await;
            if a.status == 200 && wanted(&a.json()) {
                return a.json();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{path} did not become as expected");
    }
}

/// Every endpoint and method with every role. What a role may do is written down here once more,
/// so that a slip in the table of `cmx-api` shows.
#[tokio::test]
async fn every_role_gets_what_it_may_and_nothing_else() {
    let srv = start("roles", "").await;
    srv.source("/live", BASIC).await;
    let tokens = srv.one_of_each().await;
    for (endpoint, _) in Endpoint::ALL {
        for (method, need) in endpoint.methods() {
            let path = path_of(&endpoint);
            for (name, token) in &tokens {
                let may = match (need, *name) {
                    (Need::Nothing, _) | (_, "admin") => true,
                    (Need::Titles, name) => {
                        name.starts_with("operator") && name != "operator-auto"
                            || matches!(name, "source" | "metadata")
                    }
                    (Need::View, name) => name == "viewer" || name.starts_with("operator"),
                    (Need::Operate, name) => name.starts_with("operator"),
                    (Need::Administer, _) => false,
                };
                // Nothing in it that would change something.
                let a = srv.ask(method.as_str(), &path, token, "{\"x\":1}").await;
                let what = format!("{name}: {method} {path}: {} {}", a.status, a.body);
                if !may {
                    let expected = if *need == Need::Titles { 401 } else { 403 };
                    assert_eq!(a.status, expected, "{what}");
                } else if *name == "operator-auto"
                    && endpoint.mount().is_some()
                    && *need == Need::Operate
                {
                    assert_eq!(a.error(), "unknown_mount", "{what}");
                } else {
                    assert!(!matches!(a.status, 401 | 403), "{what}");
                }
            }
        }
    }
}

fn path_of(endpoint: &Endpoint<'_>) -> String {
    let (_, template) = Endpoint::ALL
        .into_iter()
        .find(|(e, _)| e == endpoint)
        .unwrap();
    let id = match endpoint {
        Endpoint::Listener(id) | Endpoint::Token(id) => id,
        _ => "",
    };
    let path = template.replace("{mount}", "live").replace("{id}", id);
    format!("/api/v1{path}")
}

#[tokio::test]
async fn without_a_valid_token_there_is_nothing() {
    let srv = start("refused", "").await;
    let (id, short) = srv
        .make(json!({ "name": "short", "role": "admin", "expires_in": 1 }))
        .await;
    let (gone, revoked) = srv.make(json!({ "name": "gone", "role": "admin" })).await;
    let done = srv
        .local("DELETE", &format!("/api/v1/tokens/{gone}"), "")
        .await;
    assert_eq!(done.status, 200);
    tokio::time::sleep(Duration::from_millis(2_000)).await;

    // No login is no wrong login: any number of them.
    for (endpoint, _) in Endpoint::ALL {
        for (method, need) in endpoint.methods() {
            let path = path_of(&endpoint);
            let a = srv.send(srv.addr, method.as_str(), &path, "", "{}").await;
            if *need == Need::Nothing {
                assert_eq!(a.status, 200, "{path}");
            } else {
                assert_eq!(a.status, 401, "{method} {path}: {}", a.body);
                assert!(a.head.contains("WWW-Authenticate: Bearer"), "{}", a.head);
            }
        }
    }
    // Expired, revoked, a wrong secret, a password: all the same, and counted.
    let wrong = format!("cmxt_{id}_{}", "0".repeat(32));
    let mut answers = Vec::new();
    for token in [&short, &revoked, &wrong, PASSWORD] {
        let a = srv.ask("GET", "/api/v1/server", token, "").await;
        answers.push((a.status, a.head, a.body));
    }
    assert_eq!(answers[0].0, 401);
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    // The password as a browser would send it by itself doesn't count as a login at all.
    let login = format!("Authorization: {BASIC}\r\n");
    let a = srv
        .send(srv.addr, "GET", "/api/v1/server", &login, "")
        .await;
    assert_eq!(a.status, 401);
    srv.ask("GET", "/api/v1/server", &wrong, "").await;
    let (_, good) = srv.make(json!({ "name": "good", "role": "admin" })).await;
    assert_eq!(
        srv.ask("GET", "/api/v1/server", &good, "").await.status,
        429
    );
}

/// What a role may not do is no guess at a token.
#[tokio::test]
async fn a_valid_token_never_locks_its_holder_out() {
    let srv = start("forbidden", "").await;
    let (_, viewer) = srv.make(json!({ "name": "V", "role": "viewer" })).await;
    for _ in 0..10 {
        let a = srv.ask("GET", "/api/v1/tokens", &viewer, "").await;
        assert_eq!((a.status, a.error().as_str()), (403, "forbidden"));
    }
    assert_eq!(
        srv.ask("GET", "/api/v1/server", &viewer, "").await.status,
        200
    );
}

#[tokio::test]
async fn tokens_travel_over_https_only() {
    let srv = start("https", "").await;
    let (_, admin) = srv.make(json!({ "name": "A", "role": "admin" })).await;
    let login = format!("Authorization: Bearer {admin}\r\n");
    let from = "X-Forwarded-For: 203.0.113.5\r\n";
    let http = format!("{login}{from}X-Forwarded-Proto: http\r\n");
    let https = format!("{login}{from}X-Forwarded-Proto: https\r\n");
    let path = "/api/v1/server";

    // A proxy we trust says how its client came.
    let a = srv.send(srv.proxied, "GET", path, &https, "").await;
    assert_eq!(a.status, 200);
    // One we don't can't vouch for anybody, not even if it says HTTPS.
    for (to, headers) in [
        (srv.proxied, &http),
        (srv.proxied, &format!("{login}{from}")),
        (srv.addr, &https),
        (srv.addr, &http),
        (srv.addr, &format!("{login}Forwarded: for=203.0.113.5\r\n")),
        // One that doesn't say that it is one, but passes on the name its client asked for.
        (srv.addr, &format!("{login}Host: stream.example.com\r\n")),
        // One we know to be a proxy, without a word about its client.
        (srv.proxied, &login),
    ] {
        let a = srv.send(to, "GET", path, headers, "").await;
        assert_eq!((a.status, a.error().as_str()), (403, "https_required"));
    }
    // The metadata endpoints and the description go on over HTTP.
    let open = format!("{from}X-Forwarded-Proto: http\r\n");
    for path in ["/api/v1/mounts/live/history", "/api/v1/openapi.json"] {
        let a = srv.send(srv.proxied, "GET", path, &open, "").await;
        assert_eq!(a.status, 200);
    }

    let srv = start("http", "[api]\nrequire_tls = false\n").await;
    let (_, admin) = srv.make(json!({ "name": "A", "role": "admin" })).await;
    let http = format!("Authorization: Bearer {admin}\r\n{from}");
    let a = srv.send(srv.proxied, "GET", path, &http, "").await;
    assert_eq!(a.status, 200);
}

#[tokio::test]
async fn it_shows_the_server_its_mounts_and_who_is_on_air() {
    let srv = start("show", "").await;
    let (id, ana) = srv
        .make(json!({ "name": "Ana", "role": "source", "mounts": ["/live"], "priority": 70 }))
        .await;
    let (_, viewer) = srv.make(json!({ "name": "V", "role": "viewer" })).await;
    let get = async |path: &str| srv.ask("GET", path, &viewer, "").await.json();

    let m = get("/api/v1/mounts/live").await;
    assert_eq!((&m["on_air"], &m["playing"]), (&json!(false), &Value::Null));
    assert_eq!(
        (&m["since"], &m["fallback"]),
        (&Value::Null, &json!("/auto"))
    );
    srv.source("/auto", BASIC).await;
    assert_eq!(get("/api/v1/mounts/live").await["playing"], "/auto");
    let s = srv.local("GET", "/api/v1/mounts/live/source", "").await;
    assert_eq!((s.status, s.error().as_str()), (404, "no_source"));

    let login = format!("Basic {}", base64(&format!("ana:{ana}")));
    srv.source("/live", &login).await;
    let title = r#"{"artist":"A","title":"B"}"#;
    let set = srv
        .local("POST", "/api/v1/mounts/live/metadata", title)
        .await;
    // `local` sends no Content-Type.
    assert_eq!(set.status, 415);
    let headers = format!("Authorization: Bearer {ana}\r\nContent-Type: application/json\r\n");
    let path = "/api/v1/mounts/live/metadata";
    let set = srv.send(srv.ingest, "POST", path, &headers, title).await;
    assert_eq!(set.status, 200, "{}", set.body);

    let m = get("/api/v1/mounts/live").await;
    assert_eq!(m["playing"], "/live");
    assert_eq!(m["content_type"], "audio/mpeg");
    assert_eq!(m["bitrate_kbps"], 128);
    assert_eq!(m["metadata"]["stream_title"], "A - B");
    assert!(m["since"].is_string());
    let all = get("/api/v1/mounts").await;
    let paths: Vec<_> = all["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["mount"].as_str().unwrap())
        .collect();
    assert_eq!(paths, ["/auto", "/live", "/radio/source"]);
    assert_eq!(all["mounts"][1], m);
    // A mount whose name looks like an endpoint.
    let odd = get("/api/v1/mounts/radio/source/-").await;
    assert_eq!(odd["mount"], "/radio/source");

    let s = get("/api/v1/server").await;
    assert_eq!((&s["name"], &s["ready"]), (&json!("Test FM"), &json!(true)));
    assert_eq!((&s["mounts"], &s["mounts_on_air"]), (&json!(3), &json!(2)));

    let s = srv.local("GET", "/api/v1/mounts/live/source", "").await;
    let s = s.json();
    assert_eq!((&s["kind"], &s["token"]), (&json!("token"), &json!(id)));
    assert_eq!((&s["name"], &s["priority"]), (&json!("Ana"), &json!(70)));
    assert_eq!(s["address"], "127.0.0.1");
    let s = srv.local("GET", "/api/v1/mounts/auto/source", "").await;
    let s = s.json();
    assert_eq!((&s["kind"], &s["name"]), (&json!("password"), &Value::Null));

    let head = srv.ask("HEAD", "/api/v1/mounts/live", &viewer, "").await;
    assert_eq!((head.status, head.body.as_str()), (200, ""));
}

#[tokio::test]
async fn tokens_can_be_managed_over_the_network() {
    let srv = start("manage", "").await;
    let (_, admin) = srv.make(json!({ "name": "A", "role": "admin" })).await;
    let new = json!({ "name": "Ben", "role": "source", "mounts": ["/live"] }).to_string();
    let made = srv.ask("POST", "/api/v1/tokens", &admin, &new).await;
    assert_eq!(made.status, 201);
    let made = made.json();
    let path = format!("/api/v1/tokens/{}", made["id"].as_str().unwrap());
    let changed = srv.ask("PATCH", &path, &admin, r#"{"priority":9}"#).await;
    assert_eq!(changed.json()["priority"], 9);
    let list = srv.ask("GET", "/api/v1/tokens", &admin, "").await;
    assert_eq!(list.json()["tokens"].as_array().unwrap().len(), 2);
    assert!(!list.body.contains("cmxt_"));
    let login = format!(
        "Basic {}",
        base64(&format!("ben:{}", made["token"].as_str().unwrap()))
    );
    srv.source("/live", &login).await;
    let gone = srv.ask("DELETE", &path, &admin, "").await;
    assert_eq!(gone.json()["sources_ended"], json!(["/live"]));
    assert_eq!(srv.ask("DELETE", &path, &admin, "").await.status, 404);
    for body in ["", "[]", "{\"name\":\"x\"}"] {
        let a = srv.ask("POST", "/api/v1/tokens", &admin, body).await;
        assert_eq!(a.status, 400, "{body}");
    }
}

/// The body can take as long as the client likes; the token may be gone when it is there.
#[tokio::test]
async fn a_token_revoked_while_its_request_arrives_changes_nothing() {
    let srv = start("meanwhile", "").await;
    let (id, admin) = srv.make(json!({ "name": "A", "role": "admin" })).await;
    let (other, _) = srv
        .make(json!({ "name": "B", "role": "source" , "mounts": ["/live"]}))
        .await;
    srv.source("/live", BASIC).await;
    let mut waiting = Vec::new();
    for (request, body) in [
        (
            "POST /api/v1/tokens".to_owned(),
            r#"{"name":"Back door","role":"admin"}"#,
        ),
        (
            format!("PATCH /api/v1/tokens/{other}"),
            r#"{"priority":99}"#,
        ),
        (
            "POST /api/v1/mounts/live/metadata".to_owned(),
            r#"{"title":"Late"}"#,
        ),
    ] {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        let head = format!(
            "{request} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{{",
            body.len()
        );
        s.write_all(head.as_bytes()).await.unwrap();
        waiting.push((s, body));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let gone = srv
        .local("DELETE", &format!("/api/v1/tokens/{id}"), "")
        .await;
    assert_eq!(gone.status, 200);
    for (mut s, body) in waiting {
        s.write_all(&body.as_bytes()[1..]).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    }
    let left = srv.local("GET", "/api/v1/tokens", "").await.json();
    assert_eq!(left["tokens"].as_array().unwrap().len(), 1, "{left}");
    assert_eq!(left["tokens"][0]["priority"], 50);
}

#[tokio::test]
async fn unknown_paths_and_methods() {
    let srv = start("unknown", "").await;
    let (_, admin) = srv.make(json!({ "name": "A", "role": "admin" })).await;
    for path in ["/api/v1/nothing", "/api/v2/server", "/api/v1"] {
        let a = srv.ask("GET", path, &admin, "").await;
        assert_eq!((a.status, a.error().as_str()), (404, "not_found"));
    }
    let a = srv.ask("GET", "/api/v1/mounts/none", &admin, "").await;
    assert_eq!((a.status, a.error().as_str()), (404, "unknown_mount"));
    let a = srv.ask("PUT", "/api/v1/mounts/live", &admin, "").await;
    assert_eq!(a.status, 405);
    assert!(
        a.head.lines().any(|l| l == "Allow: GET, HEAD"),
        "{}",
        a.head
    );
    // Where only sources connect, there is only the metadata endpoint.
    let a = srv.send(srv.ingest, "GET", "/api/v1/server", "", "").await;
    assert_eq!((a.status, a.body.contains('{')), (404, false));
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

/// A listener on `/live`; `player` is its `User-Agent`.
async fn listen(srv: &Srv, to: SocketAddr, query: &str, headers: &str) -> TcpStream {
    let mut s = TcpStream::connect(to).await.unwrap();
    let request = format!("GET /live{query} HTTP/1.1\r\nHost: x\r\n{headers}\r\n");
    s.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "{srv}", srv = srv.addr);
    s
}

/// Reads until the end; `None`: it goes on after `limit`.
async fn ends_within(s: &mut TcpStream, limit: Duration) -> Option<Duration> {
    let began = std::time::Instant::now();
    let mut buf = vec![0; 65536];
    let end = async { while s.read(&mut buf).await.is_ok_and(|n| n > 0) {} };
    tokio::time::timeout(limit, end)
        .await
        .ok()
        .map(|()| began.elapsed())
}

const LISTENERS: &str = "/api/v1/mounts/live/listeners";

#[tokio::test]
async fn listeners_are_listed_and_disconnected() {
    let srv = start("listeners", "").await;
    srv.source("/live", BASIC).await;
    let tokens = srv.one_of_each().await;
    let operator = &tokens["operator-live"];
    let mut kept = listen(
        &srv,
        srv.addr,
        "?session=session-kept",
        "User-Agent: VLC/3\r\n",
    )
    .await;
    let from = "X-Forwarded-For: 203.0.113.5\r\nX-Forwarded-Proto: https\r\n";
    let mut gone = listen(&srv, srv.proxied, "?session=session-gone", from).await;
    let _anon = listen(&srv, srv.addr, "", "").await;

    let all = srv.ask("GET", LISTENERS, operator, "").await.json();
    assert_eq!((&all["total"], &all["next"]), (&json!(3), &Value::Null));
    let find = |id: &str| {
        let list = all["listeners"].as_array().unwrap();
        list.iter().find(|l| l["id"] == id).unwrap().clone()
    };
    let l = find("session-kept");
    assert_eq!(
        (&l["address"], &l["player"]),
        (&json!("127.0.0.1"), &json!("VLC/3"))
    );
    assert_eq!(l["https"], false);
    let l = find("session-gone");
    assert_eq!(
        (&l["address"], &l["https"]),
        (&json!("203.0.113.5"), &json!(true))
    );
    assert_eq!(l["player"], Value::Null);

    // One at a time.
    let (mut seen, mut query) = (Vec::new(), "?limit=1".to_owned());
    loop {
        let path = format!("{LISTENERS}{query}");
        let page = srv.ask("GET", &path, operator, "").await.json();
        seen.extend(page["listeners"].as_array().unwrap().iter().cloned());
        let Some(next) = page["next"].as_str() else {
            break;
        };
        query = format!("?limit=1&after={next}");
    }
    assert_eq!(json!(seen), all["listeners"]);
    for bad in ["limit=0", "limit=1001", "limit=x", "after=%00", "after=x"] {
        let path = format!("{LISTENERS}?{bad}");
        let a = srv.ask("GET", &path, operator, "").await;
        assert_eq!(
            (a.status, a.error().as_str()),
            (400, "invalid_field"),
            "{bad}"
        );
    }

    // Not for an operator of another mount.
    let path = "/api/v1/listeners/session-gone";
    let a = srv.ask("DELETE", path, &tokens["operator-auto"], "").await;
    assert_eq!((a.status, a.error().as_str()), (404, "unknown_listener"));
    let a = srv.ask("DELETE", path, operator, "").await;
    assert_eq!((a.status, &a.json()["disconnected"]), (200, &json!(1)));
    let took = ends_within(&mut gone, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(took < Duration::from_secs(1), "{took:?}");
    let a = srv.ask("DELETE", path, operator, "").await;
    assert_eq!(a.status, 404, "it has left");
    // The others play on, and the one that left may come back under its ID.
    let _back = listen(&srv, srv.addr, "?session=session-gone", "").await;
    assert_eq!(
        ends_within(&mut kept, Duration::from_millis(700)).await,
        None
    );
    srv.until("/api/v1/mounts/live", |m| m["listeners"] == 3)
        .await;
}

/// Its socket is full, so nothing it could be told would reach it.
#[tokio::test]
async fn a_listener_that_does_not_read_is_disconnected_too() {
    let srv = start("stuck", "").await;
    let mut src = TcpStream::connect(srv.ingest).await.unwrap();
    let head = format!(
        "SOURCE /live HTTP/1.0\r\nAuthorization: {BASIC}\r\nContent-Type: audio/mpeg\r\n\r\n"
    );
    src.write_all(head.as_bytes()).await.unwrap();
    let mut buf = [0; 512];
    assert!(src.read(&mut buf).await.unwrap() > 0);
    // Far faster than real time, so that a few hundred milliseconds fill every buffer.
    let mut frames = Vec::new();
    for _ in 0..100 {
        frames.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        frames.resize(frames.len() + 413, 0x55);
    }
    let feed = tokio::spawn(async move {
        while src.write_all(&frames).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    srv.until("/api/v1/mounts/live", |m| m["on_air"] == true)
        .await;
    let small = tokio::net::TcpSocket::new_v4().unwrap();
    small.set_recv_buffer_size(4096).unwrap();
    let mut stuck = small.connect(srv.addr).await.unwrap();
    let request = "GET /live?session=session-stuck HTTP/1.1\r\nHost: x\r\n\r\n";
    stuck.write_all(request.as_bytes()).await.unwrap();
    srv.until("/api/v1/mounts/live", |m| m["listeners"] == 1)
        .await;
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let began = std::time::Instant::now();
    let a = srv
        .local("DELETE", "/api/v1/listeners/session-stuck", "")
        .await;
    assert_eq!(a.status, 200, "{}", a.body);
    srv.until("/api/v1/mounts/live", |m| m["listeners"] == 0)
        .await;
    let took = began.elapsed();
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    feed.abort();
}

#[tokio::test]
async fn a_source_is_ended_and_its_listeners_move_on() {
    let srv = start("end-source", "").await;
    let tokens = srv.one_of_each().await;
    let operator = &tokens["operator-live"];
    let path = "/api/v1/mounts/live/source";
    let a = srv.ask("DELETE", path, operator, "").await;
    assert_eq!((a.status, a.error().as_str()), (404, "no_source"));
    srv.source("/auto", BASIC).await;
    srv.source("/live", BASIC).await;
    let mut listener = listen(&srv, srv.addr, "", "").await;
    let a = srv.ask("DELETE", path, operator, "").await;
    assert_eq!((a.status, &a.json()["ended"]), (200, &json!(true)));
    srv.until("/api/v1/mounts/live", |m| m["playing"] == "/auto")
        .await;
    assert_eq!(
        ends_within(&mut listener, Duration::from_millis(500)).await,
        None
    );
    // Listeners of a fallback are on the list of the mount they asked for, and can be ended.
    let _on_fallback = listen(&srv, srv.addr, "?session=session-late", "").await;
    let all = srv.ask("GET", LISTENERS, operator, "").await.json();
    assert_eq!(all["listeners"].as_array().unwrap().len(), 2);
    for l in all["listeners"].as_array().unwrap() {
        let path = format!("/api/v1/listeners/{}", l["id"].as_str().unwrap());
        assert_eq!(srv.ask("DELETE", &path, operator, "").await.status, 200);
    }
    srv.until("/api/v1/mounts/live", |m| m["listeners"] == 0)
        .await;
    // It may come back.
    srv.source("/live", BASIC).await;
}

#[tokio::test]
async fn a_relay_is_not_ended() {
    let origin = start("origin", "").await;
    origin.source("/live", BASIC).await;
    let more = format!(
        "[[mount]]\npath = \"/relay\"\n[mount.relay]\nurl = \"http://{}/live\"\n",
        origin.addr
    );
    let srv = start("relay", &more).await;
    let path = "/api/v1/mounts/relay/source";
    srv.until("/api/v1/mounts/relay", |m| m["on_air"] == true)
        .await;
    let s = srv.local("GET", path, "").await.json();
    assert_eq!(
        (&s["kind"], &s["priority"]),
        (&json!("relay"), &Value::Null)
    );
    let a = srv.local("DELETE", path, "").await;
    assert_eq!((a.status, a.error().as_str()), (409, "is_relay"));
}

#[tokio::test]
async fn a_reload_asks_before_it_disconnects_somebody() {
    let srv = start("reload", "").await;
    let (_, admin) = srv.make(json!({ "name": "A", "role": "admin" })).await;
    let path = "/api/v1/reload";
    // Nothing changed.
    let a = srv.ask("POST", path, &admin, "").await;
    assert_eq!(
        (a.status, a.json()),
        (200, json!({ "applied": true, "changes": [] }))
    );

    let new = srv.config.replace("Test FM", "New FM").replace(
        "[[mount]]\npath = \"/radio/source\"",
        "[[mount]]\npath = \"/other\"",
    );
    srv.write_config(&new);
    let name = async || srv.local("GET", "/api/v1/server", "").await.json()["name"].clone();
    let a = srv
        .ask("POST", path, &admin, r#"{"dry_run":true}"#)
        .await
        .json();
    assert_eq!(a["applied"], false);
    let settings = |a: &Value| -> Vec<String> {
        let list = a["changes"].as_array().unwrap();
        let text = |c: &Value| c["setting"].as_str().unwrap().to_owned();
        list.iter().map(text).collect()
    };
    let all = ["server.name", "mount /radio/source", "mount /other"];
    assert_eq!(settings(&a), all);
    assert_eq!(a["changes"][1]["drops"], true);
    assert_eq!(name().await, "Test FM");

    // Somebody is on the mount that goes.
    srv.source("/radio/source", BASIC).await;
    let a = srv.ask("POST", path, &admin, "").await;
    assert_eq!((a.status, a.error().as_str()), (409, "would_disconnect"));
    let detail = a.json()["changes"][1]["detail"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(detail.contains("a source"), "{detail}");
    assert_eq!(name().await, "Test FM");
    let a = srv
        .ask("POST", path, &admin, r#"{"allow_drops":true}"#)
        .await;
    assert_eq!(
        (a.status, settings(&a.json())),
        (200, all.map(str::to_owned).to_vec())
    );
    assert_eq!(name().await, "New FM");
    let gone = srv.local("GET", "/api/v1/mounts/radio/source/-", "").await;
    assert_eq!(gone.status, 404);

    srv.write_config("[server\n");
    let a = srv.ask("POST", path, &admin, "").await;
    assert_eq!((a.status, a.error().as_str()), (400, "invalid_config"));
    for bad in [r#"{"config":"/etc/passwd"}"#, "[1]"] {
        let a = srv.ask("POST", path, &admin, bad).await;
        assert_eq!((a.status, a.error().as_str()), (400, "invalid_json"));
    }
    assert_eq!(name().await, "New FM");
}

#[tokio::test]
async fn a_backup_has_every_token_and_only_the_control_socket_gives_one() {
    let srv = start("backup", "").await;
    let (id, admin) = srv.make(json!({ "name": "A", "role": "admin" })).await;
    let a = srv.ask("GET", "/state", &admin, "").await;
    assert_eq!(a.status, 404);
    let mut s = UnixStream::connect(srv.dir.join("control.sock"))
        .await
        .unwrap();
    s.write_all(b"GET /state HTTP/1.1\r\n\r\n").await.unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).await.unwrap();
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let copy = srv.dir.join("copy");
    std::fs::create_dir(&copy).unwrap();
    let file = copy.join("state.redb");
    std::fs::write(&file, &answer[end + 4..]).unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
    let tokens = cmx_auth::Tokens::load(cmx_auth::Store::open(&copy).unwrap()).unwrap();
    let t = tokens
        .identify(admin.as_bytes(), cmx_auth::unix_now())
        .unwrap();
    assert_eq!(t.id, id);
}

/// A client may use one ID on two mounts. Whoever runs one of them sees and ends only that one.
#[tokio::test]
async fn an_id_on_two_mounts_is_ended_only_where_it_is_allowed() {
    let srv = start("two-mounts", "").await;
    let tokens = srv.one_of_each().await;
    let (live, auto) = (&tokens["operator-live"], &tokens["operator-auto"]);
    srv.source("/live", BASIC).await;
    srv.source("/auto", BASIC).await;
    let connect = async |mount: &str| {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        let request = format!("GET {mount}?session=session-both HTTP/1.1\r\nHost: x\r\n\r\n");
        s.write_all(request.as_bytes()).await.unwrap();
        let mut some = [0; 64];
        assert!(s.read(&mut some).await.unwrap() > 0);
        s
    };
    let mut on_live = connect("/live").await;
    let mut on_auto = connect("/auto").await;
    let auto_list = "/api/v1/mounts/auto/listeners";
    for (path, token) in [(LISTENERS, live), (auto_list, auto)] {
        let list = srv.ask("GET", path, token, "").await.json();
        assert_eq!(list["listeners"].as_array().unwrap().len(), 1, "{path}");
    }
    let path = "/api/v1/listeners/session-both";
    let a = srv.ask("DELETE", path, live, "").await;
    assert_eq!((a.status, &a.json()["mounts"]), (200, &json!(["/live"])));
    let left = ends_within(&mut on_live, Duration::from_secs(3)).await;
    assert!(left.is_some());
    let stays = ends_within(&mut on_auto, Duration::from_secs(1)).await;
    assert_eq!(stays, None);
    assert_eq!(srv.ask("DELETE", path, live, "").await.status, 404);
    let list = srv.ask("GET", auto_list, auto, "").await.json();
    assert_eq!(list["listeners"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn listeners_are_moved_to_another_mount() {
    let srv = start("move", "").await;
    srv.source("/live", BASIC).await;
    srv.source("/auto", BASIC).await;
    let tokens = srv.one_of_each().await;
    let _a = listen(&srv, srv.addr, "", "").await;
    let ask = async |token: &str, body: &str| {
        srv.ask(
            "PATCH",
            "/api/v1/mounts/live/listeners",
            &tokens[token],
            body,
        )
        .await
    };
    for (body, status, code) in [
        ("", 400, "invalid_json"),
        ("{}", 400, "invalid_json"),
        (r#"{"mount":"/live"}"#, 400, "invalid_field"),
        (r#"{"mount":"/none"}"#, 404, "unknown_mount"),
        (r#"{"mount":"/radio/source"}"#, 409, "not_on_air"),
    ] {
        let a = ask("admin", body).await;
        assert_eq!((a.status, &*a.error()), (status, code), "{body}");
    }
    // Only between mounts that are both the token's.
    let a = ask("operator-auto", r#"{"mount":"/auto"}"#).await;
    assert_eq!((a.status, &*a.error()), (404, "unknown_mount"));
    let a = ask("admin", r#"{"mount":"/auto"}"#).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(
        a.json(),
        json!({"mount":"/live","to":"/auto","moved":1,"stayed":0})
    );
    let there = srv
        .ask("GET", "/api/v1/mounts/auto/listeners", &tokens["admin"], "")
        .await;
    assert_eq!(there.json()["total"], 1);
}
