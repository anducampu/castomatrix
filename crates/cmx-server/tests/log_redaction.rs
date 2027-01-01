//! Credentials never reach the log (spec "Security model"): every log line at TRACE
//! level, from right and wrong logins on every endpoint and from error paths, is searched for
//! the secrets in raw, Basic (base64) and URL-encoded form.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cmx_auth::listener::PrivateKey;
use cmx_auth::{NewToken, Role, Store, Tokens};
use cmx_core::config::listener_tokens::Algorithm;
use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const SOURCE_PW: &str = "src-secret-4711";
const ADMIN_PW: &str = "adm-secret-4712";
const META_PW: &str = "meta-secret-4713";
/// What a private mount's backend is shown.
const CALLBACK_SECRET: &str = "cb-secret-4719";
/// Wrong guesses are secrets too: they may be a real password for something else.
const WRONG_PW: &str = "wrong-secret-4714";
/// Query values shaped like v0.2 listener tokens and signatures.
const TOKEN: &str = "tok-secret-4715";
const KEY: &str = "key-secret-4716";
const SIG: &str = "sig-secret-4717";
/// Needs percent-encoding in a query.
const ODD: &str = "odd/sec+ret=4718";
const ODD_ENCODED: &str = "odd%2Fsec%2Bret%3D4718";

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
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

fn basic(user: &str, pw: &str) -> String {
    format!("Basic {}", base64(format!("{user}:{pw}").as_bytes()))
}

/// Sends `request`, reads whatever comes back within a short time, then closes.
async fn send(addr: SocketAddr, request: &[u8]) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(request).await;
    let mut buf = vec![0u8; 64 * 1024];
    let _ = tokio::time::timeout(Duration::from_millis(150), async {
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn credentials_never_reach_the_log() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .init();

    // Relays: one that is refused, one that is sent on.
    let mut relays = String::new();
    for answer in [
        "HTTP/1.1 401 No\r\n\r\n".to_owned(),
        format!("HTTP/1.1 302 Found\r\nLocation: /x?token={TOKEN}\r\n\r\n"),
    ] {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        relays += &format!(
            "[[mount]]\npath = \"/relay{port}\"\n[mount.relay]\nurl = \"http://127.0.0.1:{port}/a?key={KEY}\"\n\
             username = \"source\"\npassword_env = \"PW\"\n"
        );
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(answer.as_bytes()).await;
            }
        });
    }
    // A mount's backend: lets one in, refuses one, and can't be understood once.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    relays += &format!(
        "[[mount]]\npath = \"/cb\"\naccess = \"private\"\nauth = [\"callback\"]\n\
         [mount.callback]\nurl = \"http://127.0.0.1:{port}/a?key={KEY}\"\nsecret_env = \"CALLBACK\"\n"
    );
    // One for Icecast that lets everybody in, and never takes it that they left.
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l2.local_addr().unwrap().port();
    relays += &format!(
        "[[mount]]\npath = \"/ice\"\naccess = \"private\"\nauth = [\"callback\"]\n\
         [mount.callback]\nformat = \"icecast\"\nurl = \"http://127.0.0.1:{port}/a?key={KEY}\"\nremove_url = \"http://127.0.0.1:{port}/b?key={KEY}\"\n"
    );
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l2.accept().await {
            let mut b = vec![0u8; 8192];
            let n = s.read(&mut b).await.unwrap_or(0);
            let status = if b[..n].starts_with(b"POST /a") {
                200
            } else {
                500
            };
            let answer =
                format!("HTTP/1.1 {status} x\r\nicecast-auth-user: 1\r\nContent-Length: 0\r\n\r\n");
            let _ = s.write_all(answer.as_bytes()).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut b = vec![0u8; 8192];
            let n = s.read(&mut b).await.unwrap_or(0);
            let question = String::from_utf8_lossy(&b[..n]).into_owned();
            assert!(question.contains(CALLBACK_SECRET));
            let answer = if question.contains("bearer") {
                format!("no JSON, but {TOKEN}")
            } else {
                format!("{{\"allow\":{},\"sub\":\"u7\"}}", question.contains(SIG))
            };
            let answer = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{answer}",
                answer.len()
            );
            let _ = s.write_all(answer.as_bytes()).await;
        }
    });
    // Access tokens: one that works, one that is not allowed here, one that doesn't exist.
    let state = std::env::temp_dir().join(format!("cmx-redaction-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    let mut access = Vec::new();
    {
        let tokens = Tokens::load(Store::open(&state).unwrap()).unwrap();
        for (role, mounts) in [
            (Role::Source, vec!["/live".to_owned()]),
            (Role::Viewer, vec![]),
        ] {
            let new = NewToken {
                name: "DJ".into(),
                role,
                mounts,
                expires: None,
                priority: None,
            };
            let (_, secret) = tokens.create(new, 1).unwrap();
            access.push(secret.reveal().to_owned());
        }
    }
    let site = {
        let tokens = Tokens::load(Store::open(&state).unwrap()).unwrap();
        let new = NewToken {
            name: "Site".into(),
            role: Role::Keys,
            mounts: vec!["/k".to_owned()],
            expires: None,
            priority: None,
        };
        tokens.create(new, 1).unwrap().1.reveal().to_owned()
    };
    access.push(format!("cmxt_00000000_{}", "7".repeat(32)));
    // Listen keys: one that works, one for another mount, one that is too old, and no such key.
    let mut listen = vec![format!("cmxk_00000000_{}", "8".repeat(32))];
    {
        let keys = Tokens::load(Store::open(&state).unwrap()).unwrap();
        for (mount, expires) in [("/k", None), ("/b", None), ("/k", Some(5))] {
            let new = cmx_auth::NewListenKey {
                max_streams: None,
                name: "Radio".into(),
                sub: Some("u9".into()),
                mounts: vec![mount.into()],
                expires,
            };
            let (_, secret) = keys.create_key(None, new, 1).unwrap();
            listen.push(secret.reveal().to_owned());
        }
    }
    // Listener tokens: one that works, an old one, and a forged one.
    let platform = PrivateKey::generate(Algorithm::EdDsa).unwrap();
    let now = cmx_auth::unix_now();
    let sign = |pair: &PrivateKey, exp: u64| {
        let claims = serde_json::json!({"aud": "a", "exp": exp, "sub": "u123", "mounts": "/p"});
        pair.sign("k1", &claims).unwrap()
    };
    let forger = PrivateKey::generate(Algorithm::EdDsa).unwrap();
    let signed = [
        sign(&platform, now + 600),
        sign(&platform, now - 600),
        sign(&forger, now + 600),
    ];
    let listener_tokens = format!(
        "[[mount]]\npath = \"/p\"\naccess = \"private\"\nauth = [\"token\"]\n[listener_tokens]\naudience = \"a\"\n[[listener_tokens.key]]\nid = \"k1\"\nalgorithm = \"EdDSA\"\npublic_key = \"{}\"\n",
        platform.public()
    ) + "[[mount]]\npath = \"/k\"\naccess = \"private\"\nauth = [\"key\"]\nrequire_tls = false\n";
    let cfg = Config::parse(
        &(format!("[server]\nstate_dir = {state:?}\n")
            + r#"
admin_password_env = "ADMIN"
[limits]
auth_max_failures = 9
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "api", "sources", "admin"]
[[mount]]
path = "/live"
source_password_env = "PW"
metadata_password_env = "META"
"# + &relays + &listener_tokens),
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| match v {
        "PW" => Some(SOURCE_PW.into()),
        "ADMIN" => Some(ADMIN_PW.into()),
        "CALLBACK" => Some(CALLBACK_SECRET.into()),
        // A hash is not for the log either.
        "META" => Some(cmx_core::password::hash(META_PW).unwrap()),
        _ => None,
    })
    .await
    .unwrap()
    .audit_counts_every(Duration::from_millis(100), Duration::from_millis(100));
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let (_stop, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));

    // A live source, so the requests below reach their handlers' success paths.
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(
        format!(
            "PUT /live HTTP/1.1\r\nAuthorization: {}\r\n\r\n",
            basic("source", SOURCE_PW)
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut ok = [0u8; 19];
    src.read_exact(&mut ok).await.unwrap();
    let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
    frame.resize(417, 0x55);
    for _ in 0..20 {
        src.write_all(&frame).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let json = r#"{"title": "Logged title"}"#;
    let post = |auth: String| {
        format!(
            "POST /api/v1/mounts/live/metadata HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
            json.len()
        )
    };
    let get =
        |target: &str, extra: &str| format!("GET {target} HTTP/1.1\r\nHost: x\r\n{extra}\r\n");
    let updinfo = "/admin/metadata?mode=updinfo&mount=/live&song=Logged";
    let mut requests: Vec<String> = vec![
        // updinfo: pass= in the query, right and wrong, plain and percent-encoded; Basic.
        get(&format!("{updinfo}&pass={SOURCE_PW}"), ""),
        get(&format!("{updinfo}&pass={ODD_ENCODED}"), ""),
        get(
            updinfo,
            &format!("Authorization: {}\r\n", basic("admin", ADMIN_PW)),
        ),
        get(
            updinfo,
            &format!("Authorization: {}\r\n", basic("source", SOURCE_PW)),
        ),
        // The metadata API, Bearer and Basic.
        post(format!("Bearer {META_PW}")),
        post(basic("playout", META_PW)),
        // Listener-facing URLs carrying token-like query values, and a cookie.
        get(
            &format!("/live?token={TOKEN}&key={KEY}&sig={SIG}"),
            &format!("Cookie: session={TOKEN}\r\n"),
        ),
        get(
            &format!("/live/metadata.json?token={TOKEN}&signature={SIG}"),
            "",
        ),
        get(
            &format!("/live/metadata?token={TOKEN}&key={KEY}"),
            &format!("Proxy-Authorization: Bearer {TOKEN}\r\n"),
        ),
        get(&format!("/status-json.xsl?key={KEY}"), ""),
        // Error paths: unsafe path, unknown path, wrong method, oversized head, garbage.
        get(&format!("/../etc/passwd?pass={SOURCE_PW}"), ""),
        get(
            &format!("/nope?token={TOKEN}&secret={KEY}"),
            &format!("Authorization: Bearer {TOKEN}\r\n"),
        ),
        format!(
            "DELETE /live?key={KEY} HTTP/1.1\r\nAuthorization: {}\r\n\r\n",
            basic("source", SOURCE_PW)
        ),
        format!(
            "GET /live?token={TOKEN} HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\nX-Pad: {}\r\n\r\n",
            "p".repeat(20_000)
        ),
        format!("NOT-HTTP {SOURCE_PW}\r\n\r\n"),
        // Wrong credentials everywhere, until the address is locked out; then the right ones.
        format!(
            "PUT /live HTTP/1.1\r\nAuthorization: {}\r\n\r\n",
            basic("source", WRONG_PW)
        ),
        format!(
            "SOURCE /live HTTP/1.0\r\nAuthorization: {}\r\n\r\n",
            basic("source", WRONG_PW)
        ),
        // Typed into the wrong field.
        format!(
            "PUT /live HTTP/1.1\r\nAuthorization: {}\r\n\r\n",
            basic(SOURCE_PW, SOURCE_PW)
        ),
        get(&format!("{updinfo}&pass={WRONG_PW}"), ""),
        post(format!("Bearer {WRONG_PW}")),
        post(format!("Bearer {META_PW}")),
        get(&format!("{updinfo}&pass={SOURCE_PW}"), ""),
    ];
    for login in [
        basic("source", SIG),
        basic("source", WRONG_PW),
        format!("Bearer {TOKEN}"),
    ] {
        requests.push(format!(
            "GET /cb/metadata.json?ticket={KEY} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {login}\r\n\r\n"
        ));
        requests.push(format!(
            "GET /ice/metadata.json?ticket={KEY} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {login}\r\n\r\n"
        ));
    }
    for token in &signed {
        for path in ["/p", "/p/metadata", "/p/metadata.json"] {
            let local = "Host: localhost\r\n";
            requests.push(format!("GET {path}?token={token} HTTP/1.1\r\n{local}\r\n"));
            requests.push(format!(
                "GET {path} HTTP/1.1\r\n{local}Authorization: Bearer {token}\r\n\r\n"
            ));
        }
        for (method, path, name) in [
            ("POST", "/auth/session", "Authorization: Bearer "),
            ("GET", "/p", "Cookie: __Host-cmx_listener="),
        ] {
            requests.push(format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{name}{token}\r\n\r\n"
            ));
        }
        // Not taken here, and over plain HTTP.
        requests.push(get(&format!("/live/metadata.json?token={token}"), ""));
        requests.push(get(&format!("/p?token={token}"), ""));
    }
    // One more, made, shown and renewed through the API.
    let body = r#"{"name":"Car","sub":"u9","mounts":["/k"]}"#;
    let ask = async |method: &str, path: &str, body: &str| {
        let length = body.len();
        let request = format!(
            "{method} /api/v1/listen-keys{path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {site}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
        );
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 20"), "{answer}");
        serde_json::from_str::<serde_json::Value>(answer.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    let made = ask("POST", "", body).await;
    let id = made["id"].as_str().unwrap();
    ask("GET", "", "").await;
    ask("PATCH", &format!("/{id}"), r#"{"expires_in":60}"#).await;
    listen.push(made["key"].as_str().unwrap().to_owned());
    let mut by_key = tokio::task::JoinSet::new();
    for key in &listen {
        // From this machine, and over plain HTTP from elsewhere.
        for host in ["localhost", "x"] {
            for path in ["/k", "/k/metadata", "/k/metadata.json", "/live", "/p"] {
                let login = basic("radio", key);
                for (query, more) in [
                    (format!("?key={key}"), String::new()),
                    (String::new(), format!("Authorization: Bearer {key}\r\n")),
                    (String::new(), format!("Authorization: {login}\r\n")),
                ] {
                    let r = format!("GET {path}{query} HTTP/1.1\r\nHost: {host}\r\n{more}\r\n");
                    by_key.spawn(async move { send(addr, r.as_bytes()).await });
                }
            }
        }
    }
    by_key.join_all().await;
    // Before the lockout.
    for token in &access {
        requests.insert(0, get(&format!("{updinfo}&pass={token}"), ""));
        requests.insert(0, post(format!("Bearer {token}")));
        requests.insert(
            0,
            format!(
                "PUT /live HTTP/1.1\r\nAuthorization: {}\r\n\r\n",
                basic("source", token)
            ),
        );
    }
    requests.push(format!(
        "PUT /live HTTP/1.1\r\nAuthorization: {}\r\n\r\n",
        basic("source", SOURCE_PW)
    ));
    for r in &requests {
        send(addr, r.as_bytes()).await;
    }
    drop(src);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let logged = || String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    // After its third attempt.
    for _ in 0..150 {
        if logged().contains("could not be told") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut log = logged();
    // The audit log is searched with it. It is written behind the requests, on a busy disk later than
    // the log.
    let expected = [
        "source_connected",
        "source_disconnected",
        "wrong_password",
        "unknown_token",
        "not_allowed",
        "locked_out",
        "token_used",
        "wrong_signature",
        "expired_token",
        "unknown_listen_key",
        "expired_listen_key",
        "listen_key_created",
        "listen_key_changed",
    ];
    let read = || {
        let files = std::fs::read_dir(state.join("audit")).unwrap();
        files
            .map(|f| std::fs::read_to_string(f.unwrap().path()).unwrap())
            .collect::<String>()
    };
    let mut audited = read();
    for _ in 0..150 {
        if expected.iter().all(|e| audited.contains(e)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        audited = read();
    }
    for expected in expected {
        assert!(
            audited.contains(expected),
            "{expected:?} not in:\n{audited}"
        );
    }
    log += &audited;
    // The run did what it should: things were logged, including refusals and the lockout.
    for expected in [
        "source connected",
        "metadata updated",
        "bad credentials",
        "locked out",
        "token refused",
        "listener came with a token",
        "listener refused: token",
        "listener came with a listen key",
        "listener refused: listen key",
        "listen key created",
        "listener let in by the callback",
        "listener refused by the callback",
        "no answer about a listener from the callback",
        "the callback could not be told that a listener left",
        "listener's cookie is not good",
        "the server answered 401",
        "relay redirected",
        "the server redirects too many times",
    ] {
        assert!(log.contains(expected), "{expected:?} not logged:\n{log}");
    }
    let mut forms = Vec::new();
    for secret in [
        SOURCE_PW,
        CALLBACK_SECRET,
        ADMIN_PW,
        META_PW,
        WRONG_PW,
        TOKEN,
        KEY,
        SIG,
        ODD,
        ODD_ENCODED,
    ] {
        forms.push(secret.to_owned());
        for user in ["source", "admin", "playout"] {
            forms.push(base64(format!("{user}:{secret}").as_bytes()));
        }
    }
    for token in access.iter().chain([&site]) {
        // The part after the ID, in any form.
        let hidden = token.rsplit('_').next().unwrap();
        forms.push(hidden.to_owned());
        for user in ["source", "admin", "playout"] {
            forms.push(base64(format!("{user}:{token}").as_bytes()));
        }
    }
    for key in &listen {
        forms.push(key.rsplit('_').next().unwrap().to_owned());
        forms.push(base64(format!("radio:{key}").as_bytes()));
    }
    for token in &signed {
        // Header, claims and signature.
        forms.extend(token.split('.').map(str::to_owned));
    }
    let _ = std::fs::remove_dir_all(&state);
    for f in &forms {
        assert!(!log.contains(f.as_str()), "{f:?} in the log:\n{log}");
    }
    assert!(!log.contains("$argon2id$"), "{log}");
    assert!(
        !log.to_ascii_lowercase().contains("authorization: "),
        "{log}"
    );
}
