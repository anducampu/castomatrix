//! `[tls.acme]` against Pebble, Let's Encrypt's test server: certificates issued by both checks,
//! renewed under a playing listener, kept over a restart; a check that fails, an authority that is
//! down. Skipped without `CMX_PEBBLE` (`scripts/install-pebble.sh`), unless `CMX_REQUIRE_PEBBLE` is
//! set.
//!
//! The third check, by DNS records, with a real name server, BIND: changed directly, and through a
//! small copy of Cloudflare's API. These also need `CMX_NAMED` (`scripts/install-bind.sh`).

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use cmx_core::config::Config;
use cmx_dns::{Algorithm, Data, Message, Name, RecordType, Update};
use cmx_server::tls::crypto_provider;
use cmx_server::{ReloadRequest, Server};
use common::free_port;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
const WAIT: Duration = Duration::from_secs(40);
/// The first retry after ten of these, a renewal after 120 at the earliest.
const CHECK: Duration = Duration::from_millis(20);

/// For BIND, in base64: `secret-for-tests`.
const KEY: &str = "c2VjcmV0LWZvci10ZXN0cw==";
const TOKEN: &str = "cloudflare-token-for-tests";

struct Pebble {
    dir: PathBuf,
    api: u16,
    management: u16,
    /// Where it looks for the answers.
    http: u16,
    tls: u16,
    server: Child,
    dns: Child,
}

impl Drop for Pebble {
    fn drop(&mut self) {
        for child in [&mut self.server, &mut self.dns] {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Pebble {
    /// Its certificates are valid for `life` seconds. `None`: not installed.
    async fn start(test: &str, life: u64) -> Option<Self> {
        Self::start_with(test, life, None, 50).await
    }

    /// `own_dns`: the port of a name server that it asks instead of its own. `reuse`: how often, in
    /// percent, a name that was proved before needn't be again.
    async fn start_with(test: &str, life: u64, own_dns: Option<u16>, reuse: u8) -> Option<Self> {
        let Some(bin) = std::env::var_os("CMX_PEBBLE").map(PathBuf::from) else {
            assert!(
                std::env::var_os("CMX_REQUIRE_PEBBLE").is_none(),
                "CMX_REQUIRE_PEBBLE is set but CMX_PEBBLE is not"
            );
            eprintln!("skipped: CMX_PEBBLE is not set");
            return None;
        };
        let dir = std::env::temp_dir().join(format!("cmx-acme-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let names = ["localhost".to_owned(), "127.0.0.1".to_owned()];
        let own = rcgen::generate_simple_self_signed(names).unwrap();
        std::fs::write(dir.join("api.pem"), own.cert.pem()).unwrap();
        std::fs::write(dir.join("api.key"), own.signing_key.serialize_pem()).unwrap();
        let [api, management, http, tls, dns, dns_api] = std::array::from_fn(|_| free_port());
        let config = serde_json::json!({"pebble": {
            "listenAddress": format!("127.0.0.1:{api}"),
            "managementListenAddress": format!("127.0.0.1:{management}"),
            "certificate": dir.join("api.pem"),
            "privateKey": dir.join("api.key"),
            "httpPort": http,
            "tlsPort": tls,
            "ocspResponderURL": "",
            "externalAccountBindingRequired": false,
            "retryAfter": {"authz": 1, "order": 1},
            "keyAlgorithm": "ecdsa",
            "profiles": {"default": {"description": "", "validityPeriod": life}},
        }});
        std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
        let resolver = Command::new(bin.join("pebble-challtestsrv"))
            .args([
                "-http01=",
                "-https01=",
                "-tlsalpn01=",
                "-doh=",
                "-defaultIPv6=",
            ])
            .arg("-defaultIPv4=127.0.0.1")
            .arg(format!("-dnsserver=127.0.0.1:{dns}"))
            .arg(format!("-management=127.0.0.1:{dns_api}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let out = std::fs::File::create(dir.join("pebble.log")).unwrap();
        let server = Command::new(bin.join("pebble"))
            .arg("-config")
            .arg(dir.join("config.json"))
            .arg(format!("-dnsserver=127.0.0.1:{}", own_dns.unwrap_or(dns)))
            .env("PEBBLE_VA_NOSLEEP", "1")
            // It refuses some requests on purpose, in percent. The library tries three times: with the usual
            // 5% an order fails every now and then, and is only got with the next one.
            .env("PEBBLE_WFE_NONCEREJECT", "1")
            .env("PEBBLE_AUTHZREUSE", reuse.to_string())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap();
        let pebble = Self {
            dir,
            api,
            management,
            http,
            tls,
            server,
            dns: resolver,
        };
        let start = Instant::now();
        while TcpStream::connect(("127.0.0.1", api)).await.is_err()
            || TcpStream::connect(("127.0.0.1", management)).await.is_err()
        {
            assert!(start.elapsed() < WAIT, "{}", pebble.log());
            sleep(Duration::from_millis(20)).await;
        }
        Some(pebble)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("pebble.log")).unwrap()
    }

    /// A client that trusts what this authority issues.
    async fn client(&self) -> Arc<ClientConfig> {
        let own = CertificateDer::from_pem_file(self.dir.join("api.pem")).unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], self.management));
        let mut s = connect(address, &trusting(own), "localhost").await.unwrap();
        let request = "GET /roots/0 HTTP/1.0\r\n\r\n";
        s.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.unwrap();
        trusting(CertificateDer::from_pem_slice(&answer).unwrap())
    }

    /// The config block, with its files in the test's directory.
    fn acme(&self, domains: &str, challenge: &str) -> String {
        format!(
            "[tls.acme]\ndomains = [{domains}]\naccept_terms = true\ncontact = \"radio@example.com\"\n\
             challenge = \"{challenge}\"\ndirectory = \"https://localhost:{}/dir\"\n\
             storage = {:?}\nca_file = {:?}\n",
            self.api,
            self.dir.join("state/acme"),
            self.dir.join("api.pem"),
        )
    }
}

fn trusting(root: CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(root).unwrap();
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

async fn connect(
    to: SocketAddr,
    client: &Arc<ClientConfig>,
    name: &str,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(to).await.unwrap();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    timeout(
        WAIT,
        TlsConnector::from(Arc::clone(client)).connect(name, tcp),
    )
    .await
    .expect("handshake hangs")
}

struct Srv {
    task: JoinHandle<()>,
    stop: oneshot::Sender<()>,
    reload: mpsc::Sender<ReloadRequest>,
}

impl Srv {
    async fn start(config: &str) -> Self {
        Self::start_dns(config, 53, "http://127.0.0.1:1").await
    }

    async fn start_dns(config: &str, port: u16, cloudflare: &str) -> Self {
        let server = Server::bind_with_env(Config::parse(config).unwrap(), |v| match v {
            "PW" => Some("a-long-source-password".into()),
            "KEY" => Some(format!("{KEY}\n")),
            "TOKEN" => Some(TOKEN.into()),
            "WRONG" => Some("d3Jvbmctc2VjcmV0".into()),
            _ => None,
        })
        .await
        .unwrap()
        .check_certificates_every(CHECK)
        .dns_elsewhere(port, cloudflare);
        let (stop, stopped) = oneshot::channel::<()>();
        let (reload, reloads) = mpsc::channel(1);
        let shutdown = async move {
            let _ = stopped.await;
        };
        Self {
            task: tokio::spawn(server.run_with_reload(shutdown, reloads)),
            stop,
            reload,
        }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
    }
}

/// Sends `request` and reads the response head.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, request: &str) -> String {
    s.write_all(request.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(WAIT, s.read_u8()).await.unwrap().unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// `(issued, failed)` from `/metrics`.
async fn orders(port: u16) -> (u64, u64) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    ask(&mut s, "GET /metrics HTTP/1.1\r\n\r\n").await;
    let mut text = String::new();
    s.read_to_string(&mut text).await.unwrap();
    let n = |result: &str| {
        let line = format!("castomatrix_tls_acme_orders_total{{result=\"{result}\"}} ");
        let found = text.lines().find_map(|l| l.strip_prefix(line.as_str()));
        found.unwrap().parse().unwrap()
    };
    (n("issued"), n("failed"))
}

/// Waits until one is counted. It is in use as soon as its files are there, which can be before.
async fn one_issued(metrics: u16) {
    let start = Instant::now();
    while orders(metrics).await.0 == 0 {
        assert!(start.elapsed() < WAIT, "not counted");
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(orders(metrics).await.0, 1);
}

/// The certificate a new client gets for `name`, once there is one it trusts.
async fn certificate(to: u16, client: &Arc<ClientConfig>, name: &str) -> CertificateDer<'static> {
    let start = Instant::now();
    loop {
        let to = SocketAddr::from(([127, 0, 0, 1], to));
        match connect(to, client, name).await {
            Ok(s) => return s.get_ref().1.peer_certificates().unwrap()[0].clone(),
            Err(e) => assert!(start.elapsed() < WAIT, "no certificate for {name}: {e}"),
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// Listeners on Pebble's ports: plain HTTP for other names only, and HTTPS.
fn listeners(p: &Pebble, metrics: u16) -> String {
    format!(
        r#"
[[listen]]
address = "127.0.0.1:{}"
roles = ["sources"]
hostnames = ["elsewhere.test"]
[[listen]]
address = "127.0.0.1:{}"
tls = "auto"
[[listen]]
address = "127.0.0.1:{metrics}"
roles = ["metrics"]
[[mount]]
path = "/live"
source_password_env = "PW"
"#,
        p.http, p.tls
    )
}

#[tokio::test]
async fn issued_renewed_kept_and_used_while_the_authority_is_down() {
    // Pebble advises renewal after two thirds of the life; the last tenth is our limit.
    let Some(mut pebble) = Pebble::start("http", 18).await else {
        return;
    };
    let metrics = free_port();
    let acme = pebble.acme("\"a.radio.test\", \"b.radio.test\"", "http-01");
    let state = pebble.dir.join("audited");
    std::fs::create_dir(&state).unwrap();
    let server = format!("[server]\nstate_dir = {state:?}\n");
    let config = server + &acme + &listeners(&pebble, metrics);
    let srv = Srv::start(&config).await;
    let client = pebble.client().await;
    // One certificate for both names, by a listener that answers other host names only.
    let first = certificate(pebble.tls, &client, "a.radio.test").await;
    assert_eq!(
        certificate(pebble.tls, &client, "b.radio.test").await,
        first
    );
    one_issued(metrics).await;

    // A restart keeps it.
    srv.stop().await;
    let srv = Srv::start(&config).await;
    assert_eq!(
        certificate(pebble.tls, &client, "a.radio.test").await,
        first
    );
    assert_eq!(orders(metrics).await, (0, 0));

    // Renewed while a listener plays.
    let mut source = TcpStream::connect(("127.0.0.1", pebble.tls)).await.unwrap();
    let put = format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n");
    assert!(ask(&mut source, &put).await.contains(" 200 "));
    let playing = tokio::spawn(async move {
        let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
        frame.resize(417, 1);
        while source.write_all(&frame).await.is_ok() {
            sleep(Duration::from_millis(20)).await;
        }
    });
    sleep(Duration::from_millis(500)).await;
    let to = SocketAddr::from(([127, 0, 0, 1], pebble.tls));
    let mut listener = connect(to, &client, "a.radio.test").await.unwrap();
    let head = ask(&mut listener, "GET /live HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let start = Instant::now();
    let mut audio = [0; 417];
    let second = loop {
        timeout(WAIT, listener.read_exact(&mut audio))
            .await
            .unwrap()
            .expect("the listener was dropped");
        let now = certificate(pebble.tls, &client, "a.radio.test").await;
        if now != first {
            break now;
        }
        assert!(start.elapsed() < WAIT, "not renewed\n{}", pebble.log());
    };
    timeout(WAIT, listener.read_exact(&mut audio))
        .await
        .unwrap()
        .unwrap();
    one_issued(metrics).await;
    assert_eq!(orders(metrics).await, (1, 0));

    // Nothing is left behind but the two files, for this user only.
    let folder = pebble
        .dir
        .join(format!("state/acme/localhost-{}-dir", pebble.api));
    let mut files: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|f| {
            use std::os::unix::fs::PermissionsExt;
            let f = f.unwrap();
            let mode = f.metadata().unwrap().permissions().mode() & 0o777;
            (f.file_name().into_string().unwrap(), mode)
        })
        .collect();
    files.sort();
    let expected = [("account.json", 0o600), ("certificate.pem", 0o600)];
    assert_eq!(files, expected.map(|(f, m)| (f.to_owned(), m)));

    // The authority goes away: the certificate in use stays, and renewing is tried again.
    pebble.server.kill().unwrap();
    let start = Instant::now();
    while orders(metrics).await.1 < 2 {
        assert!(start.elapsed() < WAIT * 2, "no attempts");
        sleep(Duration::from_millis(100)).await;
    }
    let mut s = TcpStream::connect(to).await.unwrap();
    assert!(
        ask(&mut s, "GET / HTTP/1.1\r\n\r\n")
            .await
            .contains(" 200 ")
    );
    let served = std::fs::read(folder.join("certificate.pem")).unwrap();
    assert_eq!(CertificateDer::from_pem_slice(&served).unwrap(), second);
    playing.abort();
    srv.stop().await;
    let lines: String = std::fs::read_dir(state.join("audit"))
        .unwrap()
        .map(|f| std::fs::read_to_string(f.unwrap().path()).unwrap())
        .collect();
    let renewed: Vec<_> = lines
        .lines()
        .filter(|l| l.contains("certificate_renewed"))
        .collect();
    assert_eq!(renewed.len(), 2, "{lines}");
    let names = r#""names":["a.radio.test","b.radio.test"]"#;
    assert!(renewed.iter().all(|l| l.contains(names)), "{lines}");
}

#[tokio::test]
async fn a_failed_check_is_retried_and_tls_alpn_works() {
    let Some(pebble) = Pebble::start("alpn", 3600).await else {
        return;
    };
    let metrics = free_port();
    // Nothing on the port where the authority looks.
    let nowhere = listeners(&pebble, metrics).replace(
        &format!("127.0.0.1:{}", pebble.http),
        &format!("127.0.0.1:{}", free_port()),
    );
    let http = pebble.acme("\"radio.test\"", "http-01") + &nowhere;
    let srv = Srv::start(&http).await;
    let start = Instant::now();
    while orders(metrics).await.1 < 2 {
        assert!(start.elapsed() < WAIT, "{}", pebble.log());
        sleep(Duration::from_millis(50)).await;
    }
    // Without a certificate HTTP still works, HTTPS fails at once.
    let client = pebble.client().await;
    let to = SocketAddr::from(([127, 0, 0, 1], pebble.tls));
    let mut s = TcpStream::connect(to).await.unwrap();
    assert!(
        ask(&mut s, "GET / HTTP/1.1\r\n\r\n")
            .await
            .contains(" 200 ")
    );
    assert!(connect(to, &client, "radio.test").await.is_err());

    // The other check, on the HTTPS port, after a reload: no waiting for the next retry.
    let alpn = pebble.acme("\"radio.test\"", "tls-alpn-01") + &nowhere;
    let (reply, answer) = oneshot::channel();
    let config = Config::parse(&alpn).unwrap();
    let request = ReloadRequest { config, reply };
    srv.reload.send(request).await.unwrap();
    answer.await.unwrap().unwrap();
    certificate(pebble.tls, &client, "radio.test").await;

    // Another name: stopped in the middle of the order, and started again.
    srv.stop().await;
    let two = pebble.acme("\"radio.test\", \"two.test\"", "tls-alpn-01") + &nowhere;
    let srv = Srv::start(&two).await;
    sleep(Duration::from_millis(150)).await;
    srv.stop().await;
    let srv = Srv::start(&two).await;
    certificate(pebble.tls, &client, "two.test").await;
    // The answers are gone with the order.
    let mut check = ClientConfig::clone(&client);
    check.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    assert!(connect(to, &Arc::new(check), "two.test").await.is_err());
    srv.stop().await;
}

/// BIND with the zones `radio.test`, which takes changes signed with [`KEY`], and `other.test`, which
/// takes none but has an alias into the first.
struct Bind {
    dir: PathBuf,
    port: u16,
    child: Child,
}

impl Drop for Bind {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Somebody else's record at the same name.
const THEIRS: &str = "not-ours";

impl Bind {
    async fn start(test: &str) -> Option<Self> {
        let Some(named) = std::env::var_os("CMX_NAMED") else {
            assert!(
                std::env::var_os("CMX_REQUIRE_NAMED").is_none(),
                "CMX_REQUIRE_NAMED is set but CMX_NAMED is not"
            );
            eprintln!("skipped: CMX_NAMED is not set");
            return None;
        };
        let dir = std::env::temp_dir().join(format!("cmx-bind-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        // The second name server never answers.
        let head = "$TTL 60\n@ SOA ns.radio.test. me.radio.test. 1 60 60 600 60\n";
        let radio = format!(
            "{head}@ NS ns\n@ NS ns2\nns A 127.0.0.1\nns2 A 127.0.0.9\n\
             _acme-challenge TXT \"{THEIRS}\"\n"
        );
        let other = format!(
            "{head}@ NS ns.radio.test.\n_acme-challenge.stream CNAME stream.acme.radio.test.\n\
             _acme-challenge.round CNAME _acme-challenge.round\n"
        );
        std::fs::write(dir.join("radio"), radio).unwrap();
        std::fs::write(dir.join("other"), other).unwrap();
        // It is Pebble's resolver too, so it has to follow aliases. A root of its own, so that no
        // question leaves this machine.
        let root = format!("{head}@ NS ns.radio.test.\nns.radio.test. A 127.0.0.1\n");
        std::fs::write(dir.join("root"), root).unwrap();
        std::fs::write(dir.join("lan"), format!("{head}@ NS ns.radio.test.\n")).unwrap();
        let config = format!(
            r#"options {{ directory {dir:?}; listen-on port {port} {{ 127.0.0.1; }}; listen-on-v6 {{ none; }};
    pid-file none; recursion yes; dnssec-validation no; notify no; session-keyfile "session.key"; }};
controls {{ }};
key "castomatrix" {{ algorithm hmac-sha256; secret "{KEY}"; }};
zone "." {{ type primary; file "root"; }};
zone "lan" {{ type primary; file "lan"; allow-update {{ key "castomatrix"; }}; }};
zone "radio.test" {{ type primary; file "radio"; allow-update {{ key "castomatrix"; }}; }};
zone "other.test" {{ type primary; file "other"; }};
"#
        );
        std::fs::write(dir.join("named.conf"), config).unwrap();
        let out = std::fs::File::create(dir.join("log")).unwrap();
        let child = Command::new(named)
            .args(["-g", "-n", "1", "-c"])
            .arg(dir.join("named.conf"))
            .stdout(Stdio::null())
            .stderr(out)
            .spawn()
            .unwrap();
        let bind = Self { dir, port, child };
        let start = Instant::now();
        while bind.texts("_acme-challenge.radio.test").await != [THEIRS] {
            assert!(start.elapsed() < WAIT, "{}", bind.log());
            sleep(Duration::from_millis(50)).await;
        }
        Some(bind)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap()
    }

    /// The `TXT` records of a name.
    async fn texts(&self, name: &str) -> Vec<String> {
        let name = Name::parse(name).unwrap();
        let question = cmx_dns::query(7, &name, RecordType::Txt, false);
        let answer = self.exchange(&question).await;
        let answers = answer.map_or(Vec::new(), |m| m.answers);
        let mut out: Vec<_> = answers
            .into_iter()
            .filter_map(|r| match r.data {
                Data::Txt(t) => Some(String::from_utf8(t).unwrap()),
                _ => None,
            })
            .collect();
        out.sort();
        out
    }

    async fn exchange(&self, message: &[u8]) -> Option<Message> {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.ok()?;
        s.write_u16(message.len().try_into().unwrap()).await.ok()?;
        s.write_all(message).await.ok()?;
        let mut answer = vec![0; s.read_u16().await.ok()?.into()];
        s.read_exact(&mut answer).await.ok()?;
        Message::parse(&answer).ok()
    }

    /// Changes a record as we do.
    async fn change(&self, name: &str, update: Update<'_>) {
        let zone = Name::parse("radio.test").unwrap();
        let mut message = update.message(7, &zone, &Name::parse(name).unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let key = Name::parse("castomatrix").unwrap();
        cmx_dns::Key::new(key, Algorithm::Sha256, b"secret-for-tests")
            .sign(&mut message, now.as_secs());
        let answer = self.exchange(&message).await.unwrap();
        assert_eq!(answer.code, 0, "{}", self.log());
    }

    fn settings(&self, secret: &str) -> String {
        format!(
            "[tls.acme.dns]\nprovider = \"rfc2136\"\nserver = \"127.0.0.1:{0}\"\n\
             key_name = \"castomatrix\"\nkey_secret_env = \"{secret}\"\nresolver = \"127.0.0.1:{0}\"\n",
            self.port
        )
    }
}

/// What all servers in this process log.
fn logged() -> &'static Mutex<Vec<u8>> {
    static LOG: OnceLock<&'static Mutex<Vec<u8>>> = OnceLock::new();
    struct Writer(&'static Mutex<Vec<u8>>);
    impl std::io::Write for Writer {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    LOG.get_or_init(|| {
        let log: &'static Mutex<Vec<u8>> = Box::leak(Box::default());
        tracing_subscriber::fmt()
            .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
            .with_ansi(false)
            .with_writer(move || Writer(log))
            .init();
        log
    })
}

/// Waits for a line with all of `parts`; the secrets are in none.
async fn says(parts: &[&str]) {
    let start = Instant::now();
    loop {
        let text = String::from_utf8_lossy(&logged().lock().unwrap()).into_owned();
        for secret in [KEY, "secret-for-tests", TOKEN] {
            assert!(!text.contains(secret), "{secret} is in the log");
        }
        if text.lines().any(|l| parts.iter().all(|p| l.contains(p))) {
            return;
        }
        if start.elapsed() >= WAIT {
            // Without the libraries' own lines, but the last requests to the authority.
            let ours = |l: &&str| {
                [" cmx_", "send frame=Headers", "received frame=Headers"]
                    .iter()
                    .any(|p| l.contains(p))
            };
            let ours: Vec<_> = text.lines().filter(ours).collect();
            let end = ours[ours.len().saturating_sub(200)..].join("\n");
            panic!(
                "nothing about {parts:?} at {:?}:\n{end}",
                std::time::SystemTime::now()
            );
        }
        sleep(Duration::from_millis(50)).await;
    }
}

const LEFT_OVER: &str = "from-an-order-that-crashed";

#[tokio::test]
async fn dns_records_prove_names_and_wildcards() {
    logged();
    let Some(bind) = Bind::start("dns").await else {
        return;
    };
    let Some(pebble) = Pebble::start_with("dns", 12, Some(bind.port), 0).await else {
        return;
    };
    // What a crash left behind.
    let left = Update::Add {
        text: LEFT_OVER,
        ttl: 60,
    };
    bind.change("old.radio.test", left).await;
    let folder = pebble
        .dir
        .join(format!("state/acme/localhost-{}-dir", pebble.api));
    std::fs::create_dir_all(&folder).unwrap();
    let noted = serde_json::json!([
        { "zone": "radio.test", "name": "old.radio.test", "text": LEFT_OVER }
    ]);
    std::fs::write(folder.join("dns-records.json"), noted.to_string()).unwrap();

    let metrics = free_port();
    let names = "\"radio.test\", \"*.radio.test\", \"stream.other.test\", \"radio.lan\"";
    let nowhere = listeners(&pebble, metrics).replace(
        &format!("127.0.0.1:{}", pebble.http),
        &format!("127.0.0.1:{}", free_port()),
    );
    let config = pebble.acme(names, "dns-01") + &bind.settings("KEY") + &nowhere;
    let srv = Srv::start_dns(&config, bind.port, "http://127.0.0.1:1").await;
    let client = pebble.client().await;
    let first = certificate(pebble.tls, &client, "radio.test").await;
    for name in ["any.radio.test", "stream.other.test", "radio.lan"] {
        assert_eq!(certificate(pebble.tls, &client, name).await, first);
    }
    let file = folder.join("certificate.pem");
    let old = std::fs::read(&file).unwrap();
    // Renewed the same way.
    let start = Instant::now();
    while certificate(pebble.tls, &client, "radio.test").await == first {
        assert!(start.elapsed() < WAIT, "not renewed\n{}", pebble.log());
        sleep(Duration::from_millis(100)).await;
    }
    only_theirs(&bind, &folder).await;
    srv.stop().await;

    // As if it had stopped after the authority made the new certificate, and before that was
    // saved: the old one can't be replaced twice, which is no failure.
    std::fs::write(&file, &old).unwrap();
    let srv = Srv::start_dns(&config, bind.port, "http://127.0.0.1:1").await;
    one_issued(metrics).await;
    assert_eq!(orders(metrics).await, (1, 0));
    only_theirs(&bind, &folder).await;
    srv.stop().await;
}

/// Waits until our records are gone, between two orders, and nobody else's.
async fn only_theirs(bind: &Bind, folder: &std::path::Path) {
    let start = Instant::now();
    loop {
        let mut left = bind.texts("_acme-challenge.radio.test").await;
        for name in [
            "old.radio.test",
            "stream.acme.radio.test",
            "_acme-challenge.radio.lan",
        ] {
            left.extend(bind.texts(name).await);
        }
        if left == [THEIRS] && !folder.join("dns-records.json").exists() {
            return;
        }
        assert!(start.elapsed() < WAIT, "{left:?}");
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn what_is_wrong_with_dns_is_said() {
    logged();
    let Some(bind) = Bind::start("dns-faults").await else {
        return;
    };
    let Some(pebble) = Pebble::start_with("dns-faults", 3600, Some(bind.port), 0).await else {
        return;
    };
    let faults = [
        (
            "wrong.radio.test",
            bind.settings("WRONG"),
            "the signature is wrong",
        ),
        (
            "nokey.radio.test",
            bind.settings("KEY").replace("castomatrix", "nobody"),
            "doesn't know a key",
        ),
        ("a.nozone.test", bind.settings("KEY"), "no zone found"),
        ("static.other.test", bind.settings("KEY"), "refused"),
        ("round.other.test", bind.settings("KEY"), "lead nowhere"),
        (
            "unset.radio.test",
            bind.settings("UNSET"),
            "UNSET is not set",
        ),
        (
            "down.radio.test",
            bind.settings("KEY")
                .replacen(&bind.port.to_string(), "1", 1),
            "127.0.0.1:1 can't be reached",
        ),
    ];
    let runs = faults.map(|(name, dns, why)| {
        let acme = pebble.acme(&format!("{name:?}"), "dns-01");
        // Each its own account and records.
        let acme = acme.replace("state/acme", &format!("state/{name}"));
        let metrics = free_port();
        let config = format!(
            "{acme}{dns}[[listen]]\naddress = \"127.0.0.1:0\"\ntls = \"on\"\n\
             [[listen]]\naddress = \"127.0.0.1:{metrics}\"\nroles = [\"metrics\"]\n"
        );
        let port = bind.port;
        async move {
            let srv = Srv::start_dns(&config, port, "http://127.0.0.1:1").await;
            says(&["could not get a certificate", name, why]).await;
            srv.stop().await;
        }
    });
    let mut all = tokio::task::JoinSet::new();
    for run in runs {
        all.spawn(run);
    }
    while let Some(done) = all.join_next().await {
        done.unwrap();
    }
    assert_eq!(bind.texts("_acme-challenge.radio.test").await, [THEIRS]);
    // Nothing was set, so nothing is left; whether this one had been can't be known.
    let text = String::from_utf8_lossy(&logged().lock().unwrap()).into_owned();
    let left = |name: &str| {
        text.lines()
            .any(|l| l.contains("left over") && l.contains(name))
    };
    assert!(!left("static.other.test") && !left("wrong.radio.test"));
    assert!(left("down.radio.test"));
}

/// A copy of the part of Cloudflare's API that we use, for the zone `radio.test`. Its records are
/// BIND's.
async fn cloudflare(bind: Arc<Bind>) -> String {
    const ZONE: &str = "023e105f4ecef8ad9ca31a8372d0c353";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/client/v4", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut records: Vec<(String, String, String)> = Vec::new();
        for n in 0.. {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "));
            let mut body = vec![0; length.map_or(0, |l| l.parse().unwrap())];
            s.read_exact(&mut body).await.unwrap();
            let request = head.lines().next().unwrap();
            let request = request.strip_suffix(" HTTP/1.1").unwrap();
            let base = format!("/client/v4/zones/{ZONE}/dns_records");
            let refuse = |code: u32, message: &str| serde_json::json!({ "success": false, "errors": [{ "code": code, "message": message }], "result": null });
            let ok = |result: serde_json::Value| serde_json::json!({ "success": true, "errors": [], "result": result });
            let (status, answer) = if !head.contains(&format!("Authorization: Bearer {TOKEN}\r\n"))
            {
                (400, refuse(6003, "Invalid request headers"))
            } else if request == "GET /client/v4/zones?name=radio.test" {
                (
                    200,
                    ok(serde_json::json!([{ "id": ZONE, "name": "radio.test" }])),
                )
            } else if request.starts_with("GET /client/v4/zones?name=") {
                (200, ok(serde_json::json!([])))
            } else if request == format!("POST {base}") {
                let r: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!((&r["type"], &r["ttl"]), (&"TXT".into(), &60.into()));
                let name = r["name"].as_str().unwrap().to_owned();
                let text = r["content"].as_str().unwrap().trim_matches('"').to_owned();
                if records.iter().any(|(_, n, t)| (n, t) == (&name, &text)) {
                    (400, refuse(81058, "An identical record already exists."))
                } else {
                    let update = Update::Add {
                        text: &text,
                        ttl: 60,
                    };
                    bind.change(&name, update).await;
                    records.push((format!("{n:032x}"), name, text));
                    (200, ok(serde_json::json!({ "id": format!("{n:032x}") })))
                }
            } else if let Some(query) = request.strip_prefix(&format!("GET {base}?type=TXT&name="))
            {
                let name = query.split('&').next().unwrap();
                let mut found: Vec<_> = records
                    .iter()
                    .filter(|(_, n, _)| n == name)
                    .map(|(id, _, t)| serde_json::json!({ "id": id, "content": format!("{t:?}") }))
                    .collect();
                // One that we must not touch.
                found.push(serde_json::json!({ "id": "f".repeat(32), "content": THEIRS }));
                (200, ok(found.into()))
            } else if let Some(id) = request.strip_prefix(&format!("DELETE {base}/")) {
                let at = records
                    .iter()
                    .position(|(i, ..)| i == id)
                    .expect("one of ours");
                let (id, name, text) = records.remove(at);
                bind.change(&name, Update::Remove { text: &text }).await;
                (200, ok(serde_json::json!({ "id": id })))
            } else {
                panic!("{request}");
            };
            let answer = answer.to_string();
            // In pieces, as from a content delivery network.
            let (a, b) = answer.split_at(answer.len() / 2);
            let answer = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
                 {:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
                a.len(),
                b.len()
            );
            s.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    url
}

#[tokio::test]
async fn records_are_set_through_cloudflare() {
    logged();
    let Some(bind) = Bind::start("cloudflare").await else {
        return;
    };
    let bind = Arc::new(bind);
    let Some(pebble) = Pebble::start_with("cloudflare", 12, Some(bind.port), 100).await else {
        return;
    };
    let url = cloudflare(Arc::clone(&bind)).await;
    let metrics = free_port();
    let config = |names: &str, token: &str| {
        let dns = format!(
            "[tls.acme.dns]\nprovider = \"cloudflare\"\ntoken_env = \"{token}\"\nresolver = \"127.0.0.1:{}\"\n",
            bind.port
        );
        pebble.acme(names, "dns-01") + &dns + &listeners(&pebble, metrics)
    };
    // `PW` is no token of theirs; `other.test` is no zone of ours.
    for (name, token, why) in [
        ("cf.radio.test", "PW", "Invalid request headers (6003)"),
        ("cf.other.test", "TOKEN", "sees no zone other.test"),
    ] {
        let srv = Srv::start_dns(&config(&format!("{name:?}"), token), bind.port, &url).await;
        says(&["could not get a certificate", name, why]).await;
        srv.stop().await;
    }
    let names = "\"radio.test\", \"*.radio.test\"";
    let srv = Srv::start_dns(&config(names, "TOKEN"), bind.port, &url).await;
    let client = pebble.client().await;
    let first = certificate(pebble.tls, &client, "x.radio.test").await;
    // The authority remembers that the names are ours: renewed without any record.
    let start = Instant::now();
    while certificate(pebble.tls, &client, "x.radio.test").await == first {
        assert!(start.elapsed() < WAIT, "not renewed\n{}", pebble.log());
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(orders(metrics).await.1, 0);
    srv.stop().await;
    assert_eq!(bind.texts("_acme-challenge.radio.test").await, [THEIRS]);
}
