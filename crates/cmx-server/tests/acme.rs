//! `[tls.acme]` against Pebble, Let's Encrypt's test server: certificates issued by both checks,
//! renewed under a playing listener, kept over a restart; a check that fails, an authority that is
//! down. Skipped without `CMX_PEBBLE` (`scripts/install-pebble.sh`), unless `CMX_REQUIRE_PEBBLE` is
//! set.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cmx_core::config::Config;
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
            .arg(format!("-dnsserver=127.0.0.1:{dns}"))
            .env("PEBBLE_VA_NOSLEEP", "1")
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
        let server = Server::bind_with_env(Config::parse(config).unwrap(), |v| {
            (v == "PW").then(|| "a-long-source-password".into())
        })
        .await
        .unwrap()
        .check_certificates_every(CHECK);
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
    let config = acme + &listeners(&pebble, metrics);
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

/// As if the server had stopped after the authority made the new certificate, and before that was
/// saved: the old one can't be replaced twice, which is no failure.
#[tokio::test]
async fn a_certificate_that_was_replaced_already_is_replaced_at_once() {
    let Some(pebble) = Pebble::start("replaced", 12).await else {
        return;
    };
    let metrics = free_port();
    let config = pebble.acme("\"radio.test\"", "http-01") + &listeners(&pebble, metrics);
    let srv = Srv::start(&config).await;
    let client = pebble.client().await;
    let first = certificate(pebble.tls, &client, "radio.test").await;
    let file = pebble.dir.join(format!(
        "state/acme/localhost-{}-dir/certificate.pem",
        pebble.api
    ));
    let old = std::fs::read(&file).unwrap();
    let start = Instant::now();
    while certificate(pebble.tls, &client, "radio.test").await == first {
        assert!(start.elapsed() < WAIT, "not renewed\n{}", pebble.log());
        sleep(Duration::from_millis(100)).await;
    }
    srv.stop().await;

    std::fs::write(&file, &old).unwrap();
    let srv = Srv::start(&config).await;
    one_issued(metrics).await;
    assert_eq!(orders(metrics).await, (1, 0));
    srv.stop().await;
}
