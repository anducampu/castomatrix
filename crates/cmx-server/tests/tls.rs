//! `tls = "on"` over real sockets, with another TLS implementation's
//! stream as the client: listening, sources, SSE and the API, certificates by name, bad clients.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cmx_core::config::{Config, ListenAddress};
use cmx_ogg::page::{FLAG_BOS, build_page, lacing_for};
use cmx_server::tls::crypto_provider;
use cmx_server::{Mounts, ReloadRequest, Server};
use rustls::pki_types::ServerName;
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

type Version = &'static SupportedProtocolVersion;
type Secure = TlsStream<TcpStream>;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
const BOTH: [Version; 2] = [&TLS12, &TLS13];
const WAIT: Duration = Duration::from_secs(10);

/// Certificates in a directory of their own, and a client that trusts them.
struct Files {
    dir: PathBuf,
    roots: RootCertStore,
}

impl Files {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cmx-tls-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            roots: RootCertStore::empty(),
        }
    }

    /// Writes a certificate for `names`, and returns its config block.
    fn add(&mut self, file: &str, names: &[&str]) -> String {
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        let made = rcgen::generate_simple_self_signed(names).unwrap();
        self.roots.add(made.cert.der().clone()).unwrap();
        let path = |ext: &str| self.dir.join(format!("{file}.{ext}"));
        std::fs::write(path("pem"), made.cert.pem()).unwrap();
        std::fs::write(path("key"), made.signing_key.serialize_pem()).unwrap();
        format!(
            "[[tls.certificate]]\ncert = {:?}\nkey = {:?}\n",
            path("pem"),
            path("key")
        )
    }

    fn client(&self, version: Version) -> Arc<ClientConfig> {
        let config = ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        Arc::new(config)
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const MOUNTS: &str = r#"
[[mount]]
path = "/live"
source_password_env = "PW"
metadata_password_env = "PW"
fallback = "/auto"
fallback_override = true
takeover = true
metadata_rate_limit = "0s"
metaint = 1000
[[mount]]
path = "/auto"
source_password_env = "PW"
[[mount]]
path = "/ogg"
source_password_env = "PW"
[[mount]]
path = "/slow"
source_password_env = "PW"
buffer = "1s"
burst = "0s"
max_lag_skips = 1
send_buffer = "4KiB"
notsent_lowat = "4KiB"
"#;

struct Srv {
    /// `tls = "on"`.
    tls: SocketAddr,
    plain: SocketAddr,
    mounts: Arc<Mounts>,
    config: String,
    reload: mpsc::Sender<ReloadRequest>,
    _stop: oneshot::Sender<()>,
}

async fn start(certificates: &str) -> Srv {
    start_with("", certificates).await
}

async fn start_with(first: &str, certificates: &str) -> Srv {
    let config = format!(
        r#"
{first}
[[listen]]
address = "127.0.0.1:0"
tls = "on"
[[listen]]
address = "127.0.0.2:0"
roles = ["listeners", "sources", "api", "metrics"]
{certificates}
{MOUNTS}
"#
    );
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap()
    .check_certificates_every(Duration::from_millis(100));
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let last = server.local_addresses().len() - 1;
    let (tls, plain) = (tcp(0), tcp(last));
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
        tls,
        plain,
        mounts,
        config,
        reload,
        _stop: stop,
    }
}

async fn connect_as(srv: &Srv, client: Arc<ClientConfig>, name: &str) -> std::io::Result<Secure> {
    let tcp = TcpStream::connect(srv.tls).await.unwrap();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    timeout(WAIT, TlsConnector::from(client).connect(name, tcp))
        .await
        .expect("handshake hangs")
}

async fn connect(srv: &Srv, client: &Arc<ClientConfig>) -> Secure {
    connect_as(srv, Arc::clone(client), "localhost")
        .await
        .unwrap()
}

/// Sends `request` and reads the response head.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, request: &str) -> String {
    s.write_all(request.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let byte = timeout(WAIT, s.read_u8()).await.expect("no answer");
        head.push(byte.unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// The whole answer; fails if the connection ends without a proper close.
async fn get<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, request: &str) -> (String, String) {
    let head = ask(&mut s, request).await;
    let mut body = String::new();
    timeout(WAIT, s.read_to_string(&mut body))
        .await
        .unwrap()
        .unwrap();
    (head, body)
}

async fn metric(srv: &Srv, line: &str) -> u64 {
    let s = TcpStream::connect(srv.plain).await.unwrap();
    let (_, text) = get(s, "GET /metrics HTTP/1.1\r\n\r\n").await;
    let found = text.lines().find_map(|l| l.strip_prefix(line));
    found
        .unwrap_or_else(|| panic!("no {line}"))
        .trim()
        .parse()
        .unwrap()
}

/// Frame `i` of the source `id`: 417 bytes, 128 kbit/s MP3.
fn mp3_frame(id: u8, i: u32) -> Vec<u8> {
    let mut f = vec![0xFF, 0xFB, 0x90, 0x00, id];
    // Seven bits a byte: nothing in it looks like the start of a frame.
    f.extend([21, 14, 7, 0].map(|shift| (i >> shift) as u8 & 0x7F));
    f.resize(417, id);
    f
}

/// `(source, frame number)` of every whole frame; panics on anything in between.
fn frames(audio: &[u8]) -> Vec<(u8, u32)> {
    audio
        .chunks_exact(417)
        .map(|f| {
            assert_eq!(f[..4], [0xFF, 0xFB, 0x90, 0x00], "not at a frame");
            assert!(f[9..].iter().all(|b| *b == f[4]), "a broken frame");
            let i = f[5..9].iter().fold(0, |n, b| n << 7 | u32::from(*b));
            (f[4], i)
        })
        .collect()
}

/// Publishes on `mount`: `head`, then `unit(i)` twice every `every`, until aborted.
async fn publish<S>(
    mut s: S,
    mount: &str,
    head: Vec<u8>,
    every: Duration,
    unit: impl Fn(u32) -> Vec<u8> + Send + 'static,
) -> JoinHandle<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let answer = ask(&mut s, &format!("PUT {mount} HTTP/1.1\r\n{AUTH}\r\n")).await;
    assert_eq!(answer, "HTTP/1.0 200 OK\r\n\r\n");
    s.write_all(&head).await.unwrap();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        for i in (0..).step_by(2) {
            tick.tick().await;
            let two = [unit(i), unit(i + 1)].concat();
            if s.write_all(&two).await.is_err() || s.flush().await.is_err() {
                return;
            }
        }
    })
}

async fn mp3<S>(s: S, mount: &str, id: u8) -> JoinHandle<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    publish(s, mount, Vec::new(), Duration::from_millis(20), move |i| {
        mp3_frame(id, i)
    })
    .await
}

async fn wait_live(srv: &Srv, mount: &str) {
    for _ in 0..500 {
        let st = srv.mounts.stats(mount).unwrap();
        if st.source_connected && st.ring.media_time > Duration::from_millis(300) {
            return;
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("{mount} is not live");
}

async fn read_n<S: AsyncRead + Unpin>(s: &mut S, n: usize) -> Vec<u8> {
    let mut got = vec![0; n];
    timeout(WAIT, s.read_exact(&mut got))
        .await
        .expect("stream stalled")
        .unwrap();
    got
}

/// Splits an ICY stream with a block every 1000 bytes into audio and titles.
fn split_icy(stream: &[u8]) -> (Vec<u8>, Vec<String>) {
    let (mut audio, mut titles) = (Vec::new(), Vec::new());
    let mut rest = stream;
    while rest.len() > 1000 {
        audio.extend_from_slice(&rest[..1000]);
        let len = usize::from(rest[1000]) * 16;
        let Some(block) = rest.get(1001..1001 + len) else {
            break;
        };
        if len > 0 {
            titles.push(
                String::from_utf8_lossy(block)
                    .trim_end_matches('\0')
                    .to_owned(),
            );
        }
        rest = &rest[1001 + len..];
    }
    (audio, titles)
}

fn in_order(frames: &[(u8, u32)]) -> bool {
    frames.windows(2).all(|w| w[1] == (w[0].0, w[0].1 + 1))
}

#[tokio::test]
async fn a_station_works_over_https() {
    let mut files = Files::new("station");
    let srv = start(&files.add("a", &["localhost"])).await;
    for version in BOTH {
        let client = files.client(version);
        let source = mp3(connect(&srv, &client).await, "/live", b'L').await;
        wait_live(&srv, "/live").await;

        // The metadata API and the push channel.
        let mut events = connect(&srv, &client).await;
        let head = ask(
            &mut events,
            "GET /live/metadata HTTP/1.1\r\nAccept: text/event-stream\r\n\r\n",
        );
        assert!(head.await.starts_with("HTTP/1.1 200"));
        let body = r#"{"title":"Encrypted"}"#;
        let post = format!(
            "POST /api/v1/mounts/live/metadata HTTP/1.1\r\n{AUTH}Content-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut api = connect(&srv, &client).await;
        assert!(ask(&mut api, &post).await.starts_with("HTTP/1.1 100"));
        let (head, _) = get(api, body).await;
        assert!(head.starts_with("HTTP/1.1 20"), "{head}");
        let posted = Instant::now();
        let mut text = String::new();
        while !text.contains("Encrypted") {
            text.push(char::from(read_n(&mut events, 1).await[0]));
        }
        // Not only with the next keepalive, 15 s later.
        assert!(
            posted.elapsed() < Duration::from_secs(1),
            "{:?}",
            posted.elapsed()
        );

        // Listening, with titles.
        let mut listener = connect(&srv, &client).await;
        let head = ask(
            &mut listener,
            "GET /live HTTP/1.1\r\nIcy-MetaData: 1\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(head.contains("icy-metaint:1000"), "{head}");
        let (audio, titles) = split_icy(&read_n(&mut listener, 100_000).await);
        assert!(titles[0].contains("Encrypted"), "{titles:?}");
        let got = frames(&audio);
        assert!(got.len() > 200 && in_order(&got), "{got:?}");

        // Status: our own TLS counts as https.
        let status = "GET /status-json.xsl HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let (_, json) = get(connect(&srv, &client).await, status).await;
        assert!(json.contains("\"https://localhost"), "{json}");
        let plain = TcpStream::connect(srv.plain).await.unwrap();
        let (_, json) = get(plain, status).await;
        assert!(!json.contains("https://"), "{json}");
        let (head, page) = get(connect(&srv, &client).await, "GET / HTTP/1.1\r\n\r\n").await;
        assert!(
            head.starts_with("HTTP/1.1 200") && page.contains("</html>"),
            "{head}"
        );

        // The source leaves: the listener gets the rest and a proper close.
        source.abort();
        let mut rest = Vec::new();
        timeout(WAIT, listener.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn ogg_starts_with_its_headers() {
    let mut files = Files::new("ogg");
    let srv = start(&files.add("a", &["localhost"])).await;
    let mut opus = b"OpusHead".to_vec();
    opus.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]);
    let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00".to_vec();
    let mut head = build_page(FLAG_BOS, Some(0), 7, 0, &lacing_for(opus.len()), &opus);
    head.extend(build_page(0, Some(0), 7, 1, &lacing_for(tags.len()), &tags));
    for version in BOTH {
        let client = files.client(version);
        let page = |i: u32| {
            let packet = vec![0xFC_u8; 100];
            let at = Some(u64::from(i + 1) * 960);
            build_page(0, at, 7, i + 2, &lacing_for(packet.len()), &packet)
        };
        let every = Duration::from_millis(20);
        let source = publish(
            connect(&srv, &client).await,
            "/ogg",
            head.clone(),
            every,
            page,
        )
        .await;
        wait_live(&srv, "/ogg").await;
        let mut listener = connect(&srv, &client).await;
        ask(&mut listener, "GET /ogg HTTP/1.1\r\n\r\n").await;
        let got = read_n(&mut listener, 10_000).await;
        assert!(got.starts_with(b"OggS"));
        assert_eq!(&got[28..36], b"OpusHead");
        source.abort();
        let mut rest = Vec::new();
        timeout(WAIT, listener.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn listeners_stay_through_takeover_and_fallback() {
    let mut files = Files::new("fallback");
    let srv = start(&files.add("a", &["localhost"])).await;
    for version in BOTH {
        let client = files.client(version);
        let auto = mp3(connect(&srv, &client).await, "/auto", b'A').await;
        let first = mp3(connect(&srv, &client).await, "/live", b'1').await;
        wait_live(&srv, "/auto").await;
        wait_live(&srv, "/live").await;
        let mut listener = connect(&srv, &client).await;
        ask(&mut listener, "GET /live HTTP/1.1\r\n\r\n").await;
        let mut heard = Vec::new();
        let mut until = async |id: u8| {
            let start = Instant::now();
            loop {
                let more = frames(&read_n(&mut listener, 417 * 4).await);
                heard.extend(more.iter().map(|f| f.0));
                if heard.ends_with(&[id]) {
                    return;
                }
                assert!(start.elapsed() < WAIT, "never heard {}", char::from(id));
            }
        };
        until(b'1').await;
        let second = mp3(connect(&srv, &client).await, "/live", b'2').await;
        until(b'2').await;
        first.abort();
        second.abort();
        until(b'A').await;
        let third = mp3(connect(&srv, &client).await, "/live", b'3').await;
        until(b'3').await;
        heard.dedup();
        assert_eq!(heard, b"12A3");
        drop(listener);
        third.abort();
        auto.abort();
        sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn a_slow_listener_is_cut_and_a_fast_one_plays_on() {
    let mut files = Files::new("slow");
    let srv = start(&files.add("a", &["localhost"])).await;
    let client = files.client(&TLS13);
    // About 128 KB/s of the audio that is meant to be 16 KB/s.
    let every = Duration::from_micros(6_500);
    let unit = |i| mp3_frame(b'S', i);
    let _source = publish(
        connect(&srv, &client).await,
        "/slow",
        Vec::new(),
        every,
        unit,
    )
    .await;
    wait_live(&srv, "/slow").await;

    let sock = TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let tcp = sock.connect(srv.tls).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut slow = TlsConnector::from(Arc::clone(&client))
        .connect(name, tcp)
        .await
        .unwrap();
    ask(&mut slow, "GET /slow HTTP/1.1\r\n\r\n").await;
    let slow = tokio::spawn(async move {
        let start = Instant::now();
        let mut buf = [0; 2048];
        // 20 KB/s.
        while matches!(slow.read(&mut buf).await, Ok(n) if n > 0) {
            sleep(Duration::from_millis(100)).await;
        }
        start.elapsed()
    });

    let mut fast = connect(&srv, &client).await;
    ask(&mut fast, "GET /slow HTTP/1.1\r\n\r\n").await;
    let got = frames(&read_n(&mut fast, 417 * 1000).await);
    assert!(in_order(&got));
    let lasted = timeout(Duration::from_secs(20), slow)
        .await
        .expect("never cut")
        .unwrap();
    // Not by the write timer of 15 s: by the skips.
    assert!(lasted < Duration::from_secs(12), "{lasted:?}");
    let skips = metric(&srv, "castomatrix_slow_client_skips_total{mount=\"/slow\"}").await;
    assert!(skips >= 1);
}

#[tokio::test]
async fn the_name_chooses_the_certificate() {
    let mut files = Files::new("names");
    let blocks = files.add("a", &["first.test"])
        + &files.add("b", &["*.radio.test"])
        + &files.add("c", &["live.radio.test"]);
    let srv = start(&blocks).await;
    let der = |file: &str| {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        CertificateDer::from_pem_file(files.dir.join(format!("{file}.pem"))).unwrap()
    };
    for version in BOTH {
        let client = files.client(version);
        for (name, file) in [
            ("first.test", "a"),
            ("x.radio.test", "b"),
            ("live.radio.test", "c"),
        ] {
            let s = connect_as(&srv, Arc::clone(&client), name).await.unwrap();
            let shown = s.get_ref().1.peer_certificates().unwrap();
            assert_eq!(shown[0], der(file), "{name}");
            assert_eq!(s.get_ref().1.alpn_protocol(), None);
        }
        // Another name gets the first one, and refuses it itself.
        let e = connect_as(&srv, Arc::clone(&client), "other.test")
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not valid for name"), "{e}");
    }
}

#[tokio::test]
async fn returning_clients_resume() {
    let mut files = Files::new("resume");
    let srv = start(&files.add("a", &["localhost"])).await;
    for version in BOTH {
        let client = files.client(version);
        for want in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
            let mut s = connect(&srv, &client).await;
            ask(&mut s, "GET /healthz HTTP/1.1\r\n\r\n").await;
            assert_eq!(s.get_ref().1.handshake_kind(), Some(want));
        }
    }
}

#[tokio::test]
async fn min_tls_and_http2_only_clients_are_refused() {
    let mut files = Files::new("min");
    let certificate = files.add("a", &["localhost"]);
    let srv = start(&format!("[tls]\nmin_tls = \"1.3\"\n{certificate}")).await;
    assert!(
        connect_as(&srv, files.client(&TLS12), "localhost")
            .await
            .is_err()
    );
    for (offered, ok) in [("http/1.1", true), ("h2", false)] {
        let mut client = (*files.client(&TLS13)).clone();
        client.alpn_protocols = vec![offered.into()];
        let made = connect_as(&srv, Arc::new(client), "localhost").await;
        assert_eq!(made.is_ok(), ok, "{offered}");
    }
}

#[tokio::test]
async fn clients_that_speak_something_else_are_told_or_closed() {
    let mut files = Files::new("bad");
    let srv = start(&files.add("a", &["localhost"])).await;
    let http = TcpStream::connect(srv.tls).await.unwrap();
    let (head, body) = get(http, "GET /live HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    assert!(body.contains("https://"), "{body}");

    // TLS on the plain port: an answer that no TLS client can read, and no hang.
    let tcp = TcpStream::connect(srv.plain).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let made = timeout(
        WAIT,
        TlsConnector::from(files.client(&TLS13)).connect(name, tcp),
    )
    .await;
    assert!(made.expect("hangs").is_err());

    // Not HTTP either, and a handshake cut off at several places.
    let mut hello = Vec::new();
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = rustls::ClientConnection::new(files.client(&TLS13), name).unwrap();
    client.write_tls(&mut hello).unwrap();
    let mut cases = vec![vec![0; 100], b"\x16garbage that is no record".to_vec()];
    cases.extend([1, 5, 6, 100, hello.len() - 1].map(|n| hello[..n].to_vec()));
    for sent in &cases {
        let mut s = TcpStream::connect(srv.tls).await.unwrap();
        s.write_all(sent).await.unwrap();
        s.shutdown().await.unwrap();
        let mut answer = Vec::new();
        let _ = timeout(WAIT, s.read_to_end(&mut answer))
            .await
            .expect("hangs");
        assert!(!answer.starts_with(b"HTTP"));
    }
    let failed = metric(&srv, "castomatrix_tls_handshakes_total{result=\"failed\"}").await;
    assert_eq!(failed, 1 + cases.len() as u64);
}

#[tokio::test]
async fn stalled_handshakes_are_closed_in_time_and_hold_up_nobody() {
    let mut files = Files::new("stall");
    let first = "[limits]\nheader_timeout = \"2s\"\n";
    let srv = start_with(first, &files.add("a", &["localhost"])).await;
    let client = files.client(&TLS13);
    let _source = mp3(connect(&srv, &client).await, "/auto", b'A').await;
    wait_live(&srv, "/auto").await;
    let mut listener = connect(&srv, &client).await;
    ask(&mut listener, "GET /auto HTTP/1.1\r\n\r\n").await;

    let start = Instant::now();
    let mut stalled = Vec::new();
    for i in 0..2_000 {
        let mut s = TcpStream::connect(srv.tls).await.unwrap();
        if i % 2 == 0 {
            s.write_all(b"\x16\x03\x01\x02\x00\x01").await.unwrap();
        }
        stalled.push(s);
    }
    let one = Instant::now();
    let mut s = connect(&srv, &client).await;
    ask(&mut s, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(
        one.elapsed() < Duration::from_secs(1),
        "{:?}",
        one.elapsed()
    );
    for mut s in stalled {
        let mut rest = Vec::new();
        let _ = timeout(WAIT, s.read_to_end(&mut rest))
            .await
            .expect("not closed");
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    let timeouts = metric(&srv, "castomatrix_tls_handshakes_total{result=\"timeout\"}").await;
    assert_eq!(timeouts, 2_000);
    // 5 s of audio later at most, still without a gap.
    assert!(in_order(&frames(&read_n(&mut listener, 417 * 200).await)));
}

#[tokio::test]
async fn tls_behind_a_proxy_header() {
    let mut files = Files::new("proxy");
    let certificate = files.add("a", &["localhost"]);
    let config = format!(
        "[[listen]]\naddress = \"127.0.0.1:0\"\ntls = \"on\"\nproxy_protocol = \"v1\"\ntrusted_proxies = [\"127.0.0.1\"]\n{certificate}{MOUNTS}"
    );
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), |_| None)
        .await
        .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let (_stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = stopped.await;
    }));
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"PROXY TCP4 203.0.113.9 192.0.2.1 50000 443\r\n")
        .await
        .unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let connect = TlsConnector::from(files.client(&TLS13)).connect(name, tcp);
    let s = timeout(WAIT, connect).await.unwrap().unwrap();
    let (head, _) = get(s, "GET /healthz HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
}

async fn reload(srv: &Srv, config: &str) -> Result<(), String> {
    let (reply, answer) = oneshot::channel();
    let config = Config::parse(config).unwrap();
    srv.reload
        .send(ReloadRequest { config, reply })
        .await
        .unwrap();
    answer.await.unwrap().map(|_| ())
}

#[tokio::test]
async fn unusable_certificates_stop_a_start_and_a_reload() {
    let mut files = Files::new("unusable");
    let good = files.add("a", &["localhost"]);
    files.add("b", &["localhost"]);
    let mixed = good.replace("a.key", "b.key");
    let config = format!("[[listen]]\naddress = \"127.0.0.1:0\"\ntls = \"on\"\n{mixed}");
    let e = Server::bind_with_env(Config::parse(&config).unwrap(), |_| None).await;
    let e = e.err().expect("starts with a key that doesn't match");
    let why = std::error::Error::source(&e).unwrap().to_string();
    assert!(why.contains("doesn't belong"), "{why}");

    let srv = start(&good).await;
    let client = files.client(&TLS13);
    // Another pair of files than the one in use: refused as a whole.
    let e = reload(&srv, &srv.config.replace("a.key", "b.key"))
        .await
        .unwrap_err();
    assert!(e.contains("doesn't belong"), "{e}");
    connect(&srv, &client).await;
    // A reload to another certificate counts for new connections; the old ones go on.
    let mut old = connect(&srv, &client).await;
    let other = files.add("c", &["other.test"]);
    let client = files.client(&TLS13);
    reload(&srv, &srv.config.replace(&good, &other))
        .await
        .unwrap();
    connect_as(&srv, Arc::clone(&client), "other.test")
        .await
        .unwrap();
    assert!(connect_as(&srv, client, "localhost").await.is_err());
    ask(&mut old, "GET /healthz HTTP/1.1\r\n\r\n").await;
}

/// Certificates renewed on disk, by whatever tool, without a reload.
#[tokio::test]
async fn changed_files_are_used_and_bad_ones_are_not() {
    const FAILURES: &str = "castomatrix_tls_certificate_failures_total";
    let mut files = Files::new("renew");
    let block = files.add("a", &["localhost"]);
    let srv = start(&block).await;
    let first = files.client(&TLS13);
    let _source = mp3(connect(&srv, &first).await, "/auto", b'A').await;
    wait_live(&srv, "/auto").await;
    let mut listener = connect(&srv, &first).await;
    ask(&mut listener, "GET /auto HTTP/1.1\r\n\r\n").await;
    let expiry = format!(
        "castomatrix_tls_certificate_expiry_timestamp_seconds{{cert=\"{}\"}}",
        files.dir.join("a.pem").display()
    );
    assert!(metric(&srv, &expiry).await > 1_800_000_000);
    assert_eq!(metric(&srv, FAILURES).await, 0);

    // Broken in several ways, one after the other: the old one stays, each fault counts once.
    let cert = std::fs::read(files.dir.join("a.pem")).unwrap();
    files.add("other", &["localhost"]);
    let other = std::fs::read(files.dir.join("other.pem")).unwrap();
    let broken = [&cert[..cert.len() / 2], b"", &other];
    for (n, bad) in (1..).zip(broken) {
        // Renamed into place: a look at a half-written file would count as one more fault.
        std::fs::write(files.dir.join("next"), bad).unwrap();
        std::fs::rename(files.dir.join("next"), files.dir.join("a.pem")).unwrap();
        sleep(Duration::from_millis(500)).await;
        connect(&srv, &first).await;
        assert_eq!(metric(&srv, FAILURES).await, n);
    }
    // Not a reason to refuse a reload either.
    reload(&srv, &srv.config).await.unwrap();
    connect(&srv, &first).await;

    // A good pair, trusted by a client that trusts nothing else.
    let mut renewed = Files::new("renewed");
    renewed.add("a", &["localhost"]);
    for file in ["a.pem", "a.key"] {
        std::fs::copy(renewed.dir.join(file), files.dir.join(file)).unwrap();
    }
    let second = renewed.client(&TLS13);
    let start = Instant::now();
    while connect_as(&srv, Arc::clone(&second), "localhost")
        .await
        .is_err()
    {
        assert!(start.elapsed() < WAIT, "the new certificate is not used");
        sleep(Duration::from_millis(50)).await;
    }
    // Nobody was dropped, and nothing was lost.
    assert!(in_order(&frames(&read_n(&mut listener, 417 * 400).await)));
}

#[tokio::test]
async fn one_port_speaks_both() {
    let mut files = Files::new("auto");
    let certificate = files.add("a", &["localhost"]);
    let first = "[limits]\nheader_timeout = \"1s\"\n[[listen]]\naddress = \"127.0.0.3:0\"\ntls = \"auto\"\n";
    // The first listener is the one the helpers call `tls`.
    let srv = start_with(first, &certificate).await;
    let status = "GET /status-json.xsl HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let plain = || async { TcpStream::connect(srv.tls).await.unwrap() };
    for version in BOTH {
        let client = files.client(version);
        // A source on either side, listeners on both.
        for secure in [true, false] {
            let before = srv.mounts.stats("/auto").unwrap().ring.media_time;
            let source = if secure {
                mp3(connect(&srv, &client).await, "/auto", b'A').await
            } else {
                mp3(plain().await, "/auto", b'A').await
            };
            // Audio of this source, not of the one before.
            let audio = || srv.mounts.stats("/auto").unwrap().ring.media_time - before;
            while audio() < Duration::from_millis(300) {
                sleep(Duration::from_millis(10)).await;
            }
            let (mut a, mut b) = (connect(&srv, &client).await, plain().await);
            let listen = "GET /auto HTTP/1.1\r\n\r\n";
            let h = ask(&mut a, listen).await;
            assert!(h.starts_with("HTTP/1.1 200"), "{secure} {version:?} {h}");
            assert!(ask(&mut b, listen).await.starts_with("HTTP/1.1 200"));
            assert!(in_order(&frames(&read_n(&mut a, 417 * 100).await)));
            assert!(in_order(&frames(&read_n(&mut b, 417 * 100).await)));
            let (_, json) = get(connect(&srv, &client).await, status).await;
            assert!(json.contains("\"https://localhost/auto\""), "{json}");
            let (_, json) = get(plain().await, status).await;
            assert!(json.contains("\"http://localhost/auto\""), "{json}");
            source.abort();
            sleep(Duration::from_millis(100)).await;
        }
    }
    // What a plain port says to garbage, and to silence.
    let mut s = plain().await;
    s.write_all(&[0; 100]).await.unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    let mut answer = String::new();
    let start = Instant::now();
    plain().await.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    assert!(start.elapsed() < Duration::from_secs(2));
    // None of that was a handshake; a cut one is.
    let failed = "castomatrix_tls_handshakes_total{result=\"failed\"}";
    let mut m = plain().await;
    drop(m.write_all(b"\x16\x03\x01").await);
    m.shutdown().await.unwrap();
    let _ = m.read(&mut [0; 9]).await;
    let metrics = TcpStream::connect(srv.plain).await.unwrap();
    let (_, text) = get(metrics, "GET /metrics HTTP/1.1\r\n\r\n").await;
    assert!(text.contains(&format!("{failed} 1\n")), "{text}");
}

#[tokio::test]
async fn a_mount_chooses_http_or_https() {
    let mut files = Files::new("transport");
    let srv = start(&files.add("a", &["localhost"])).await;
    let client = files.client(&TLS13);
    let port = srv.tls.port();
    let live = "path = \"/live\"\ntransport = \"https_only\"\nredirect_to_https = \"always\"";
    let auto = "path = \"/auto\"\ntransport = \"http_only\"";
    let config = srv
        .config
        .replace("path = \"/live\"", live)
        .replace("path = \"/auto\"", auto);
    let tls = format!("[tls]\npublic_port = {port}\n[tls.hsts]\nlocalhost = \"1d\"\n{config}");
    reload(&srv, &tls).await.unwrap();
    // Sources aren't asked.
    let a = mp3(TcpStream::connect(srv.plain).await.unwrap(), "/live", b'L').await;
    let b = mp3(connect(&srv, &client).await, "/auto", b'A').await;
    wait_live(&srv, "/live").await;
    wait_live(&srv, "/auto").await;

    let hsts = "\r\nStrict-Transport-Security: max-age=86400\r\n";
    let request = |path: &str, host: &str| {
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: https://a.test\r\n\r\n")
    };
    let channels = |m: &str| {
        [
            m.to_owned(),
            format!("{m}/metadata"),
            format!("{m}/metadata.json?x=1"),
            format!("/api/v1/mounts{m}/history"),
        ]
    };
    for path in channels("/live") {
        let mut s = TcpStream::connect(srv.plain).await.unwrap();
        let head = ask(&mut s, &request(&path, "localhost:80")).await;
        assert!(head.starts_with("HTTP/1.1 307 "), "{path}: {head}");
        let to = format!("\r\nLocation: https://localhost:{port}{path}\r\n");
        assert!(head.contains(&to), "{path}: {head}");
        assert_eq!(head.contains("Allow-Origin: *"), path != "/live", "{head}");
        assert!(
            !head.contains("Strict-Transport"),
            "over plain HTTP: {head}"
        );
        // A name that isn't ours is not sent anywhere.
        let mut s = TcpStream::connect(srv.plain).await.unwrap();
        let head = ask(&mut s, &request(&path, "evil.test")).await;
        assert!(head.starts_with("HTTP/1.1 403 "), "{path}: {head}");
        // Followed, it is served.
        let mut s = connect(&srv, &client).await;
        let head = ask(&mut s, &request(&path, &format!("localhost:{port}"))).await;
        assert!(head.starts_with("HTTP/1.1 20"), "{path}: {head}");
        assert!(head.contains(hsts), "{path}: {head}");
    }
    for path in channels("/auto") {
        let mut s = connect(&srv, &client).await;
        let head = ask(&mut s, &request(&path, "localhost")).await;
        assert!(head.starts_with("HTTP/1.1 403 "), "{path}: {head}");
        assert!(head.contains(hsts), "{path}: {head}");
        let mut s = TcpStream::connect(srv.plain).await.unwrap();
        let head = ask(&mut s, &request(&path, "localhost")).await;
        assert!(head.starts_with("HTTP/1.1 20"), "{path}: {head}");
        assert!(!head.contains("Strict-Transport"), "{path}: {head}");
    }
    // The other pages: HSTS for the named host, over HTTPS.
    for (path, host, sent) in [
        ("/", "localhost", true),
        ("/status-json.xsl", "localhost", true),
        ("/nothing", "localhost", true),
        ("/", "other.test", false),
    ] {
        let mut s = connect(&srv, &client).await;
        let head = ask(&mut s, &request(path, host)).await;
        assert_eq!(head.contains(hsts), sent, "{path} {host}: {head}");
    }
    a.abort();
    b.abort();
}
