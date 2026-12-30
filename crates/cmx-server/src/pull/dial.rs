//! From a relay's settings to a stream: connection, TLS, request, redirects, and the head of the
//! answer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use cmx_core::config::{RelayConfig, RelayUrl};
use cmx_icy::chunked::ChunkedDecoder;
use cmx_icy::request::HeadLimits;
use cmx_icy::response::{BodyFraming, ResponseError, ResponseHead, parse_head};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::metrics::RelayFailure;
use crate::session::{End, write};

/// Time for looking up the host name.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for connecting to one address of it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Most addresses tried.
const MAX_ADDRESSES: usize = 6;
/// Time for the TLS handshake, and for the whole head of the answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 3;

/// Why there is no stream. Shown in the log: never with the query of a URL.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error("cannot find the host: {0}")]
    Lookup(std::io::Error),
    #[error("cannot connect: {0}")]
    Connect(std::io::Error),
    #[error("cannot read the system's certificate authorities")]
    NoAuthorities,
    #[error("no secure connection: {0}")]
    Tls(std::io::Error),
    #[error("no answer in time")]
    Timeout,
    #[error("connection closed before an answer")]
    NoAnswer,
    #[error("bad answer: {0}")]
    Answer(#[from] ResponseError),
    #[error("the server answered {0}{explained}", explained = explain(*.0))]
    Status(u16),
    #[error("the server redirects {0}")]
    Redirect(&'static str),
    #[error("the URL gives a playlist; use the stream's own URL, which is inside it")]
    Playlist,
    #[error("the URL gives a web page or text ({0}), not audio")]
    NotAudio(String),
    #[error("{}", .0.as_str())]
    Ended(End),
    #[error("no audio within reconnect_grace")]
    NoAudio,
}

impl Failure {
    pub(super) fn kind(&self) -> RelayFailure {
        match self {
            Self::Lookup(_) | Self::Connect(_) | Self::NoAuthorities | Self::Tls(_) => {
                RelayFailure::Connect
            }
            Self::Status(_) => RelayFailure::Refused,
            Self::Ended(_) | Self::NoAudio => RelayFailure::Ended,
            _ => RelayFailure::Answer,
        }
    }
}

fn explain(status: u16) -> &'static str {
    match status {
        401 => " (it asks for a login, or refuses this one)",
        403 => " (refused, or it has all the listeners it takes)",
        404 => " (no such stream, or it is off air)",
        503 => " (it is full, or not ready)",
        _ => "",
    }
}

/// Everything a relay connects with.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Settings {
    pub(super) relay: RelayConfig,
    /// Ready for the request.
    authorization: Option<String>,
}

impl Settings {
    /// `env` looks up the password. Without one the relay logs in to nothing (a warning when the
    /// config was read says so).
    pub(super) fn new(relay: &RelayConfig, env: &dyn Fn(&str) -> Option<String>) -> Self {
        let password = relay.password_env.as_deref().and_then(env);
        let authorization = relay
            .username
            .as_deref()
            .zip(password.filter(|p| !p.is_empty()))
            .map(|(user, password)| cmx_icy::auth::basic(user, &password));
        Self {
            relay: relay.clone(),
            authorization,
        }
    }

    /// The login, if `url` is on the server that the config names: a redirect must not take the
    /// password elsewhere. HTTPS on its usual port is that server too.
    fn authorization_for(&self, url: &RelayUrl) -> Option<&str> {
        let own = &self.relay.url;
        let same = url.is_https() == own.is_https() && url.port() == own.port();
        let secured = url.is_https() && url.port() == 443;
        (url.host() == own.host() && (same || secured))
            .then_some(self.authorization.as_deref())
            .flatten()
    }
}

/// The authorities that `https://` servers are checked against: the system's, read when first
/// needed and after each config reload.
#[derive(Default)]
pub(crate) struct Authorities {
    /// Trusted as well (tests).
    pub(crate) extra: Vec<CertificateDer<'static>>,
    client: Mutex<Option<Arc<ClientConfig>>>,
}

impl Authorities {
    pub(super) fn forget(&self) {
        *self.client.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    async fn client(&self) -> Result<Arc<ClientConfig>, Failure> {
        let known = self
            .client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(client) = known {
            return Ok(client);
        }
        let found = tokio::task::spawn_blocking(rustls_native_certs::load_native_certs)
            .await
            .map_err(|_| Failure::NoAuthorities)?;
        for e in &found.errors {
            tracing::debug!(error = %e, "a certificate authority of the system can't be read");
        }
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(found.certs.into_iter().chain(self.extra.iter().cloned()));
        if roots.is_empty() {
            return Err(Failure::NoAuthorities);
        }
        let mut client = ClientConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Failure::Tls(std::io::Error::other(e)))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = Arc::new(client);
        *self.client.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&client));
        Ok(client)
    }
}

/// A connection, encrypted or not.
pub(super) trait Connection: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Connection for T {}

/// A connection whose stream is about to start.
pub(super) struct Upstream {
    pub(super) stream: Box<dyn Connection>,
    pub(super) head: ResponseHead,
    pub(super) metaint: Option<usize>,
    /// Bytes after the head.
    pub(super) pending: BytesMut,
}

/// Asks for the stream, wherever redirects lead.
pub(super) async fn dial(
    settings: &Settings,
    authorities: &Authorities,
) -> Result<Upstream, Failure> {
    let mut url = settings.relay.url.clone();
    // Where a redirect may lead: from a server on the internet not into the private network.
    let mut anywhere = true;
    for _ in 0..=MAX_REDIRECTS {
        let (stream, address) = open(&url, authorities, anywhere).await?;
        anywhere = anywhere && !is_public(address);
        let (stream, head, pending) =
            request(stream, &url, settings.authorization_for(&url)).await?;
        match head.status {
            200 => {
                check_type(&head)?;
                return Ok(Upstream {
                    metaint: head.metaint()?,
                    stream,
                    head,
                    pending,
                });
            }
            301 | 302 | 303 | 307 | 308 => {
                let next = head
                    .header_str("location")
                    .and_then(|to| url.join(to).ok())
                    .ok_or(Failure::Redirect("without a usable URL"))?;
                if url.is_https() && !next.is_https() {
                    return Err(Failure::Redirect("from https:// to http://"));
                }
                tracing::debug!(from = %url, to = %next, "relay redirected");
                url = next;
            }
            status => return Err(Failure::Status(status)),
        }
    }
    Err(Failure::Redirect("too many times"))
}

/// True for an address on the internet, not in a private network or on this machine.
fn is_public(address: IpAddr) -> bool {
    let v4 = |a: Ipv4Addr| {
        let [first, second, third, _] = a.octets();
        !(a.is_private()
            || a.is_loopback()
            || a.is_link_local()
            || a.is_multicast()
            || first == 0
            || first >= 240
            || (first == 100 && second & 0xC0 == 64) // carrier-grade NAT
            || (first == 192 && second == 0 && third == 0)
            || (first == 198 && second & 0xFE == 18))
    };
    let embedded = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        v4(Ipv4Addr::new(a, b, c, d))
    };
    match address {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => match a.segments() {
            // An IPv4 address inside: mapped or compatible, NAT64, 6to4.
            [0, 0, 0, 0, 0, 0 | 0xFFFF, h, l] if a != Ipv6Addr::LOCALHOST => embedded(h, l),
            [0x64, 0xFF9B, 0, 0, 0, 0, h, l] | [0x2002, h, l, ..] => embedded(h, l),
            // Only this block is in use on the internet.
            [first, ..] => first & 0xE000 == 0x2000,
        },
    }
}

/// Connects, to a public address unless `anywhere`. Returns the address too.
async fn open(
    url: &RelayUrl,
    authorities: &Authorities,
    anywhere: bool,
) -> Result<(Box<dyn Connection>, IpAddr), Failure> {
    let addresses = timeout(
        LOOKUP_TIMEOUT,
        tokio::net::lookup_host((url.host(), url.port())),
    )
    .await
    .map_err(|_| Failure::Lookup(std::io::ErrorKind::TimedOut.into()))?
    .map_err(Failure::Lookup)?;
    let mut last = std::io::Error::from(std::io::ErrorKind::NotFound);
    let mut open = None;
    let mut refused = false;
    for address in addresses.take(MAX_ADDRESSES) {
        if !anywhere && !is_public(address.ip()) {
            refused = true;
            continue;
        }
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                open = Some((stream, address.ip()));
                break;
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = std::io::ErrorKind::TimedOut.into(),
        }
    }
    let Some((stream, address)) = open else {
        return Err(if refused {
            Failure::Redirect("to an address in a private network")
        } else {
            Failure::Connect(last)
        });
    };
    if !url.is_https() {
        return Ok((Box::new(stream), address));
    }
    let name = ServerName::try_from(url.host().to_owned())
        .map_err(|e| Failure::Tls(std::io::Error::other(e)))?;
    let client = authorities.client().await?;
    let secured = timeout(
        ANSWER_TIMEOUT,
        TlsConnector::from(client).connect(name, stream),
    );
    match secured.await {
        Ok(Ok(stream)) => Ok((Box::new(stream), address)),
        Ok(Err(e)) => Err(Failure::Tls(e)),
        Err(_) => Err(Failure::Timeout),
    }
}

/// Sends the request and reads the head of the answer, and maybe some of what follows.
async fn request(
    mut stream: Box<dyn Connection>,
    url: &RelayUrl,
    authorization: Option<&str>,
) -> Result<(Box<dyn Connection>, ResponseHead, BytesMut), Failure> {
    let login = authorization.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
    let request = head("GET", url, &format!("Icy-MetaData: 1\r\n{login}"));
    if !write(&mut stream, request.as_bytes()).await {
        return Err(Failure::NoAnswer);
    }
    answer(stream).await
}

/// The head of a request; `more`: whole lines.
fn head(method: &str, url: &RelayUrl, more: &str) -> String {
    format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Castomatrix/{}\r\nAccept: */*\r\n\
         {more}Connection: close\r\n\r\n",
        url.target(),
        url.authority(),
        env!("CARGO_PKG_VERSION"),
    )
}

/// The largest answer that [`fetch`] takes.
const MAX_ANSWER: usize = 1024 * 1024;
/// For the whole answer.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// One request to a web API, with JSON or nothing as its body: the status and the body of the
/// answer. Redirects are not followed.
pub(crate) async fn fetch(
    url: &RelayUrl,
    method: &str,
    authorization: &str,
    body: Option<&str>,
    authorities: &Authorities,
) -> Result<(u16, Vec<u8>), Failure> {
    let (mut stream, _) = open(url, authorities, true).await?;
    let mut more = format!("Authorization: {authorization}\r\n");
    if let Some(body) = body {
        more += &format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    let request = head(method, url, &more) + body.unwrap_or_default();
    if !write(&mut stream, request.as_bytes()).await {
        return Err(Failure::NoAnswer);
    }
    let (mut stream, head, mut got) = answer(stream).await?;
    let mut decoder = ChunkedDecoder::new();
    let mut out = BytesMut::new();
    let read = async {
        loop {
            match head.body {
                BodyFraming::Chunked => {
                    if decoder.decode(&got.split(), &mut out).is_err() {
                        return Err(Failure::NoAnswer);
                    }
                    if decoder.is_done() {
                        return Ok(());
                    }
                }
                BodyFraming::Length(n) => {
                    out.extend_from_slice(&got.split());
                    if out.len() as u64 >= n {
                        return Ok(());
                    }
                }
                BodyFraming::UntilClose => out.extend_from_slice(&got.split()),
            }
            if out.len() > MAX_ANSWER {
                return Err(Failure::NoAnswer);
            }
            match stream.read_buf(&mut got).await {
                Ok(n) if n > 0 => {}
                Ok(_) if head.body == BodyFraming::UntilClose => return Ok(()),
                _ => return Err(Failure::NoAnswer),
            }
        }
    };
    timeout(FETCH_TIMEOUT, read)
        .await
        .map_err(|_| Failure::Timeout)??;
    Ok((head.status, out.to_vec()))
}

/// Reads the head of an answer.
async fn answer(
    mut stream: Box<dyn Connection>,
) -> Result<(Box<dyn Connection>, ResponseHead, BytesMut), Failure> {
    let mut pending = BytesMut::new();
    let limits = HeadLimits::default();
    let head = timeout(ANSWER_TIMEOUT, async {
        loop {
            match stream.read_buf(&mut pending).await {
                Ok(n) if n > 0 => {}
                _ => return Err(Failure::NoAnswer),
            }
            if let Some((head, used)) = parse_head(&pending, &limits)? {
                let _ = pending.split_to(used);
                return Ok(head);
            }
        }
    })
    .await
    .map_err(|_| Failure::Timeout)??;
    Ok((stream, head, pending))
}

/// Refuses what is surely no audio, with a reason that helps. Anything else is for the codec
/// detection, which looks at the bytes.
fn check_type(head: &ResponseHead) -> Result<(), Failure> {
    let kind = head.header_str("content-type").unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let kind = kind.to_ascii_lowercase();
    let playlist = ["mpegurl", "scpls", "pls+xml", "xspf"];
    if playlist.iter().any(|p| kind.contains(p)) {
        Err(Failure::Playlist)
    } else if kind.starts_with("text/") || kind == "application/json" {
        Err(Failure::NotAudio(cmx_meta::sanitize(&kind)))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        for a in [
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.0.1",
            "198.19.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
    }

    #[tokio::test]
    async fn a_public_server_cannot_send_us_into_the_private_network() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}/", l.local_addr().unwrap().port());
        let url: RelayUrl = url.parse().unwrap();
        let authorities = Authorities::default();
        assert!(open(&url, &authorities, true).await.is_ok());
        let _ = l.accept().await.unwrap();
        let refused = open(&url, &authorities, false).await.err().unwrap();
        assert!(matches!(refused, Failure::Redirect(_)), "{refused}");
        let nobody = timeout(Duration::from_millis(100), l.accept()).await;
        assert!(nobody.is_err(), "not even connected");
    }

    #[test]
    fn the_login_stays_with_its_server() {
        let settings = |url: &str| {
            let relay = RelayConfig {
                url: url.parse().unwrap(),
                username: Some("u".into()),
                password_env: Some("PW".into()),
                on_demand: false,
                reconnect_grace: cmx_core::config::Duration::from_secs(1),
            };
            Settings::new(&relay, &|_| Some("p".into()))
        };
        let http = settings("http://radio.example:8000/a");
        let sent = |s: &Settings, url: &str| s.authorization_for(&url.parse().unwrap()).is_some();
        assert!(sent(&http, "http://radio.example:8000/b"));
        assert!(sent(&http, "https://RADIO.example/b"));
        for other in [
            "http://radio.example/b",
            "https://radio.example:8000/b",
            "http://evil.example:8000/a",
            "http://sub.radio.example:8000/a",
        ] {
            assert!(!sent(&http, other), "{other}");
        }
        assert!(!sent(
            &settings("https://radio.example/a"),
            "http://radio.example/a"
        ));
        let none = Settings::new(&http.relay, &|_| None);
        assert!(!sent(&none, "http://radio.example:8000/a"));
    }
}
