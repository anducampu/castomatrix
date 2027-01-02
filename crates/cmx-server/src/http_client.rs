//! Requests to other servers: for relays ([`crate::pull`]), the API of a DNS provider, and a
//! station's own backend.
//!
//! Connects, checks certificates against the system's authorities, and reads answers of a limited
//! size. Redirects are left to the caller.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use cmx_core::config::RelayUrl;
use cmx_core::config::net::is_public;
use cmx_icy::chunked::{ChunkedDecoder, Progress};
use cmx_icy::request::HeadLimits;
use cmx_icy::response::{BodyFraming, ResponseError, ResponseHead, parse_head};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;

use crate::session::write;

/// Time for looking up the host name.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for connecting to one address of it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Most addresses tried.
const MAX_ADDRESSES: usize = 6;
/// Time for the TLS handshake, and for the whole head of the answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// Why there is no answer. Shown in the log: never with the query of a URL.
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
    #[error("{}", .0.broken())]
    OutOfReach(Reach),
    #[error("no answer in time")]
    Timeout,
    #[error("connection closed before an answer")]
    NoAnswer,
    #[error("bad answer: {0}")]
    Answer(#[from] ResponseError),
}

impl Failure {
    /// The server isn't there, whatever it is asked.
    pub(crate) fn is_unreachable(&self) -> bool {
        matches!(
            self,
            Self::Lookup(_) | Self::Connect(_) | Self::NoAuthorities | Self::Tls(_)
        )
    }
}

/// Where a request may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Anywhere,
    /// Only to the internet: a server there sent us on.
    Public,
    /// Only this machine and private networks: what is sent is for nobody else's eyes.
    Private,
}

impl Reach {
    fn allows(self, address: IpAddr) -> bool {
        match self {
            Self::Anywhere => true,
            Self::Public => is_public(address),
            Self::Private => !is_public(address),
        }
    }

    fn broken(self) -> &'static str {
        match self {
            Self::Anywhere => "no usable address",
            Self::Public => "the server redirects to an address in a private network",
            Self::Private => {
                "http:// leads to an address on the internet, where nothing must go unencrypted; use https://"
            }
        }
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
    pub(crate) fn forget(&self) {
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
pub(crate) trait Connection: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Connection for T {}

/// Connects to `url`, if its address is one that `reach` allows. Returns the address too.
pub(crate) async fn open(
    url: &RelayUrl,
    authorities: &Authorities,
    reach: Reach,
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
        if !reach.allows(address.ip()) {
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
            Failure::OutOfReach(reach)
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

/// The head of a request; `more`: whole lines. `keep`: another request may follow.
pub(crate) fn head(method: &str, url: &RelayUrl, more: &str, keep: bool) -> String {
    format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Castomatrix/{}\r\nAccept: */*\r\n\
         {more}Connection: {}\r\n\r\n",
        url.target(),
        url.authority(),
        env!("CARGO_PKG_VERSION"),
        if keep { "keep-alive" } else { "close" },
    )
}

/// The largest answer that [`fetch`] takes.
const MAX_ANSWER: usize = 1024 * 1024;
/// For the whole answer.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// One request to a web API, with JSON or nothing as its body: the status and the body of the
/// answer.
pub(crate) async fn fetch(
    url: &RelayUrl,
    method: &str,
    authorization: &str,
    body: Option<&str>,
    authorities: &Authorities,
) -> Result<(u16, Vec<u8>), Failure> {
    let (mut stream, _) = open(url, authorities, Reach::Anywhere).await?;
    let mut more = format!("Authorization: {authorization}\r\n");
    if let Some(body) = body {
        more += &format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    let request = head(method, url, &more, false) + body.unwrap_or_default();
    if !write(&mut stream, request.as_bytes()).await {
        return Err(Failure::NoAnswer);
    }
    let (mut stream, head, got) = answer(stream).await?;
    let read = read_body(&mut stream, head.body, got, MAX_ANSWER);
    let (body, _) = timeout(FETCH_TIMEOUT, read)
        .await
        .map_err(|_| Failure::Timeout)??;
    Ok((head.status, body.to_vec()))
}

/// The body of an answer, of at most `most` bytes, of which `got` came with the head. Also whether the
/// server sent just this, so that the connection can take another request.
async fn read_body(
    stream: &mut dyn Connection,
    framing: BodyFraming,
    mut got: BytesMut,
    most: usize,
) -> Result<(BytesMut, bool), Failure> {
    let mut decoder = ChunkedDecoder::new();
    let mut out = BytesMut::new();
    loop {
        match framing {
            BodyFraming::Chunked => {
                let got = got.split();
                match decoder.decode(&got, &mut out) {
                    Ok(Progress::Done { used }) if out.len() <= most => {
                        return Ok((out, used == got.len()));
                    }
                    Ok(_) => {}
                    Err(_) => return Err(Failure::NoAnswer),
                }
            }
            _ => out.extend_from_slice(&got.split()),
        }
        if out.len() > most {
            return Err(Failure::NoAnswer);
        }
        if let BodyFraming::Length(n) = framing
            && out.len() as u64 >= n
        {
            let exact = out.len() as u64 == n;
            return Ok((out, exact));
        }
        match stream.read_buf(&mut got).await {
            Ok(n) if n > 0 => {}
            Ok(_) if framing == BodyFraming::UntilClose => return Ok((out, false)),
            _ => return Err(Failure::NoAnswer),
        }
    }
}

/// For the body of an answer that doesn't matter.
const REST: Duration = Duration::from_millis(500);
/// Most connections kept for the next request.
const KEEP: usize = 4;
/// How long one is kept. Servers close them after some seconds themselves.
const KEEP_FOR: Duration = Duration::from_secs(4);

struct Idle {
    stream: Box<dyn Connection>,
    since: Instant,
}

/// Sends requests to one URL, over the same connections if the server keeps them open. Each can be sent
/// twice: if a kept connection breaks, nobody knows whether the server has seen it.
pub(crate) struct Client {
    url: RelayUrl,
    authorities: Arc<Authorities>,
    idle: Mutex<Vec<Idle>>,
}

impl Client {
    pub(crate) fn new(url: RelayUrl, authorities: Arc<Authorities>) -> Self {
        Self {
            url,
            authorities,
            idle: Mutex::default(),
        }
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<Idle>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A `POST`. `headers`: whole lines. An answer of more than `most` bytes is an error. The caller
    /// limits the time. Unencrypted only to this machine and private networks.
    pub(crate) async fn post(
        &self,
        headers: &str,
        body: &[u8],
        most: usize,
    ) -> Result<(ResponseHead, BytesMut), Failure> {
        let more = format!("{headers}Content-Length: {}\r\n", body.len());
        let request = [head("POST", &self.url, &more, true).as_bytes(), body].concat();
        if let Some(stream) = self.kept().await {
            match self.exchange(stream, &request, most, FETCH_TIMEOUT).await {
                Err(Failure::NoAnswer) => {}
                answer => return answer.and_then(|(head, body)| Ok((head, body?))),
            }
        }
        let stream = self.connect().await?;
        let (head, body) = self.exchange(stream, &request, most, FETCH_TIMEOUT).await?;
        Ok((head, body?))
    }

    /// The same, if only the status of the answer counts: its body may be anything.
    pub(crate) async fn tell(&self, headers: &str, body: &[u8]) -> Result<ResponseHead, Failure> {
        let more = format!("{headers}Content-Length: {}\r\n", body.len());
        let request = [head("POST", &self.url, &more, true).as_bytes(), body].concat();
        if let Some(stream) = self.kept().await {
            match self.exchange(stream, &request, MAX_ANSWER, REST).await {
                Err(Failure::NoAnswer) => {}
                answer => return answer.map(|(head, _)| head),
            }
        }
        let stream = self.connect().await?;
        let answer = self.exchange(stream, &request, MAX_ANSWER, REST).await;
        answer.map(|(head, _)| head)
    }

    async fn connect(&self) -> Result<Box<dyn Connection>, Failure> {
        let reach = if self.url.is_https() {
            Reach::Anywhere
        } else {
            Reach::Private
        };
        Ok(open(&self.url, &self.authorities, reach).await?.0)
    }

    /// The same over a connection of its own, so that it is never sent twice. Of the answer only the head
    /// counts; the rest is read by the way, as some servers stop a script whose client has gone.
    pub(crate) async fn post_alone(
        &self,
        headers: &str,
        body: &[u8],
    ) -> Result<ResponseHead, Failure> {
        let more = format!("{headers}Content-Length: {}\r\n", body.len());
        let request = [head("POST", &self.url, &more, false).as_bytes(), body].concat();
        let mut stream = self.connect().await?;
        if !write(&mut stream, &request).await {
            return Err(Failure::NoAnswer);
        }
        let (mut stream, head, got) = answer(stream).await?;
        let framing = head.body;
        tokio::spawn(async move {
            let rest = read_body(&mut stream, framing, got, MAX_ANSWER);
            let _ = timeout(ANSWER_TIMEOUT, rest).await;
        });
        Ok(head)
    }

    /// A connection from before that is still open.
    async fn kept(&self) -> Option<Box<dyn Connection>> {
        loop {
            let mut idle = self.idle().pop()?;
            if idle.since.elapsed() >= KEEP_FOR {
                continue;
            }
            // Closed, or something came that nobody asked for: not this one. Nothing to read: good.
            let mut byte = [0; 1];
            let look = timeout(Duration::ZERO, idle.stream.read(&mut byte));
            if look.await.is_err() {
                return Some(idle.stream);
            }
        }
    }

    /// The head of the answer, and its body if that could be read in time.
    async fn exchange(
        &self,
        mut stream: Box<dyn Connection>,
        request: &[u8],
        most: usize,
        time: Duration,
    ) -> Result<(ResponseHead, Result<BytesMut, Failure>), Failure> {
        if !write(&mut stream, request).await {
            return Err(Failure::NoAnswer);
        }
        let (mut stream, head, got) = answer(stream).await?;
        let framing = match head.body {
            // These never have a body (RFC 9110, 15.3.5), so nothing says how long it is.
            BodyFraming::UntilClose if matches!(head.status, 204 | 304) => BodyFraming::Length(0),
            as_it_says => as_it_says,
        };
        let body = timeout(time, read_body(&mut stream, framing, got, most)).await;
        let (body, clean) = match body.unwrap_or(Err(Failure::Timeout)) {
            Ok(read) => read,
            Err(e) => return Ok((head, Err(e))),
        };
        let closes = head
            .header_str("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
        if clean && !closes {
            let since = Instant::now();
            let mut idle = self.idle();
            idle.retain(|i| i.since.elapsed() < KEEP_FOR);
            if idle.len() < KEEP {
                idle.push(Idle { stream, since });
            }
        }
        Ok((head, Ok(body)))
    }
}

/// Reads the head of an answer.
pub(crate) async fn answer(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_public_server_cannot_send_us_into_the_private_network() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}/", l.local_addr().unwrap().port());
        let url: RelayUrl = url.parse().unwrap();
        let authorities = Authorities::default();
        assert!(open(&url, &authorities, Reach::Anywhere).await.is_ok());
        let _ = l.accept().await.unwrap();
        let refused = open(&url, &authorities, Reach::Public).await.err().unwrap();
        assert!(matches!(refused, Failure::OutOfReach(_)), "{refused}");
        let nobody = timeout(Duration::from_millis(100), l.accept()).await;
        assert!(nobody.is_err(), "not even connected");
    }
}
