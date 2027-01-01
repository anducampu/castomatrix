//! Requests to other servers: for relays ([`crate::pull`]), the API of a DNS provider, and a
//! station's own backend.
//!
//! Connects, checks certificates against the system's authorities, and reads answers of a limited
//! size. Redirects are left to the caller.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::BytesMut;
use cmx_core::config::RelayUrl;
use cmx_icy::chunked::ChunkedDecoder;
use cmx_icy::request::HeadLimits;
use cmx_icy::response::{BodyFraming, ResponseError, ResponseHead, parse_head};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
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

/// Where a request may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Anywhere,
    /// Only to the internet: a server there sent us on.
    Public,
}

impl Reach {
    fn allows(self, address: IpAddr) -> bool {
        match self {
            Self::Anywhere => true,
            Self::Public => is_public(address),
        }
    }

    fn broken(self) -> &'static str {
        match self {
            Self::Anywhere => "no usable address",
            Self::Public => "the server redirects to an address in a private network",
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

/// True for an address on the internet, not in a private network or on this machine.
pub(crate) fn is_public(address: IpAddr) -> bool {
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

/// The head of a request; `more`: whole lines.
pub(crate) fn head(method: &str, url: &RelayUrl, more: &str) -> String {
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
    let request = head(method, url, &more) + body.unwrap_or_default();
    if !write(&mut stream, request.as_bytes()).await {
        return Err(Failure::NoAnswer);
    }
    let (mut stream, head, got) = answer(stream).await?;
    let read = read_body(&mut stream, head.body, got, MAX_ANSWER);
    let body = timeout(FETCH_TIMEOUT, read)
        .await
        .map_err(|_| Failure::Timeout)??;
    Ok((head.status, body.to_vec()))
}

/// The body of an answer, of at most `most` bytes, of which `got` came with the head.
async fn read_body(
    stream: &mut dyn Connection,
    framing: BodyFraming,
    mut got: BytesMut,
    most: usize,
) -> Result<BytesMut, Failure> {
    let mut decoder = ChunkedDecoder::new();
    let mut out = BytesMut::new();
    loop {
        match framing {
            BodyFraming::Chunked => {
                if decoder.decode(&got.split(), &mut out).is_err() {
                    return Err(Failure::NoAnswer);
                }
            }
            _ => out.extend_from_slice(&got.split()),
        }
        if out.len() > most {
            return Err(Failure::NoAnswer);
        }
        match framing {
            BodyFraming::Chunked if decoder.is_done() => return Ok(out),
            BodyFraming::Length(n) if out.len() as u64 >= n => return Ok(out),
            _ => {}
        }
        match stream.read_buf(&mut got).await {
            Ok(n) if n > 0 => {}
            Ok(_) if framing == BodyFraming::UntilClose => return Ok(out),
            _ => return Err(Failure::NoAnswer),
        }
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
        assert!(open(&url, &authorities, Reach::Anywhere).await.is_ok());
        let _ = l.accept().await.unwrap();
        let refused = open(&url, &authorities, Reach::Public).await.err().unwrap();
        assert!(matches!(refused, Failure::OutOfReach(_)), "{refused}");
        let nobody = timeout(Duration::from_millis(100), l.accept()).await;
        assert!(nobody.is_err(), "not even connected");
    }
}
