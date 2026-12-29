//! A listener's connection, plain or TLS.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::client::Resumption;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// A stalling listener's receive buffer (the kernel doubles it): well under a second of audio.
const STALL_RECV_BUFFER: u32 = 4096;

/// How to speak TLS with the server.
pub struct Tls {
    connector: TlsConnector,
    name: ServerName<'static>,
}

impl Tls {
    /// Trusts the certificates in `ca` only. Every handshake is a full one, as with listeners
    /// that were never here before.
    pub fn new(ca: &Path, host: &str) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca).context("cannot read --ca")? {
            roots.add(cert.context("cannot read --ca")?)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            name: ServerName::try_from(host.to_owned()).context("bad host name")?,
        })
    }
}

pub enum Conn {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Conn {
    pub async fn open(addr: &str, tls: Option<&Tls>, small_buffer: bool) -> io::Result<Self> {
        let tcp = if small_buffer {
            connect_small(addr).await?
        } else {
            TcpStream::connect(addr).await?
        };
        Ok(match tls {
            None => Self::Plain(tcp),
            Some(t) => Self::Tls(Box::new(t.connector.connect(t.name.clone(), tcp).await?)),
        })
    }

    /// Dropping it before it is done loses nothing.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    pub async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(bytes).await,
            Self::Tls(s) => {
                s.write_all(bytes).await?;
                s.flush().await
            }
        }
    }

    /// Closing it resets the connection.
    pub fn close_with_reset(&self) {
        let tcp = match self {
            Self::Plain(s) => s,
            Self::Tls(s) => s.get_ref().0,
        };
        let _ = tcp.set_zero_linger();
    }
}

async fn connect_small(addr: &str) -> io::Result<TcpStream> {
    let addr: SocketAddr = tokio::net::lookup_host(addr)
        .await?
        .next()
        .ok_or(io::ErrorKind::AddrNotAvailable)?;
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // Before connecting: the window offered to the server depends on it.
    socket.set_recv_buffer_size(STALL_RECV_BUFFER)?;
    socket.connect(addr).await
}
