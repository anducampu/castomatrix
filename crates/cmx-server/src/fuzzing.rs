//! Ways in for the fuzz targets (`fuzz/`) to parsers that are private to this crate. Compiled only
//! for fuzzing (`--cfg fuzzing`, which cargo-fuzz sets), so they are not part of any other build.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use cmx_core::config::Cidr;
use cmx_icy::request::RequestHead;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;

use crate::conn::Peer;
use crate::proxy::Trust;
use crate::tls::stream::TlsStream;

/// The handshake, then the connection as the server reads and writes it.
pub async fn accept_tls<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    config: Arc<ServerConfig>,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin> {
    TlsStream::accept(io, config, &Semaphore::new(1)).await
}

/// Whom a request connected from `peer` is counted as, with these trusted proxies.
pub fn client(peer: SocketAddr, nets: &[Cidr], cloudflare: &[Cidr], head: &RequestHead) -> IpAddr {
    let trust = Trust::for_fuzzing(nets, cloudflare);
    match trust.resolve(Peer::Tcp(peer), head) {
        Peer::Forwarded { client, .. } => client,
        _ => peer.ip(),
    }
}

/// Whether an answer of a mount's callback lets somebody in.
pub fn callback_allows(status: u16, body: &[u8]) -> bool {
    matches!(
        crate::callback::read_answer(status, body),
        Ok(crate::callback::Verdict::Yes(..))
    )
}
