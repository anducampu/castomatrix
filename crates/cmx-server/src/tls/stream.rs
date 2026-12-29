//! A connection that speaks TLS: the socket and the `rustls` state, in a type of our own, so that a
//! listener can take both apart and move to its shard.

use std::io::{self, IoSlice, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Semaphore;

use crate::listen::group::{SendNow, TryWrite};
use crate::sockopt::{ListenerTuning, Tune};
use crate::wire::{MAX_SLICES, Wire};

/// The most plaintext taken by one write: one TLS record. More is taken only once the socket has
/// all of it, so a slow client never has more than this encrypted and waiting.
const MAX_RECORD: usize = 16 * 1024;

/// See the module's description.
pub(crate) struct TlsStream<S> {
    io: S,
    // Boxed: it is over a kilobyte, and moves with the listener.
    conn: Box<ServerConnection>,
    /// Encrypted bytes the socket has taken so far.
    taken: u64,
    closing: bool,
}

impl<S> std::fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsStream").finish_non_exhaustive()
    }
}

/// The socket as `rustls` wants it: `WouldBlock` where the task has to wait.
struct Blocking<'a, 'b, S> {
    io: &'a mut S,
    cx: &'a mut Context<'b>,
}

fn block<T>(poll: Poll<io::Result<T>>) -> io::Result<T> {
    match poll {
        Poll::Ready(result) => result,
        Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
    }
}

impl<S: AsyncRead + Unpin> Read for Blocking<'_, '_, S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut out = ReadBuf::new(out);
        block(Pin::new(&mut *self.io).poll_read(self.cx, &mut out))?;
        Ok(out.filled().len())
    }
}

impl<S: AsyncWrite + Unpin> Write for Blocking<'_, '_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        block(Pin::new(&mut *self.io).poll_write(self.cx, buf))
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        block(Pin::new(&mut *self.io).poll_write_vectored(self.cx, bufs))
    }
    fn flush(&mut self) -> io::Result<()> {
        block(Pin::new(&mut *self.io).poll_flush(self.cx))
    }
}

/// What the peer sent is not TLS, or breaks its rules.
fn broken(e: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl<S> TlsStream<S> {
    /// The same connection on another kind of socket.
    pub(crate) fn try_map_io<T, E>(
        self,
        f: impl FnOnce(S) -> Result<T, E>,
    ) -> Result<TlsStream<T>, E> {
        Ok(TlsStream {
            io: f(self.io)?,
            conn: self.conn,
            taken: self.taken,
            closing: self.closing,
        })
    }
}

impl<S: Tune> Tune for TlsStream<S> {
    fn tune_listener(&self, t: &ListenerTuning) {
        self.io.tune_listener(t);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// True if the client is a certificate authority that only checks a certificate (RFC 8737).
    pub(crate) fn is_challenge(&self) -> bool {
        self.conn.alpn_protocol() == Some(super::challenge::ALPN)
    }

    /// Does the handshake. `turns` limits how many are computed before other tasks of the thread
    /// get their turn; a place is held only while computing, never while waiting for the client,
    /// so clients that stall take none. The caller limits the time.
    pub(crate) async fn accept(
        io: S,
        config: Arc<ServerConfig>,
        turns: &Semaphore,
    ) -> io::Result<Self> {
        let mut s = Self {
            io,
            conn: Box::new(ServerConnection::new(config).map_err(broken)?),
            taken: 0,
            closing: false,
        };
        while s.conn.is_handshaking() {
            // Both at once: a client may not read before it has sent what it has to send.
            let received = std::future::poll_fn(|cx| match s.poll_send(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => s.poll_receive(cx),
            });
            if received.await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            // Only fails once closed, which this one never is.
            let turn = turns.acquire().await.map_err(io::Error::other)?;
            let processed = s.conn.process_new_packets();
            drop(turn);
            if let Err(e) = processed {
                // Tells the client why, if the socket has room for it.
                let _ = std::future::poll_fn(|cx| Poll::Ready(s.poll_send(cx))).await;
                return Err(broken(e));
            }
        }
        // Not waited for: the client may be done and wait for us in turn (session tickets in TLS
        // 1.3). What the socket has no room for goes out with the next read or write.
        if let Poll::Ready(sent) = std::future::poll_fn(|cx| Poll::Ready(s.poll_send(cx))).await {
            sent?;
        }
        Ok(s)
    }
}

impl<S: AsyncRead + Unpin> TlsStream<S> {
    /// Takes encrypted bytes from the socket; 0: there are no more.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut io = Blocking {
            io: &mut self.io,
            cx,
        };
        match self.conn.read_tls(&mut io) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            result => Poll::Ready(result),
        }
    }
}

impl<S: AsyncWrite + Unpin> TlsStream<S> {
    /// Gives the socket what is encrypted; ready once it has taken everything.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.conn.wants_write() {
            let mut io = Blocking {
                io: &mut self.io,
                cx,
            };
            match self.conn.write_tls(&mut io) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => self.taken += n as u64,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Encrypts with `write` once nothing is waiting any more, and starts sending.
    fn poll_encrypt(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(&mut rustls::Writer<'_>) -> io::Result<usize>,
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_send(cx))?;
        let n = write(&mut self.conn.writer())?;
        // Taken: from here on the rest is `poll_flush`'s, or the next write's.
        match self.poll_send(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(n)),
        }
    }
}

impl<S> Wire for TlsStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn taken(&self) -> u64 {
        self.taken
    }

    fn has_unsent(&self) -> bool {
        self.conn.wants_write()
    }
}

/// The socket as `rustls` wants it, for writes that never wait.
struct Now<'a, S>(&'a S);

impl<S: TryWrite> Write for Now<'_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_send(buf)
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        // The usual case, one record: a plain send costs the kernel less than a vectored one.
        match bufs {
            [buf] => self.0.try_send(buf),
            _ => self.0.try_send_vectored(bufs),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<S: TryWrite> TlsStream<S> {
    /// Gives the socket what is encrypted; false if it has no room for all of it.
    fn send_encrypted(&mut self) -> io::Result<bool> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut Now(&self.io)) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.taken += n as u64,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
}

impl<S: TryWrite> SendNow for TlsStream<S> {
    /// What is encrypted counts as taken; what the socket has no room for of it stays here
    /// ([`Wire::has_unsent`]). That is one record at most.
    fn send_now(&mut self, bufs: &[Bytes]) -> (usize, io::Result<bool>) {
        let mut sent = 0;
        // Where the next record starts: this buffer, and how far into it.
        let (mut at, mut offset) = (0, 0);
        loop {
            match self.send_encrypted() {
                Ok(true) => {}
                other => return (sent, other),
            }
            let mut slices = [IoSlice::new(&[]); MAX_SLICES];
            let (mut count, mut len) = (0, 0);
            while let (Some(buf), Some(slot)) = (bufs.get(at), slices.get_mut(count)) {
                let part = &buf[offset..];
                let part = &part[..part.len().min(MAX_RECORD - len)];
                *slot = IoSlice::new(part);
                count += 1;
                len += part.len();
                offset += part.len();
                if offset < buf.len() {
                    break; // The record is full.
                }
                at += 1;
                offset = 0;
            }
            if len == 0 {
                return (sent, Ok(at == bufs.len()));
            }
            // Takes all of it: nothing is waiting, and a record is far below the buffer's limit.
            match self.conn.writer().write_vectored(&slices[..count]) {
                Ok(n) if n == len => sent += n,
                Ok(n) => return (sent + n, Err(io::ErrorKind::WriteZero.into())),
                Err(e) => return (sent, Err(e)),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match s.conn.reader().read(out.initialize_unfilled()) {
                Ok(n) => {
                    out.advance(n);
                    return Poll::Ready(Ok(()));
                }
                // Closed without saying so, as many programs do: the end, like on a plain socket.
                // HTTP says itself whether a body was complete.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Poll::Ready(Ok(())),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            // The end of the handshake may still wait here, and the client for it. If this fails, the
            // client is gone, but what it sent before that still counts; the next write tells.
            let _ = s.poll_send(cx);
            ready!(s.poll_receive(cx))?;
            if let Err(e) = s.conn.process_new_packets() {
                // Tells the client why, if there is room for it.
                let _ = s.poll_send(cx);
                return Poll::Ready(Err(broken(e)));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let buf = &buf[..buf.len().min(MAX_RECORD)];
        self.get_mut().poll_encrypt(cx, |w| w.write(buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // As many whole buffers as fit into one record; at least a part of the first.
        let mut len = 0;
        let whole = bufs
            .iter()
            .take_while(|b| {
                len += b.len();
                len <= MAX_RECORD
            })
            .count();
        match bufs.first() {
            Some(first) if whole == 0 => self.poll_write(cx, first),
            _ => self
                .get_mut()
                .poll_encrypt(cx, |w| w.write_vectored(&bufs[..whole])),
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.poll_send(cx))?;
        Pin::new(&mut s.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if !s.closing {
            s.closing = true;
            s.conn.send_close_notify();
        }
        ready!(s.poll_send(cx))?;
        Pin::new(&mut s.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub(crate) mod tests;
