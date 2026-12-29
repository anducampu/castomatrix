//! Writing to clients: every write must make progress within a time limit, however long the
//! whole takes. A client that reads slowly but steadily is never cut for being slow.

use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time::{Instant, timeout};

use crate::sessions::SessionGuard;

/// Most buffers per write call.
pub(crate) const MAX_SLICES: usize = 64;

/// A connection that audio and events are written to.
pub(crate) trait Wire: AsyncWrite + Unpin {
    /// Bytes the socket has taken so far, for a connection that keeps some to itself after a write
    /// (TLS). A client that takes any is not stalled, however long the rest needs.
    fn taken(&self) -> u64 {
        0
    }

    /// Something written is still to be taken by the socket, which a flush waits for.
    fn has_unsent(&self) -> bool {
        false
    }
}

impl Wire for tokio::net::TcpStream {}
impl Wire for tokio::net::UnixStream {}
#[cfg(test)]
impl Wire for tokio::io::DuplexStream {}

/// How long a write may wait for a client that takes nothing.
#[derive(Clone, Copy)]
pub(crate) enum Patience<'a> {
    Stall(Duration),
    /// [`LISTENER_STALL`], or until this listener is told to leave (`ConnectionAborted`).
    Listener(&'a SessionGuard),
}

/// A write to a listener that makes no progress for this long means the peer is gone.
pub(crate) const LISTENER_STALL: Duration = Duration::from_secs(15);

impl From<Duration> for Patience<'_> {
    fn from(stall: Duration) -> Self {
        Self::Stall(stall)
    }
}

impl<'a> From<&'a SessionGuard> for Patience<'a> {
    fn from(listener: &'a SessionGuard) -> Self {
        Self::Listener(listener)
    }
}

/// How often a write that waits looks whether its listener was told to leave.
const LOOK: Duration = Duration::from_millis(500);

/// Waits for `poll`, which writes to `w`; `TimedOut` when the socket takes nothing for `stall`.
///
/// Most writes go straight into the socket's buffer. Only one that has to wait gets a timer, and
/// that one is on the heap: in place, every listener's task would have room for it all the time.
async fn unless_stalled<W: Wire, T>(
    w: &mut W,
    patience: Patience<'_>,
    mut poll: impl FnMut(&mut W, &mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
    if let Poll::Ready(done) = poll_fn(|cx| Poll::Ready(poll(w, cx))).await {
        return done;
    }
    Box::pin(async move {
        let (stall, listener) = match patience {
            Patience::Stall(stall) => (stall, None),
            Patience::Listener(l) => (LISTENER_STALL, Some(l)),
        };
        let mut end = Instant::now() + stall;
        loop {
            if listener.is_some_and(SessionGuard::is_cut) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let left = end.saturating_duration_since(Instant::now());
            let wait = listener.map_or(left, |_| left.min(LOOK));
            let before = w.taken();
            let done = poll_fn(|cx| match poll(w, cx) {
                Poll::Ready(done) => Poll::Ready(Some(done)),
                Poll::Pending if w.taken() != before => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            });
            match timeout(wait, done).await {
                Err(_) if wait < left => {}
                Err(_) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(Some(done)) => return done,
                // It moved: the time starts again.
                Ok(None) => end = Instant::now() + stall,
            }
        }
    })
    .await
}

/// Waits until the socket has everything written so far. On a plain socket that is always so.
async fn flush<W: Wire>(w: &mut W, stall: Patience<'_>) -> io::Result<()> {
    unless_stalled(w, stall, |w, cx| Pin::new(w).poll_flush(cx)).await
}

/// Writes all of `data`, until the socket has it; `TimedOut` when it took nothing for `stall`.
pub(crate) async fn write_all<'a, W: Wire>(
    w: &mut W,
    mut data: &[u8],
    patience: impl Into<Patience<'a>> + Copy,
) -> io::Result<()> {
    while !data.is_empty() {
        let n =
            unless_stalled(w, patience.into(), |w, cx| Pin::new(w).poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[n..];
    }
    flush(w, patience.into()).await
}

/// Like [`write_all`] for several buffers, with vectored writes, slicing (not copying) a
/// partly written one. Adds what was written to `sent`, also on an error.
pub(crate) async fn write_all_vectored<'a, W: Wire>(
    w: &mut W,
    bufs: &mut [Bytes],
    patience: impl Into<Patience<'a>> + Copy,
    sent: &mut u64,
) -> io::Result<()> {
    let mut start = 0;
    loop {
        // Empty buffers carry nothing; a write of only empty slices would return 0.
        while bufs.get(start).is_some_and(Bytes::is_empty) {
            start += 1;
        }
        if start >= bufs.len() {
            return flush(w, patience.into()).await;
        }
        // The slices live only inside a poll, not in every listener's task.
        let n = unless_stalled(w, patience.into(), |w, cx| {
            // The usual case, one chunk: a plain send costs the kernel less than a vectored one.
            if let [buf] = &bufs[start..] {
                return Pin::new(w).poll_write(cx, buf);
            }
            let mut slices = [IoSlice::new(&[]); MAX_SLICES];
            let count = (bufs.len() - start).min(MAX_SLICES);
            for (slot, buf) in slices.iter_mut().zip(&bufs[start..start + count]) {
                *slot = IoSlice::new(buf);
            }
            Pin::new(w).poll_write_vectored(cx, &slices[..count])
        })
        .await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        *sent += n as u64;
        let mut left = n;
        while left > 0 && start < bufs.len() {
            let len = bufs[start].len();
            if left >= len {
                left -= len;
                start += 1;
            } else {
                bufs[start] = bufs[start].slice(left..);
                left = 0;
            }
        }
    }
}

/// Reads and drops what a client still sends after an early answer, for a moment. Closing
/// with unread data makes the kernel reset the connection, and the client may never see the
/// answer.
pub(crate) async fn drain<R: AsyncRead + Unpin>(r: &mut R) {
    const MOST: usize = 256 * 1024;
    let mut buf = vec![0u8; 8 * 1024];
    let mut total = 0;
    let _ = timeout(Duration::from_secs(1), async {
        while total < MOST {
            match r.read(&mut buf).await {
                Ok(n) if n > 0 => total += n,
                _ => break,
            }
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll};
    use tokio::time::{Sleep, sleep};

    /// Accepts `step` bytes every `every`, or nothing at all.
    struct Trickle {
        step: usize,
        every: Duration,
        next: Pin<Box<Sleep>>,
        got: Vec<u8>,
    }

    impl Trickle {
        fn new(step: usize, every: Duration) -> Self {
            Self {
                step,
                every,
                next: Box::pin(sleep(every)),
                got: Vec::new(),
            }
        }
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.step == 0 || self.next.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let every = self.every;
            self.next.as_mut().reset(Instant::now() + every);
            let n = buf.len().min(self.step);
            self.got.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Wire for Trickle {}

    const STALL: Duration = Duration::from_secs(15);

    /// 100 s for a write with a 15 s limit: fine, since it moves every 5 s.
    #[tokio::test(start_paused = true)]
    async fn a_slow_but_steady_reader_is_not_cut() {
        let data: Vec<u8> = (0..200).collect();
        let mut t = Trickle::new(10, Duration::from_secs(5));
        write_all(&mut t, &data, STALL).await.unwrap();
        assert_eq!(t.got, data);
        let mut t = Trickle::new(10, Duration::from_secs(5));
        let mut bufs: Vec<Bytes> = data.chunks(7).map(Bytes::copy_from_slice).collect();
        bufs.insert(3, Bytes::new());
        let mut sent = 0;
        write_all_vectored(&mut t, &mut bufs, STALL, &mut sent)
            .await
            .unwrap();
        assert_eq!((t.got, sent), (data, 200));
    }

    #[tokio::test(start_paused = true)]
    async fn a_reader_that_stops_is_cut_and_its_bytes_count() {
        let start = Instant::now();
        let mut t = Trickle::new(0, Duration::from_secs(1));
        let e = write_all(&mut t, b"x", STALL).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), STALL);
        let mut t = Trickle::new(4, Duration::from_secs(20));
        let mut sent = 0;
        let mut bufs = [Bytes::from_static(b"12345678")];
        let e = write_all_vectored(&mut t, &mut bufs, Duration::from_secs(30), &mut sent).await;
        assert!(e.is_ok());
        assert_eq!(sent, 8);
        let mut t = Trickle::new(4, Duration::from_secs(1));
        let mut sent = 0;
        let mut bufs = [Bytes::from_static(b"1234")];
        write_all_vectored(&mut t, &mut bufs, STALL, &mut sent)
            .await
            .unwrap();
        t.step = 0;
        let mut bufs = [Bytes::from_static(b"5678")];
        let e = write_all_vectored(&mut t, &mut bufs, STALL, &mut sent)
            .await
            .unwrap_err();
        assert_eq!((e.kind(), sent), (io::ErrorKind::TimedOut, 4));
    }
}
