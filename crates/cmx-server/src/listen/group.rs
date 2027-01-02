//! The listeners of one mount and shard that are in step with it:
//! one task writes each new chunk to all of them in a loop, instead of waking a task for each.
//!
//! A listener is here only while it is up to date and its socket takes everything at once. For
//! anything else (a full socket, a skip, a fallback, a takeover, the end of the mount) it goes
//! back to a task of its own, [`super::play`], which passes it on to a group again when it has
//! caught up. So nothing here ever waits for a listener.

use std::io::{self, IoSlice};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use cmx_core::ring::{Batch, RingReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::Instant;

use super::{End, MAX_BATCH, SAMPLE_EVERY, Seated, log_end, play, write_error};
use crate::mounts::{MetaState, MountRuntime};
use crate::relays::{Relay, Relays};
use crate::wire::{MAX_SLICES, Wire};

/// Listeners written to before the shard's other tasks get a turn.
const TURNS: usize = 32;

/// A write that takes what the socket has room for and never waits (`WouldBlock`: no room).
pub(crate) trait TryWrite {
    fn try_send(&self, buf: &[u8]) -> io::Result<usize>;
    fn try_send_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize>;
}

impl TryWrite for TcpStream {
    fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        self.try_write(buf)
    }
    fn try_send_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.try_write_vectored(bufs)
    }
}

impl TryWrite for UnixStream {
    fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        self.try_write(buf)
    }
    fn try_send_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.try_write_vectored(bufs)
    }
}

/// A connection a group can write to.
pub(crate) trait SendNow {
    /// Writes as much of `bufs` as goes without waiting: how many bytes it took, and whether the
    /// socket has everything.
    fn send_now(&mut self, bufs: &[Bytes]) -> (usize, io::Result<bool>);
}

impl<S: TryWrite> SendNow for S {
    fn send_now(&mut self, bufs: &[Bytes]) -> (usize, io::Result<bool>) {
        try_send_all(self, bufs)
    }
}

/// What becomes of a listener after its turn.
#[derive(Debug)]
pub(crate) enum Turn {
    Stay,
    /// Back to a task of its own.
    Leave,
    Ended(End),
}

/// A listener in a group, whatever its connection is.
pub(crate) trait Member: Send {
    /// Writes what this listener still needs of the pass's chunks. Must not wait.
    fn turn(&mut self, pass: &mut Pass) -> Turn;
    /// Gives it a task of its own.
    fn leave(self: Box<Self>, relays: &Arc<Relays>);
    fn log_end(&mut self, end: End);
}

/// The members of a group that its task has not taken in yet.
#[derive(Default)]
pub(crate) struct Group(Mutex<Joining>);

#[derive(Default)]
struct Joining {
    members: Vec<Box<dyn Member>>,
    /// The group's task runs. It ends, and clears this, when it has nobody left.
    running: bool,
}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Group").finish_non_exhaustive()
    }
}

impl Group {
    fn lock(&self) -> MutexGuard<'_, Joining> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn is_running(&self) -> bool {
        self.lock().running
    }
}

/// Adds a listener that has everything `relay`'s ring holds now. The caller must not have
/// awaited since it checked that: then the group, which is never ahead of the ring, has not had
/// more than the listener, and the listener misses nothing.
pub(crate) fn join(relay: &Arc<Relay>, member: Box<dyn Member>) {
    let mut joining = relay.group.lock();
    joining.members.push(member);
    if !joining.running {
        joining.running = true;
        // From here on, not from when the task first runs: chunks can arrive before that.
        let reader = relay.ring.reader();
        drop(joining);
        tokio::spawn(run(Arc::clone(relay), reader));
    }
}

/// New chunks on their way to every member, and what the turns share.
pub(crate) struct Pass {
    chunks: Vec<Bytes>,
    /// The sequence number of the first of `chunks`.
    from: u64,
    bytes: usize,
    now: Instant,
    /// Distance from live of a listener that has not had these chunks yet.
    distance: Option<Duration>,
    metadata: Option<Arc<MetaState>>,
    /// Chunks cut around metadata blocks, for one listener at a time.
    wire: Vec<Bytes>,
    egress: Egress,
    /// Some listener was told to leave or to go to another mount. Looked up once, by the first member.
    any_call: Option<bool>,
}

/// Adds up what consecutive listeners of the same requested mount were sent.
struct Egress {
    relays: Arc<Relays>,
    mount: Option<Arc<MountRuntime>>,
    bytes: u64,
}

impl Egress {
    fn add(&mut self, mount: &Arc<MountRuntime>, bytes: u64) {
        if !self.mount.as_ref().is_some_and(|m| Arc::ptr_eq(m, mount)) {
            self.flush();
            self.mount = Some(Arc::clone(mount));
        }
        self.bytes += bytes;
    }

    fn flush(&mut self) {
        if let Some(mount) = self.mount.take() {
            mount.metrics().add_egress(self.relays.lane, self.bytes);
        }
        self.bytes = 0;
    }
}

impl Drop for Egress {
    fn drop(&mut self) {
        self.flush();
    }
}

/// A group's task: ends when the group is empty.
async fn run(relay: Arc<Relay>, mut reader: RingReader) {
    let relays = &relay.relays;
    let mut members: Vec<Box<dyn Member>> = Vec::new();
    loop {
        if members.is_empty() {
            let mut joining = relay.group.lock();
            if joining.members.is_empty() {
                joining.running = false;
                return;
            }
        }
        // Also returns at once for a push or a nudge during the last pass: a member that had
        // its turn before a nudge has not looked at its fallback chain since.
        let open = reader.lag() > 0 || reader.changed().await;
        members.append(&mut std::mem::take(&mut relay.group.lock().members));
        let from = reader.cursor();
        let behind = reader.cursor_media_time();
        let mut chunks = relays.buffer();
        let batch = reader.try_batch(&mut chunks, MAX_BATCH);
        // The mount is gone, or this shard is so late that the ring has moved on: each
        // listener's own task knows what to do.
        if !open || matches!(batch, Some(Batch::Lagged { .. })) {
            relays.put_buffer(chunks);
            for m in members.drain(..) {
                m.leave(relays);
            }
            continue;
        }
        let mut pass = Pass {
            bytes: chunks.iter().map(Bytes::len).sum(),
            from,
            now: Instant::now(),
            distance: behind.map(|at| relay.ring.stats().media_time.saturating_sub(at)),
            metadata: relay.mount.metadata(),
            wire: relays.buffer(),
            egress: Egress {
                relays: Arc::clone(relays),
                mount: None,
                bytes: 0,
            },
            any_call: None,
            chunks,
        };
        let mut i = 0;
        let mut turns = 0;
        while let Some(m) = members.get_mut(i) {
            // One listener's bug must not end the others, as it would not on tasks of their own.
            match catch_unwind(AssertUnwindSafe(|| m.turn(&mut pass))) {
                Ok(Turn::Stay) => i += 1,
                Ok(Turn::Leave) => members.swap_remove(i).leave(relays),
                Ok(Turn::Ended(end)) => members.swap_remove(i).log_end(end),
                Err(_) => {
                    tracing::error!(mount = %relay.mount.path, "a listener's write panicked; closing it");
                    drop(members.swap_remove(i));
                }
            }
            turns += 1;
            if turns % TURNS == 0 {
                tokio::task::yield_now().await;
            }
        }
        relays.put_buffer(std::mem::take(&mut pass.chunks));
        relays.put_buffer(std::mem::take(&mut pass.wire));
    }
}

impl<S, H> Member for Seated<S, H>
where
    S: Wire + SendNow + Send + 'static,
    H: Send + 'static,
{
    fn turn(&mut self, pass: &mut Pass) -> Turn {
        let l = &mut self.listener;
        if *pass
            .any_call
            .get_or_insert_with(|| l.stay.session.any_call())
            && l.stay.session.is_called()
        {
            // Its own task closes or moves it as it should be.
            return Turn::Leave;
        }
        // Before writing, as on its own task: the change may be about these very chunks.
        if l.chain_changed.has_changed().unwrap_or(true) {
            return Turn::Leave;
        }
        // It can have had some already (it joined after them), or start later (a stream header
        // that is announced before it is pushed), but never be behind.
        let Some(had) = l.cursor.checked_sub(pass.from) else {
            return Turn::Leave;
        };
        let had = usize::try_from(had).unwrap_or(usize::MAX);
        let Some(needs) = pass.chunks.get(had..).filter(|c| !c.is_empty()) else {
            return Turn::Stay;
        };
        if pass.now >= l.next_sample {
            l.next_sample = pass.now + SAMPLE_EVERY;
            if let Some(d) = pass.distance {
                l.mount.metrics().distance.observe(d);
            }
        }
        let bytes = if had == 0 {
            pass.bytes
        } else {
            needs.iter().map(Bytes::len).sum()
        };
        let to_write = match l.icy.as_mut() {
            None => needs,
            // Most chunks have no metadata block in them.
            Some(icy) => {
                if icy.pass(bytes) {
                    needs
                } else {
                    pass.wire.clear();
                    let meta = pass.metadata.as_ref().map(|m| (m.seq, &m.icy_block));
                    for chunk in needs {
                        icy.push(chunk, meta, &mut pass.wire);
                    }
                    &pass.wire[..]
                }
            }
        };
        l.cursor += needs.len() as u64;
        let (sent, result) = l.stream.send_now(to_write);
        l.stay.sent += sent as u64;
        pass.egress.add(&l.mount, sent as u64);
        match result {
            Ok(true) => Turn::Stay,
            Ok(false) => {
                l.unwritten = rest(to_write, sent);
                Turn::Leave
            }
            Err(e) => Turn::Ended(write_error(&e)),
        }
    }

    fn leave(self: Box<Self>, relays: &Arc<Relays>) {
        tokio::spawn(play(self, Arc::clone(relays)));
    }

    fn log_end(&mut self, end: End) {
        log_end(&mut self.listener, end);
    }
}

/// Writes as much of `bufs` as the socket takes: how many bytes, and whether that was all.
fn try_send_all<S: TryWrite>(stream: &S, bufs: &[Bytes]) -> (usize, io::Result<bool>) {
    let mut sent = 0;
    for bufs in bufs.chunks(MAX_SLICES) {
        let (len, written) = if let [buf] = bufs {
            (buf.len(), stream.try_send(buf))
        } else {
            let mut slices = [IoSlice::new(&[]); MAX_SLICES];
            for (slot, buf) in slices.iter_mut().zip(bufs) {
                *slot = IoSlice::new(buf);
            }
            (
                bufs.iter().map(Bytes::len).sum(),
                stream.try_send_vectored(&slices[..bufs.len()]),
            )
        };
        match written {
            Ok(n) => {
                sent += n;
                // The rest would find the socket full; its own task waits for room.
                if n < len {
                    return (sent, Ok(false));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return (sent, Ok(false));
            }
            Err(e) => return (sent, Err(e)),
        }
    }
    (sent, Ok(true))
}

/// What is left of `bufs` after the first `sent` bytes, shared, not copied.
fn rest(bufs: &[Bytes], mut sent: usize) -> Vec<Bytes> {
    let mut left = Vec::new();
    for buf in bufs {
        if sent >= buf.len() {
            sent -= buf.len();
        } else {
            left.push(buf.slice(sent..));
            sent = 0;
        }
    }
    left
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use tokio::io::AsyncWrite;

    use super::*;
    use crate::conn::Ctx;
    use crate::mounts::SourceSlot;
    use crate::shards::tests::{listener_on, live_with};

    const WAIT: Duration = Duration::from_secs(20);

    /// A socket that takes what the test lets it, and keeps it.
    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<FakeState>>);

    #[derive(Default)]
    struct FakeState {
        got: Vec<u8>,
        /// Not 0: refuses, takes a part or takes all, as these random bits say.
        random: u64,
        blocked: bool,
        waker: Option<Waker>,
        /// Writes from the group and from a task that took something.
        from_group: usize,
        from_task: usize,
    }

    impl FakeState {
        /// How much of `len` it takes now; 0: no room.
        fn room(&mut self, len: usize) -> usize {
            if self.blocked {
                return 0;
            }
            if self.random == 0 {
                return len;
            }
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            match self.random % 8 {
                0 => 0,
                1 | 2 => (self.random >> 8) as usize % len,
                _ => len,
            }
        }
    }

    impl Fake {
        fn with(&self) -> MutexGuard<'_, FakeState> {
            self.0.lock().unwrap()
        }
        fn block(&self, blocked: bool) {
            let mut s = self.with();
            s.blocked = blocked;
            if let Some(w) = s.waker.take() {
                w.wake();
            }
        }
    }

    impl TryWrite for Fake {
        fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
            let mut s = self.with();
            match s.room(buf.len()) {
                0 => Err(io::ErrorKind::WouldBlock.into()),
                n => {
                    s.got.extend_from_slice(&buf[..n]);
                    s.from_group += 1;
                    Ok(n)
                }
            }
        }
        fn try_send_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            let all: Vec<u8> = bufs.iter().flat_map(|b| b.to_vec()).collect();
            self.try_send(&all)
        }
    }

    impl Wire for Fake {}

    impl AsyncWrite for Fake {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.with();
            match s.room(buf.len()) {
                0 => {
                    if s.blocked {
                        s.waker = Some(cx.waker().clone());
                    } else {
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending
                }
                n => {
                    s.got.extend_from_slice(&buf[..n]);
                    s.from_task += 1;
                    Poll::Ready(Ok(n))
                }
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A listener of `path` on `fake`, played from the next chunk on. Returns where that is, and
    /// what is dropped when the listener ends.
    async fn start(
        path: &str,
        icy: bool,
        fake: &Fake,
        ctx: &Arc<Ctx>,
        relays: &Arc<Relays>,
    ) -> (u64, std::sync::Weak<()>) {
        start_on(path, icy, fake.clone(), ctx, relays).await
    }

    async fn start_on<S: Wire + SendNow + Send + 'static>(
        path: &str,
        icy: bool,
        stream: S,
        ctx: &Arc<Ctx>,
        relays: &Arc<Relays>,
    ) -> (u64, std::sync::Weak<()>) {
        let (_client, server) = UnixStream::pair().unwrap();
        let l = listener_on(path, icy, server, ctx)
            .await
            .try_map_stream(|_| Ok::<_, ()>(stream))
            .unwrap();
        let at = l.cursor;
        let held = Arc::new(());
        let ended = Arc::downgrade(&held);
        let seated = Box::new(Seated {
            listener: l,
            _held: held,
        });
        tokio::spawn(play(seated, Arc::clone(relays)));
        (at, ended)
    }

    /// Lets the listeners just started get in step.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        tokio::time::timeout(WAIT, async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"));
    }

    fn push(slot: &SourceSlot, data: impl Into<Bytes>, ms: u64) -> u64 {
        slot.writer()
            .unwrap()
            .push(data.into(), Duration::from_millis(ms))
    }

    /// The audio and the non-empty blocks of an ICY stream.
    fn deinterleave(stream: &[u8], metaint: usize) -> (Vec<u8>, Vec<String>) {
        let (mut audio, mut blocks, mut rest) = (Vec::new(), Vec::new(), stream);
        loop {
            let n = rest.len().min(metaint);
            audio.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            let Some((&units, after)) = rest.split_first() else {
                return (audio, blocks);
            };
            let len = (usize::from(units) * 16).min(after.len());
            if len > 0 {
                blocks.push(String::from_utf8_lossy(&after[..len]).into_owned());
            }
            rest = &after[len..];
        }
    }

    /// Listeners that come at any time and whose sockets keep filling up, so that they change
    /// between the group and their own tasks all the time, get every byte once and in order.
    #[tokio::test]
    async fn moving_back_and_forth_loses_and_repeats_nothing() {
        move_back_and_forth(None).await;
    }

    #[tokio::test]
    async fn moving_back_and_forth_over_tls_1_3() {
        move_back_and_forth(Some(&rustls::version::TLS13)).await;
    }

    #[tokio::test]
    async fn moving_back_and_forth_over_tls_1_2() {
        move_back_and_forth(Some(&rustls::version::TLS12)).await;
    }

    async fn move_back_and_forth(tls: Option<&'static rustls::SupportedProtocolVersion>) {
        let (ctx, slot) = live_with("burst = \"0s\"\nmetaint = 1000\n").await;
        let relays = Arc::new(Relays::default());
        let mount = ctx.mounts.get("/a").unwrap();
        ctx.mounts
            .update_metadata("/a", cmx_meta::Metadata::from_song("first"));
        let mut audio: Vec<u8> = Vec::new();
        let mut offsets = Vec::new();
        let mut listeners = Vec::new();
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for i in 0..1500u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if i % 25 == 0 {
                let fake = Fake::default();
                fake.with().random = x | 1;
                let icy = i % 50 == 0;
                let (at, client) = if let Some(version) = tls {
                    let (stream, client) =
                        crate::tls::stream::tests::on(version, fake.clone()).await;
                    let (at, _) = start_on("/a", icy, stream, &ctx, &relays).await;
                    (at, Some(client))
                } else {
                    (start("/a", icy, &fake, &ctx, &relays).await.0, None)
                };
                listeners.push((fake, icy, at, client));
            }
            if i == 1499 {
                ctx.mounts
                    .update_metadata("/a", cmx_meta::Metadata::from_song("last"));
            }
            // Sizes around the metadata interval too, and bytes that differ by position.
            let len = if i == 1499 {
                2500
            } else {
                1 + (x >> 20) as usize % 1100
            };
            let chunk: Vec<u8> = (audio.len()..audio.len() + len)
                .map(|p| (p.wrapping_mul(0x9E37_79B1) >> 13) as u8)
                .collect();
            offsets.push(audio.len());
            audio.extend_from_slice(&chunk);
            assert_eq!(push(&slot, chunk, 1) as usize, offsets.len() - 1);
            for _ in 0..(x >> 40) % 6 {
                tokio::task::yield_now().await;
            }
        }
        let mut sent = 0;
        for (i, (fake, icy, at, mut client)) in listeners.into_iter().enumerate() {
            let want = &audio[offsets[at as usize]..];
            let mut plain = Vec::new();
            let mut heard = || {
                let new = std::mem::take(&mut fake.with().got);
                plain.extend(match &mut client {
                    Some(client) => crate::tls::stream::tests::decrypt(client, &new),
                    None => new,
                });
                if icy {
                    deinterleave(&plain, 1000)
                } else {
                    (plain.clone(), Vec::new())
                }
            };
            until("everything arrives", || heard().0.len() >= want.len()).await;
            let (got, blocks) = heard();
            assert!(got == want, "listener {i} (icy {icy}) got other bytes");
            sent += plain.len();
            let s = fake.with();
            assert!(s.from_group > 10 && s.from_task > 10 || want.len() < 60_000);
            if icy {
                let first = "StreamTitle='first';";
                let last = "StreamTitle='last';";
                assert_eq!(blocks.len(), 2, "{blocks:?}");
                assert!(blocks[0].starts_with(first) && blocks[1].starts_with(last));
            }
        }
        assert_eq!(mount.metrics().skips(), 0);
        assert_eq!(mount.metrics().egress_bytes(), sent as u64);
    }

    /// Time is paused: it jumps ahead whenever everything waits.
    #[tokio::test(start_paused = true)]
    async fn a_listener_that_never_reads_is_cut_and_delays_nobody() {
        let (ctx, slot) = live_with("burst = \"0s\"\n").await;
        let relays = Arc::new(Relays::default());
        let (stuck, fine) = (Fake::default(), Fake::default());
        let (_, stuck_end) = start("/a", false, &stuck, &ctx, &relays).await;
        let (_, fine_end) = start("/a", false, &fine, &ctx, &relays).await;
        settle().await;
        push(&slot, "0", 100);
        until("both play", || {
            stuck.with().from_group + fine.with().from_group == 2
        })
        .await;
        stuck.block(true);
        let from = Instant::now();
        let mut cut = None;
        for i in 1..=200 {
            push(&slot, "0", 100);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(fine.with().got.len(), i + 1, "at once, every time");
            if stuck_end.strong_count() == 0 {
                cut.get_or_insert(from.elapsed());
            }
        }
        let cut = cut.expect("cut by the stall timer").as_secs();
        assert!((15..=16).contains(&cut), "after {cut} s");
        assert_eq!(fine_end.strong_count(), 1);
        assert_eq!(fine.with().from_task, 0);
        assert_eq!(ctx.mounts.get("/a").unwrap().listeners(), 1);
    }

    /// Its time in the group between two skips does not make them forgotten.
    #[tokio::test(start_paused = true)]
    async fn a_listener_that_keeps_lagging_is_cut() {
        let (ctx, slot) = live_with("burst = \"0s\"\nbuffer = \"1s\"\nmax_lag_skips = 2\n").await;
        let relays = Arc::new(Relays::default());
        let fake = Fake::default();
        let (_, end) = start("/a", false, &fake, &ctx, &relays).await;
        settle().await;
        let mount = ctx.mounts.get("/a").unwrap();
        for skip in 1..=3 {
            let before = fake.with().from_group;
            for _ in 0..5 {
                push(&slot, "x", 100);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(fake.with().from_group, before + 5, "in the group");
            fake.block(true);
            for _ in 0..50 {
                push(&slot, "x", 100);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(end.strong_count(), 1);
            fake.block(false);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(mount.metrics().skips(), skip);
            assert_eq!(end.strong_count() == 0, skip == 3, "skip {skip}");
        }
    }

    /// The encrypted rest of a write leaves with the listener, and goes out before it is back.
    #[tokio::test(start_paused = true)]
    async fn a_tls_listener_whose_socket_fills_up_loses_nothing() {
        let (ctx, slot) = live_with("burst = \"0s\"\n").await;
        let relays = Arc::new(Relays::default());
        let fake = Fake::default();
        let (stream, mut client) =
            crate::tls::stream::tests::on(&rustls::version::TLS13, fake.clone()).await;
        let (_, end) = start_on("/a", false, stream, &ctx, &relays).await;
        settle().await;
        push(&slot, "one ", 100);
        settle().await;
        assert_eq!(fake.with().from_group, 1);
        fake.block(true);
        push(&slot, "two ", 100);
        tokio::time::sleep(Duration::from_secs(5)).await;
        fake.block(false);
        settle().await;
        // Without new audio: the rest does not wait for it.
        let got = std::mem::take(&mut fake.with().got);
        let text = crate::tls::stream::tests::decrypt(&mut client, &got);
        assert_eq!(text, b"one two ");
        push(&slot, "three", 100);
        settle().await;
        assert_eq!(fake.with().from_group, 2, "in the group again");
        // Never reading again: cut in the usual time.
        fake.block(true);
        push(&slot, "four", 100);
        tokio::time::sleep(Duration::from_millis(14_900)).await;
        assert_eq!(end.strong_count(), 1);
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(end.strong_count(), 0);
    }

    /// Listeners of several mounts can play the same one; each counts on the mount it asked for,
    /// and moves on its own.
    #[tokio::test]
    async fn listeners_of_different_mounts_share_a_fallbacks_group() {
        let (ctx, slot) = live_with(
            "burst = \"0s\"\n[[mount]]\npath = \"/b\"\nburst = \"0s\"\nfallback = \"/a\"\n",
        )
        .await;
        let relays = Arc::new(Relays::default());
        let fakes: Vec<Fake> = (0..4).map(|_| Fake::default()).collect();
        for (i, f) in fakes.iter().enumerate() {
            let path = if i % 2 == 0 { "/a" } else { "/b" };
            start(path, false, f, &ctx, &relays).await;
        }
        push(&slot, "both", 100);
        until("all have it", || {
            fakes.iter().all(|f| f.with().got == b"both")
        })
        .await;
        assert_eq!(relays.len(), 1);
        let egress = |p: &str| ctx.mounts.get(p).unwrap().metrics().egress_bytes();
        until("counted", || (egress("/a"), egress("/b")) == (8, 8)).await;

        // /b comes on air: its listeners go there, the others stay. Then it leaves again.
        let b = ctx.mounts.get("/b").unwrap();
        let own = b.take_source_slot().unwrap();
        own.set_live((*ctx.mounts.get("/a").unwrap().live_info().unwrap()).clone());
        until("/b's listeners moved", || relays.len() == 2).await;
        push(&own, "-b", 100);
        push(&slot, "-a", 100);
        let has = |i: usize, want: &[u8]| fakes[i].with().got == want;
        until("each its own", || {
            (0..4).all(|i| has(i, [&b"both-a"[..], b"both-b"][i % 2]))
        })
        .await;
        assert_eq!(relays.len(), 2);
        drop(own);
        until("/b's group is gone", || relays.len() == 1).await;
        push(&slot, "-both", 100);
        until("together again", || {
            (0..4).all(|i| has(i, [&b"both-a-both"[..], b"both-b-both"][i % 2]))
        })
        .await;
    }

    #[tokio::test]
    async fn a_panic_ends_one_listener_only() {
        struct Bad(Arc<AtomicUsize>);
        impl Member for Bad {
            fn turn(&mut self, pass: &mut Pass) -> Turn {
                if pass.chunks.is_empty() {
                    return Turn::Stay;
                }
                panic!("this listener's bug (expected in this test)");
            }
            fn leave(self: Box<Self>, _: &Arc<Relays>) {}
            fn log_end(&mut self, _: End) {}
        }
        impl Drop for Bad {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (ctx, slot) = live_with("burst = \"0s\"\n").await;
        let relays = Arc::new(Relays::default());
        let (one, two) = (Fake::default(), Fake::default());
        start("/a", false, &one, &ctx, &relays).await;
        tokio::task::yield_now().await;
        let closed = Arc::new(AtomicUsize::new(0));
        let relay = relays.get(&ctx.mounts.get("/a").unwrap());
        join(&relay, Box::new(Bad(Arc::clone(&closed))));
        start("/a", false, &two, &ctx, &relays).await;
        for (i, text) in ["1", "2", "3"].into_iter().enumerate() {
            push(&slot, text, 100);
            until("the others play on", || {
                one.with().got.len() == i + 1 && two.with().got.len() == i + 1
            })
            .await;
        }
        assert_eq!(closed.load(Ordering::Relaxed), 1);
        assert_eq!(one.with().got, b"123");
    }

    #[test]
    fn the_rest_starts_where_the_write_stopped() {
        let bufs = [&b"ab"[..], b"", b"cde", b"f"].map(Bytes::from_static);
        for sent in 0..=6 {
            let left = rest(&bufs, sent);
            assert_eq!(left.concat(), b"abcdef"[sent..]);
            assert!(left.iter().all(|b| !b.is_empty()) || sent < 2);
        }
    }
}
