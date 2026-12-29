//! Per-mount chunk ring: one writer, many listener readers (spec "Data path").
//!
//! The source side groups frames into **chunks** (about `chunk_duration` of audio, always on a
//! frame boundary) and pushes each chunk once. Every listener holds a [`RingReader`]: a cursor
//! plus a wake-up receiver. On a wake-up a reader clones the `Bytes` handles of every chunk
//! after its cursor (reference-count increments only, never a copy of the audio), and the
//! listener writes them with one vectored write.
//!
//! Concurrency: the chunk list sits behind a `std::sync::RwLock` that is held only while
//! handles are cloned, never across an `.await`. The writer publishes the new head sequence on
//! a `tokio::sync::watch` channel, so one push wakes every waiting reader once, and a reader
//! that was busy collects everything it missed in its next batch.
//!
//! Scale-out rule 1 (spec "Scaling out"): `seq` and `media_time` are assigned here, by the
//! mount's single writer, and nowhere else. The writer lives as long as the mount, not the
//! source, so the mount clock keeps running across source reconnects and fallbacks.

use std::collections::VecDeque;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;

/// One chunk of encoded audio: a whole number of frames.
#[derive(Debug, Clone)]
pub struct Chunk {
    /// Position in the mount's chunk sequence, starting at 0.
    pub seq: u64,
    /// Stream time at the start of this chunk, since the mount was created.
    pub media_time: Duration,
    /// Playback length of this chunk.
    pub duration: Duration,
    /// The encoded audio, shared by every reader.
    pub data: Bytes,
}

/// What [`RingReader::next_batch`] produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Batch {
    /// This many chunk payloads were appended to the output vector (at least one).
    Chunks(usize),
    /// The reader fell behind: chunks it still needed were evicted. It now continues at the
    /// head (`resume_at`), so it does not lag again straight away (spec "Slow clients never
    /// block the mount"). `skipped` chunks were never delivered.
    Lagged { skipped: u64, resume_at: u64 },
    /// The writer is gone (the mount was removed) and every remaining chunk was delivered.
    Closed,
    /// The caller's `interrupt` condition was true ([`RingReader::next_batch_or`]). Nothing
    /// was taken from the ring.
    Interrupted,
}

/// Size limits of a ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingLimits {
    /// Audio kept, by playback duration (the mount's `buffer`).
    pub buffer: Duration,
    /// Hard cap on stored bytes, so a source with bogus timing can't pin unbounded memory.
    pub max_bytes: usize,
}

#[derive(Debug)]
struct State {
    chunks: VecDeque<Chunk>,
    bytes: usize,
    next_seq: u64,
    next_media_time: Duration,
    /// Under the lock with the chunks, so they can change while the ring runs (reload).
    limits: RingLimits,
}

impl State {
    /// Duration of audio currently held.
    fn buffered(&self) -> Duration {
        self.chunks.front().map_or(Duration::ZERO, |front| {
            self.next_media_time - front.media_time
        })
    }
}

#[derive(Debug)]
struct Inner {
    state: RwLock<State>,
}

impl Inner {
    // A panic while holding the lock can't leave `State` half-updated in a way readers care
    // about (every field is updated before the guard drops, and readers only clone handles),
    // so a poisoned lock is recovered instead of propagating the panic to every listener.
    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }
    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Creates a ring and returns its only writer plus a handle for creating readers.
pub fn channel(limits: RingLimits) -> (RingWriter, RingHandle) {
    let inner = Arc::new(Inner {
        state: RwLock::new(State {
            chunks: VecDeque::new(),
            bytes: 0,
            next_seq: 0,
            next_media_time: Duration::ZERO,
            limits,
        }),
    });
    let (tx, rx) = watch::channel(0);
    let tx = Arc::new(tx);
    let nudge = Arc::downgrade(&tx);
    (
        RingWriter {
            inner: Arc::clone(&inner),
            tx,
        },
        RingHandle {
            inner,
            rx,
            nudge,
            source: None,
        },
    )
}

/// The single writer of a ring. Not `Clone`: one mount, one writer.
#[derive(Debug)]
pub struct RingWriter {
    inner: Arc<Inner>,
    /// The only strong reference: dropping the writer closes the channel.
    tx: Arc<watch::Sender<u64>>,
}

impl RingWriter {
    /// Appends a chunk of `duration` playback time, evicts old chunks beyond the limits and
    /// wakes every waiting reader. Returns the chunk's sequence number.
    ///
    /// The newest chunk is always kept, even if it alone exceeds the limits, so a reader
    /// always has something to resume from.
    pub fn push(&self, data: Bytes, duration: Duration) -> u64 {
        let head = {
            let mut st = self.inner.write();
            let seq = st.next_seq;
            let media_time = st.next_media_time;
            st.next_seq += 1;
            // Saturating: callers bound durations, but the mount clock must never panic.
            st.next_media_time = st.next_media_time.saturating_add(duration);
            st.bytes += data.len();
            st.chunks.push_back(Chunk {
                seq,
                media_time,
                duration,
                data,
            });
            let limits = st.limits;
            while st.chunks.len() > 1
                && (st.buffered() > limits.buffer || st.bytes > limits.max_bytes)
            {
                if let Some(old) = st.chunks.pop_front() {
                    st.bytes -= old.data.len();
                }
            }
            st.next_seq
        };
        // `send_replace` never fails, even with no readers subscribed.
        self.tx.send_replace(head);
        head - 1
    }

    /// Sequence number the next [`RingWriter::push`] will return. Exact: this is the only
    /// writer, so a caller can publish where a chunk will be before pushing it.
    pub fn next_seq(&self) -> u64 {
        self.inner.read().next_seq
    }

    /// Stream time of the next chunk to be pushed (the mount clock).
    pub fn media_time(&self) -> Duration {
        self.inner.read().next_media_time
    }
}

/// A cloneable handle that creates readers. Held by the mount, so new listeners can join.
#[derive(Debug, Clone)]
pub struct RingHandle {
    inner: Arc<Inner>,
    rx: watch::Receiver<u64>,
    /// The writer's channel, to wake readers without a new chunk; gone with the writer.
    nudge: Weak<watch::Sender<u64>>,
    /// Set on a [`RingHandle::mirror`]'s handle: the ring it copies.
    source: Option<Arc<Inner>>,
}

/// Follows one ring and keeps a copy of it, with its own wake-up channel (a listener shard's
/// local ring). The copy has the same sequence numbers and media times, and shares the audio.
#[derive(Debug)]
pub struct RingMirror {
    source: Arc<Inner>,
    source_rx: watch::Receiver<u64>,
    local: Arc<Inner>,
    /// The only strong reference: dropping the mirror closes the local channel.
    tx: Arc<watch::Sender<u64>>,
}

impl RingMirror {
    /// Copies and wakes until the source ring's writer is gone; then closes the copy, which
    /// has every chunk by then. Nudges of the source ring reach the copy's readers too.
    ///
    /// Never waits for a reader. If this falls so far behind that chunks it had not copied are
    /// evicted, the copy starts again at what the source still has, and its readers see
    /// [`Batch::Lagged`] as they would on the source.
    pub async fn run(mut self) {
        loop {
            // Seen before copying: a push or nudge after this line makes `changed` return.
            self.source_rx.borrow_and_update();
            let head = catch_up(&self.source, &self.local);
            self.tx.send_replace(head);
            if self.source_rx.changed().await.is_err() {
                catch_up(&self.source, &self.local);
                return;
            }
        }
    }
}

/// Makes `local` hold what `source` holds. Returns the head. Locks: source, then local.
fn catch_up(source: &Inner, local: &Inner) -> u64 {
    let src = source.read();
    let mut dst = local.write();
    let tail = src.chunks.front().map_or(src.next_seq, |c| c.seq);
    if dst.next_seq < tail {
        dst.chunks.clear();
        dst.bytes = 0;
    }
    while dst.chunks.front().is_some_and(|c| c.seq < tail) {
        if let Some(old) = dst.chunks.pop_front() {
            dst.bytes -= old.data.len();
        }
    }
    let have = usize::try_from(dst.next_seq.saturating_sub(tail)).unwrap_or(usize::MAX);
    for chunk in src.chunks.iter().skip(have) {
        dst.bytes += chunk.data.len();
        // The same audio under a reference count of its own: the copy's readers, all on one
        // thread, would otherwise pass one count's cache line back and forth with other threads.
        let data = Bytes::from_owner(chunk.data.clone());
        dst.chunks.push_back(Chunk {
            data,
            ..chunk.clone()
        });
    }
    dst.next_seq = src.next_seq;
    dst.next_media_time = src.next_media_time;
    dst.next_seq
}

impl RingHandle {
    /// A reader that starts with the next chunk pushed (no burst).
    pub fn reader(&self) -> RingReader {
        let cursor = self.inner.read().next_seq;
        self.reader_at(cursor)
    }

    /// A reader that first receives about `burst` of buffered audio, for a fast start
    /// (spec "Delivery outputs" → burst-on-connect).
    pub fn reader_with_burst(&self, burst: Duration) -> RingReader {
        let cursor = self.burst_start(burst);
        self.reader_at(cursor)
    }

    /// A reader starting at sequence number `cursor` (clamped by the ring on first read: a
    /// cursor before the tail reports `Lagged`, one at or after the head waits).
    pub fn reader_at(&self, cursor: u64) -> RingReader {
        RingReader {
            inner: Arc::clone(&self.inner),
            rx: self.rx.clone(),
            cursor,
        }
    }

    /// The oldest sequence number such that the chunks from there to the head last at most
    /// `burst`. Equals the head when `burst` is shorter than the newest chunk.
    pub fn burst_start(&self, burst: Duration) -> u64 {
        let st = self.inner.read();
        let mut total = Duration::ZERO;
        let mut start = st.next_seq;
        for chunk in st.chunks.iter().rev() {
            total = total.saturating_add(chunk.duration);
            if total > burst {
                break;
            }
            start = chunk.seq;
        }
        start
    }

    /// A mirror of this ring and the handle to its copy, which holds what this ring holds now.
    /// The copy only advances while [`RingMirror::run`] does, or by [`RingHandle::refresh`].
    pub fn mirror(&self) -> (RingMirror, RingHandle) {
        let limits = self.inner.read().limits;
        let (RingWriter { inner: local, tx }, mut handle) = channel(limits);
        catch_up(&self.inner, &local);
        handle.source = Some(Arc::clone(&self.inner));
        (
            RingMirror {
                source: Arc::clone(&self.inner),
                source_rx: self.rx.clone(),
                local,
                tx,
            },
            handle,
        )
    }

    /// Brings a mirror's copy up to date now, for a reader that knows the source ring has
    /// something its mirror task may not have copied yet. Wakes nobody: the task still will.
    /// A no-op on a ring that is not a mirror.
    pub fn refresh(&self) {
        if let Some(source) = &self.source {
            catch_up(source, &self.inner);
        }
    }

    /// Wakes every waiting reader without a new chunk, so that it checks its `interrupt`
    /// condition ([`RingReader::next_batch_or`]). A no-op once the writer is gone.
    pub fn nudge(&self) {
        if let Some(tx) = self.nudge.upgrade() {
            tx.send_modify(|_| {});
        }
    }

    /// Changes the ring's limits while it runs (config reload). A larger buffer applies at
    /// once; a smaller one trims the oldest chunks at the next push, so lagging readers skip
    /// forward like any slow reader.
    pub fn set_limits(&self, limits: RingLimits) {
        self.inner.write().limits = limits;
    }

    /// A snapshot of the ring's fill level, for metrics and tests.
    pub fn stats(&self) -> RingStats {
        let st = self.inner.read();
        RingStats {
            head: st.next_seq,
            tail: st.chunks.front().map_or(st.next_seq, |c| c.seq),
            chunks: st.chunks.len(),
            bytes: st.bytes,
            buffered: st.buffered(),
            media_time: st.next_media_time,
        }
    }
}

/// Fill level of a ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingStats {
    /// Sequence number the next chunk will get.
    pub head: u64,
    /// Oldest sequence number still stored (equals `head` when empty).
    pub tail: u64,
    /// Chunks stored.
    pub chunks: usize,
    /// Bytes stored.
    pub bytes: usize,
    /// Playback duration stored.
    pub buffered: Duration,
    /// Stream time of the next chunk (the mount clock).
    pub media_time: Duration,
}

/// One listener's position in a ring.
#[derive(Debug)]
pub struct RingReader {
    inner: Arc<Inner>,
    rx: watch::Receiver<u64>,
    cursor: u64,
}

impl RingReader {
    /// Sequence number of the next chunk this reader will receive.
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// How far behind live this reader is, in chunks (head minus cursor).
    pub fn lag(&self) -> u64 {
        self.inner.read().next_seq.saturating_sub(self.cursor)
    }

    /// Stream time of the next chunk this reader will receive (for `Castomatrix-Start-Time`
    /// and the distance-from-live metric). `None` if that chunk is not stored (lagged, or not
    /// pushed yet).
    pub fn cursor_media_time(&self) -> Option<Duration> {
        let st = self.inner.read();
        if self.cursor == st.next_seq {
            return Some(st.next_media_time);
        }
        let tail = st.chunks.front()?.seq;
        let offset = usize::try_from(self.cursor.checked_sub(tail)?).ok()?;
        st.chunks.get(offset).map(|c| c.media_time)
    }

    /// Waits until there is something new, then appends up to `max` chunk payloads to `out`.
    ///
    /// `out` is the listener's reusable buffer: only `Bytes` handles are pushed, and the
    /// caller clears it after writing, so steady state does no allocation per wake.
    pub async fn next_batch(&mut self, out: &mut Vec<Bytes>, max: usize) -> Batch {
        self.next_batch_or(out, max, || false).await
    }

    /// Like [`RingReader::next_batch`], but returns [`Batch::Interrupted`] as soon as
    /// `interrupt` is true. It is checked before every look at the ring, and again after each
    /// wake-up, including one from [`RingHandle::nudge`]. So whoever makes `interrupt` true and
    /// then nudges the ring is never missed: if the check came too early, the nudge comes
    /// after the reader marked the ring seen, and wakes it.
    ///
    /// One wait instead of two: a listener that also awaited a second channel would register
    /// with it on every chunk, under a lock shared by every listener (`BENCHMARKS.md`
    /// 2026-11-23).
    pub async fn next_batch_or(
        &mut self,
        out: &mut Vec<Bytes>,
        max: usize,
        mut interrupt: impl FnMut() -> bool,
    ) -> Batch {
        let next = self.next_with(|reader, open| {
            if open && interrupt() {
                return Some(Batch::Interrupted);
            }
            reader.try_batch(out, max)
        });
        next.await.unwrap_or(Batch::Closed)
    }

    /// Waits for a push or a nudge since the last wait (or since this reader's handle was
    /// made); at once if there was one. False once the writer is gone. Says nothing about
    /// chunks: look with [`RingReader::try_batch`].
    pub async fn changed(&mut self) -> bool {
        self.rx.changed().await.is_ok()
    }

    /// False once the writer is gone (the mount was removed).
    pub fn is_open(&self) -> bool {
        self.rx.has_changed().is_ok()
    }

    /// Calls `look` with this reader now and after every wake-up (a push, a nudge) until it
    /// returns something. Its second argument is false once the writer is gone: that is the
    /// last call, and `None` from it is returned.
    ///
    /// Nothing is held while waiting, so a caller can take a shared buffer inside `look`
    /// instead of keeping one per reader.
    pub async fn next_with<T>(
        &mut self,
        mut look: impl FnMut(&mut Self, bool) -> Option<T>,
    ) -> Option<T> {
        loop {
            // Mark the current head as seen *before* reading the ring: a push (or a nudge)
            // that lands after this line changes the version, so `changed()` below returns
            // at once and no wake-up is lost.
            self.rx.borrow_and_update();
            if let Some(found) = look(self, true) {
                return Some(found);
            }
            if self.rx.changed().await.is_err() {
                // Writer dropped: hand out whatever is left.
                return look(self, false);
            }
        }
    }

    /// Takes what is available now without waiting; `None` when there is nothing new.
    pub fn try_batch(&mut self, out: &mut Vec<Bytes>, max: usize) -> Option<Batch> {
        let st = self.inner.read();
        let head = st.next_seq;
        let tail = st.chunks.front().map_or(head, |c| c.seq);
        if self.cursor < tail {
            let skipped = head - self.cursor;
            self.cursor = head;
            return Some(Batch::Lagged {
                skipped,
                resume_at: head,
            });
        }
        let offset = usize::try_from(self.cursor - tail).unwrap_or(usize::MAX);
        let before = out.len();
        out.extend(
            st.chunks
                .iter()
                .skip(offset)
                .take(max)
                .map(|c| c.data.clone()),
        );
        let taken = out.len() - before;
        self.cursor += taken as u64;
        (taken > 0).then_some(Batch::Chunks(taken))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const TICK: Duration = Duration::from_millis(100);

    fn five_chunks() -> (RingWriter, RingHandle) {
        channel(RingLimits {
            buffer: TICK * 5,
            max_bytes: 1 << 20,
        })
    }

    #[tokio::test]
    async fn a_mirror_holds_what_its_ring_holds() {
        let (w, h) = five_chunks();
        for i in 0..7u8 {
            w.push(Bytes::from(vec![i; 10]), TICK);
        }
        let (mirror, copy) = h.mirror();
        assert_eq!(copy.stats(), h.stats());
        assert_eq!(copy.burst_start(TICK * 2), h.burst_start(TICK * 2));
        let mut r = copy.reader();
        let task = tokio::spawn(mirror.run());
        for i in 7..30u8 {
            w.push(Bytes::from(vec![i; usize::from(i)]), TICK);
            let mut out = Vec::new();
            assert_eq!(r.next_batch(&mut out, 8).await, Batch::Chunks(1));
            assert_eq!(out[0][0], i);
            assert_eq!(copy.stats(), h.stats());
            assert_eq!(r.cursor(), u64::from(i) + 1);
        }
        // The writer goes: what it left is delivered, then the copy closes.
        w.push(Bytes::from_static(b"last"), TICK);
        drop(w);
        task.await.unwrap();
        let mut out = Vec::new();
        assert_eq!(r.next_batch(&mut out, 8).await, Batch::Chunks(1));
        assert_eq!(&out[0][..], b"last");
        assert_eq!(r.next_batch(&mut out, 8).await, Batch::Closed);
    }

    #[tokio::test]
    async fn a_mirror_that_fell_behind_skips_and_its_readers_see_it() {
        let (w, h) = five_chunks();
        w.push(Bytes::from_static(b"a"), TICK);
        let (mirror, copy) = h.mirror();
        let mut r = copy.reader();
        // The mirror's task does not get to run while far more than the buffer goes by.
        for _ in 0..20 {
            w.push(Bytes::from_static(b"b"), TICK);
        }
        let task = tokio::spawn(mirror.run());
        let mut out = Vec::new();
        assert_eq!(
            r.next_batch(&mut out, 8).await,
            Batch::Lagged {
                skipped: 20,
                resume_at: 21
            }
        );
        assert_eq!(copy.stats(), h.stats());
        w.push(Bytes::from_static(b"c"), TICK);
        assert_eq!(r.next_batch(&mut out, 8).await, Batch::Chunks(1));
        assert_eq!(&out[0][..], b"c");
        task.abort();
    }

    #[tokio::test]
    async fn refresh_brings_the_copy_up_to_date_and_nudges_pass_through() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (w, h) = five_chunks();
        let (mirror, copy) = h.mirror();
        w.push(Bytes::from_static(b"x"), TICK);
        assert_eq!(copy.stats().head, 0);
        copy.refresh();
        copy.refresh();
        assert_eq!(copy.stats(), h.stats());

        let task = tokio::spawn(mirror.run());
        let flag = Arc::new(AtomicBool::new(false));
        let (f, mut r) = (Arc::clone(&flag), copy.reader());
        let waiting = tokio::spawn(async move {
            r.next_batch_or(&mut Vec::new(), 8, || f.load(Ordering::Acquire))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        flag.store(true, Ordering::Release);
        h.nudge();
        let got = tokio::time::timeout(Duration::from_secs(1), waiting).await;
        assert_eq!(got.unwrap().unwrap(), Batch::Interrupted);
        task.abort();
    }

    #[tokio::test]
    async fn a_nudge_wakes_a_waiting_reader_only_to_check_its_condition() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (w, h) = channel(RingLimits {
            buffer: Duration::from_secs(1),
            max_bytes: 1 << 20,
        });
        let flag = Arc::new(AtomicBool::new(false));
        let mut r = h.reader();
        let f = Arc::clone(&flag);
        let task = tokio::spawn(async move {
            let mut out = Vec::new();
            let b = r
                .next_batch_or(&mut out, 8, || f.load(Ordering::Acquire))
                .await;
            (b, out.len())
        });
        // A nudge with the condition false: the reader goes on waiting.
        tokio::time::sleep(Duration::from_millis(20)).await;
        h.nudge();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        // Condition set, then the nudge: it returns without taking anything.
        flag.store(true, Ordering::Release);
        h.nudge();
        let (b, n) = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(b, Batch::Interrupted), "{b:?}");
        assert_eq!(n, 0);
        // The chunk is still there for the next call.
        w.push(Bytes::from_static(b"x"), Duration::from_millis(100));
        let mut r = h.reader_at(0);
        let mut out = Vec::new();
        assert!(matches!(r.next_batch(&mut out, 8).await, Batch::Chunks(1)));
    }

    #[tokio::test]
    async fn the_condition_wins_over_waiting_chunks_and_a_closed_writer_still_closes() {
        let (w, h) = channel(RingLimits {
            buffer: Duration::from_secs(1),
            max_bytes: 1 << 20,
        });
        w.push(Bytes::from_static(b"x"), Duration::from_millis(100));
        let mut r = h.reader_at(0);
        let mut out = Vec::new();
        assert!(matches!(
            r.next_batch_or(&mut out, 8, || true).await,
            Batch::Interrupted
        ));
        assert!(out.is_empty());
        assert!(matches!(r.next_batch(&mut out, 8).await, Batch::Chunks(1)));
        // A handle's nudge doesn't keep the channel open.
        drop(w);
        h.nudge();
        assert!(matches!(r.next_batch(&mut out, 8).await, Batch::Closed));
    }

    #[test]
    fn limits_change_while_running() {
        let (w, h) = channel(RingLimits {
            buffer: Duration::from_millis(500),
            max_bytes: 1 << 20,
        });
        for _ in 0..10 {
            w.push(Bytes::from_static(b"x"), Duration::from_millis(100));
        }
        assert_eq!(h.stats().buffered, Duration::from_millis(500));
        h.set_limits(RingLimits {
            buffer: Duration::from_secs(2),
            max_bytes: 1 << 20,
        });
        for _ in 0..10 {
            w.push(Bytes::from_static(b"x"), Duration::from_millis(100));
        }
        assert_eq!(
            h.stats().buffered,
            Duration::from_millis(1500),
            "grew: nothing evicted"
        );
        h.set_limits(RingLimits {
            buffer: Duration::from_millis(300),
            max_bytes: 1 << 20,
        });
        assert_eq!(
            h.stats().buffered,
            Duration::from_millis(1500),
            "trimmed at the next push"
        );
        w.push(Bytes::from_static(b"x"), Duration::from_millis(100));
        assert_eq!(h.stats().buffered, Duration::from_millis(300));
    }

    const MS50: Duration = Duration::from_millis(50);

    fn ring(buffer_ms: u64, max_bytes: usize) -> (RingWriter, RingHandle) {
        channel(RingLimits {
            buffer: Duration::from_millis(buffer_ms),
            max_bytes,
        })
    }

    fn payload(n: u64) -> Bytes {
        Bytes::copy_from_slice(&n.to_be_bytes())
    }

    fn decode(b: &Bytes) -> u64 {
        u64::from_be_bytes(b[..8].try_into().unwrap())
    }

    #[test]
    fn writer_assigns_seq_and_media_time() {
        let (w, h) = ring(10_000, 1 << 20);
        assert_eq!(w.push(payload(0), MS50), 0);
        assert_eq!(w.push(payload(1), Duration::from_millis(26)), 1);
        let s = h.stats();
        assert_eq!((s.head, s.tail, s.chunks, s.bytes), (2, 0, 2, 16));
        assert_eq!(s.media_time, Duration::from_millis(76));
        assert_eq!(w.media_time(), Duration::from_millis(76));
    }

    #[test]
    fn evicts_by_duration() {
        let (w, h) = ring(100, 1 << 20);
        for i in 0..5 {
            w.push(payload(i), MS50);
        }
        let s = h.stats();
        assert_eq!((s.tail, s.head, s.chunks), (3, 5, 2));
        assert_eq!(s.buffered, Duration::from_millis(100));
    }

    #[test]
    fn evicts_by_byte_cap_but_keeps_newest() {
        let (w, h) = ring(60_000, 20);
        for i in 0..5 {
            w.push(payload(i), MS50);
        }
        assert_eq!(h.stats().chunks, 2, "16 bytes fit, 24 don't");
        w.push(Bytes::from(vec![0u8; 100]), MS50);
        let s = h.stats();
        assert_eq!(
            (s.chunks, s.bytes, s.tail),
            (1, 100, 5),
            "oversized chunk kept alone"
        );
    }

    #[tokio::test]
    async fn reader_gets_chunks_in_order_and_coalesced() {
        let (w, h) = ring(10_000, 1 << 20);
        let mut r = h.reader();
        for i in 0..5 {
            w.push(payload(i), MS50);
        }
        let mut out = Vec::new();
        assert_eq!(r.next_batch(&mut out, 64).await, Batch::Chunks(5));
        assert_eq!(out.iter().map(decode).collect::<Vec<_>>(), [0, 1, 2, 3, 4]);
        assert_eq!(r.cursor(), 5);
        assert_eq!(r.lag(), 0);
    }

    #[tokio::test]
    async fn batch_size_is_bounded() {
        let (w, h) = ring(10_000, 1 << 20);
        let mut r = h.reader();
        for i in 0..10 {
            w.push(payload(i), MS50);
        }
        let mut out = Vec::new();
        assert_eq!(r.next_batch(&mut out, 4).await, Batch::Chunks(4));
        out.clear();
        assert_eq!(r.next_batch(&mut out, 4).await, Batch::Chunks(4));
        out.clear();
        assert_eq!(r.next_batch(&mut out, 4).await, Batch::Chunks(2));
        assert_eq!(decode(&out[1]), 9);
    }

    #[tokio::test]
    async fn readers_share_the_same_bytes() {
        let (w, h) = ring(10_000, 1 << 20);
        let (mut a, mut b) = (h.reader(), h.reader());
        w.push(Bytes::from(vec![7u8; 4096]), MS50);
        let (mut oa, mut ob) = (Vec::new(), Vec::new());
        a.next_batch(&mut oa, 8).await;
        b.next_batch(&mut ob, 8).await;
        assert_eq!(
            oa[0].as_ptr(),
            ob[0].as_ptr(),
            "audio must not be copied per listener"
        );
    }

    #[tokio::test]
    async fn waiting_reader_is_woken_by_push() {
        let (w, h) = ring(10_000, 1 << 20);
        let mut r = h.reader();
        let task = tokio::spawn(async move {
            let mut out = Vec::new();
            let batch = r.next_batch(&mut out, 8).await;
            (batch, out)
        });
        tokio::task::yield_now().await;
        w.push(payload(42), MS50);
        let (batch, out) = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("reader was not woken")
            .unwrap();
        assert_eq!(batch, Batch::Chunks(1));
        assert_eq!(decode(&out[0]), 42);
    }

    #[tokio::test]
    async fn slow_reader_lags_then_resumes_at_head() {
        let (w, h) = ring(100, 1 << 20);
        let mut r = h.reader();
        for i in 0..5 {
            w.push(payload(i), MS50);
        }
        let mut out = Vec::new();
        assert_eq!(
            r.next_batch(&mut out, 8).await,
            Batch::Lagged {
                skipped: 5,
                resume_at: 5
            }
        );
        assert!(out.is_empty());
        assert_eq!(r.try_batch(&mut out, 8), None, "nothing new at the head");
        w.push(payload(5), MS50);
        assert_eq!(r.next_batch(&mut out, 8).await, Batch::Chunks(1));
        assert_eq!(decode(&out[0]), 5);
    }

    #[tokio::test]
    async fn closed_after_remaining_chunks_are_delivered() {
        let (w, h) = ring(10_000, 1 << 20);
        let mut r = h.reader();
        w.push(payload(0), MS50);
        w.push(payload(1), MS50);
        drop(w);
        let mut out = Vec::new();
        assert_eq!(r.next_batch(&mut out, 8).await, Batch::Chunks(2));
        assert_eq!(r.next_batch(&mut out, 8).await, Batch::Closed);
        assert_eq!(r.next_batch(&mut out, 8).await, Batch::Closed);
    }

    #[test]
    fn burst_start_by_duration() {
        let (w, h) = ring(10_000, 1 << 20);
        assert_eq!(h.burst_start(Duration::from_secs(2)), 0, "empty ring");
        for i in 0..10 {
            w.push(payload(i), MS50);
        }
        assert_eq!(
            h.burst_start(Duration::from_millis(120)),
            8,
            "2 chunks = 100ms"
        );
        assert_eq!(
            h.burst_start(Duration::from_millis(100)),
            8,
            "exactly 100ms"
        );
        assert_eq!(h.burst_start(Duration::ZERO), 10, "no burst");
        assert_eq!(h.burst_start(Duration::from_secs(60)), 0, "whole ring");
    }

    #[tokio::test]
    async fn reader_with_burst_starts_in_the_past() {
        let (w, h) = ring(10_000, 1 << 20);
        for i in 0..10 {
            w.push(payload(i), MS50);
        }
        let mut r = h.reader_with_burst(Duration::from_millis(150));
        assert_eq!(r.cursor_media_time(), Some(Duration::from_millis(350)));
        let mut out = Vec::new();
        assert_eq!(r.next_batch(&mut out, 64).await, Batch::Chunks(3));
        assert_eq!(out.iter().map(decode).collect::<Vec<_>>(), [7, 8, 9]);
        assert_eq!(r.cursor_media_time(), Some(Duration::from_millis(500)));
    }

    #[tokio::test]
    async fn lagged_reader_has_no_media_time_until_it_resyncs() {
        let (w, h) = ring(100, 1 << 20);
        let mut r = h.reader();
        for i in 0..5 {
            w.push(payload(i), MS50);
        }
        assert_eq!(r.cursor_media_time(), None);
        let mut out = Vec::new();
        r.next_batch(&mut out, 8).await;
        assert_eq!(r.cursor_media_time(), Some(Duration::from_millis(250)));
    }

    /// One writer, many readers on a multi-threaded runtime: every reader must see every
    /// chunk exactly once, in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stress_many_readers_see_every_chunk_once() {
        const READERS: usize = 200;
        const CHUNKS: u64 = 3_000;
        let (w, h) = ring(3_600_000, 1 << 30);
        let mut tasks = Vec::new();
        for _ in 0..READERS {
            let mut r = h.reader();
            tasks.push(tokio::spawn(async move {
                let mut out = Vec::new();
                let mut expected = 0u64;
                loop {
                    match r.next_batch(&mut out, 16).await {
                        Batch::Chunks(_) => {
                            for b in out.drain(..) {
                                assert_eq!(decode(&b), expected, "gap or duplicate");
                                expected += 1;
                            }
                        }
                        Batch::Lagged { .. } => panic!("no eviction expected"),
                        Batch::Closed => return expected,
                        Batch::Interrupted => unreachable!("no condition given"),
                    }
                }
            }));
        }
        let writer = tokio::spawn(async move {
            for i in 0..CHUNKS {
                w.push(payload(i), MS50);
                if i % 7 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            // `w` dropped here: readers drain and see Closed.
        });
        writer.await.unwrap();
        for t in tasks {
            let got = tokio::time::timeout(Duration::from_secs(30), t)
                .await
                .expect("reader stuck")
                .unwrap();
            assert_eq!(got, CHUNKS);
        }
    }

    /// Readers that keep falling behind must only ever lag, never see out-of-order data.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stress_lagging_readers_stay_ordered() {
        let (w, h) = ring(200, 1 << 20);
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let mut r = h.reader();
            tasks.push(tokio::spawn(async move {
                let mut out = Vec::new();
                let mut last: Option<u64> = None;
                let mut lags = 0u32;
                loop {
                    match r.next_batch(&mut out, 2).await {
                        Batch::Chunks(_) => {
                            for b in out.drain(..) {
                                let n = decode(&b);
                                assert!(last.is_none_or(|l| n > l), "out of order");
                                last = Some(n);
                            }
                            // Slow listener: sleep a little now and then.
                            tokio::time::sleep(Duration::from_micros(200)).await;
                        }
                        Batch::Lagged { resume_at, .. } => {
                            lags += 1;
                            assert!(last.is_none_or(|l| resume_at > l));
                        }
                        Batch::Closed => return lags,
                        Batch::Interrupted => unreachable!("no condition given"),
                    }
                }
            }));
        }
        for i in 0..2_000 {
            w.push(payload(i), MS50);
            if i % 3 == 0 {
                tokio::task::yield_now().await;
            }
        }
        drop(w);
        for t in tasks {
            tokio::time::timeout(Duration::from_secs(30), t)
                .await
                .expect("reader stuck")
                .unwrap();
        }
    }

    /// Rough fan-out cost: `cargo test -p cmx-core --release -- --ignored fanout --nocapture`.
    /// Not a benchmark (that is `scripts/bench-listeners.sh`), just a sanity check of the design. Runs on one
    /// thread so wall time is close to CPU time.
    #[tokio::test(flavor = "current_thread")]
    #[ignore]
    async fn fanout_throughput() {
        const READERS: usize = 10_000;
        const CHUNKS: u64 = 500;
        // Pushes run far faster than real time; a ring big enough that nothing is evicted
        // keeps every reader counting.
        let (w, h) = ring(3_600_000, 1 << 30);
        let done = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut tasks = Vec::new();
        for _ in 0..READERS {
            let mut r = h.reader();
            let done = Arc::clone(&done);
            tasks.push(tokio::spawn(async move {
                let mut out = Vec::with_capacity(16);
                let mut n = 0u64;
                while let Batch::Chunks(k) = r.next_batch(&mut out, 16).await {
                    n += k as u64;
                    out.clear();
                }
                done.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            }));
        }
        let chunk = Bytes::from(vec![0u8; 800]); // 50 ms at 128 kbps
        let start = std::time::Instant::now();
        for _ in 0..CHUNKS {
            w.push(chunk.clone(), MS50);
            tokio::task::yield_now().await;
        }
        drop(w);
        for t in tasks {
            t.await.unwrap();
        }
        let elapsed = start.elapsed();
        let deliveries = done.load(std::sync::atomic::Ordering::Relaxed);
        let per = elapsed.as_secs_f64() * 1e9 / deliveries as f64;
        // At 50 ms chunks a live mount pushes 20 chunks per second.
        let core_share = 20.0 * READERS as f64 * per / 1e9;
        eprintln!(
            "{READERS} readers x {CHUNKS} chunks: {deliveries} deliveries in {elapsed:?} = \
             {per:.0} ns each; live at 20 chunks/s that is {:.1}% of one core (ring only, no socket writes)",
            core_share * 100.0
        );
        assert_eq!(deliveries, READERS as u64 * CHUNKS);
    }
}
