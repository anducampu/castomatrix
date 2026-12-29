//! Shared frame splitting for formats with a sync word and self-describing frame headers
//! (MPEG audio, ADTS). Each format supplies only header parsing; the splitter does sync
//! confirmation, resync after junk, and tag skipping.
//!
//! A sync point is trusted only when the *next* frame's header is also valid and from the same
//! stream, so random bytes rarely look like audio. ID3v2 tags (anywhere at a frame boundary)
//! and ID3v1 `TAG` blocks are skipped without being buffered, and frames a format marks as
//! non-audio (MP3 Xing/Info) are dropped: a listener joining mid-stream must only get audio.

use std::marker::PhantomData;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};

/// A framed audio format with a sync word.
pub trait SyncFormat {
    /// Decoded fields of one frame header.
    type Header: Copy + std::fmt::Debug + PartialEq;
    /// Bytes needed to parse a header.
    const HEADER_LEN: usize;
    /// Parses a header from the start of `b` (at least `HEADER_LEN` bytes).
    fn parse(b: &[u8]) -> Option<Self::Header>;
    /// Whole frame length in bytes, header included.
    fn frame_len(h: &Self::Header) -> usize;
    /// Playback duration of one frame.
    fn duration(h: &Self::Header) -> Duration;
    /// True if two headers belong to the same stream (consecutive frames must agree).
    fn same_stream(a: &Self::Header, b: &Self::Header) -> bool;
    /// True for frames that are encoder metadata, not audio (dropped).
    fn is_non_audio(_h: &Self::Header, _frame: &[u8]) -> bool {
        false
    }
}

/// One audio frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<H> {
    pub header: H,
    pub data: Bytes,
    pub duration: Duration,
}

/// Counters of what a splitter dropped, for logs and metrics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    /// Bytes skipped while looking for sync.
    pub junk: u64,
    /// Bytes of ID3v2 and ID3v1 tags.
    pub tags: u64,
    /// Non-audio frames (MP3 Xing/Info/VBRI).
    pub non_audio: u64,
}

/// Longest ID3v2 tag that is skipped. The format allows 256 MiB, for which a source could keep its
/// listeners waiting for hours; with cover art, real ones have a few MiB.
pub const MAX_TAG: usize = 32 * 1024 * 1024;

/// Size of an ID3v2 tag starting at `b` (header, body, footer), or `None` if `b` doesn't start
/// a plausible ID3v2 header, or one of more than [`MAX_TAG`]. Needs 10 bytes.
pub fn id3v2_len(b: &[u8]) -> Option<usize> {
    if b.len() < 10 || &b[..3] != b"ID3" || b[3] == 0xFF || b[4] == 0xFF {
        return None;
    }
    if b[6..10].iter().any(|&x| x & 0x80 != 0) {
        return None; // sizes are "syncsafe": 7 bits per byte
    }
    let size = b[6..10]
        .iter()
        .fold(0usize, |acc, &x| (acc << 7) | usize::from(x));
    let footer = if b[5] & 0x10 != 0 { 10 } else { 0 };
    Some(10 + size + footer).filter(|&len| len <= MAX_TAG)
}

/// Most bytes of one ID3v2 tag kept for reading its title (the text frames come first in
/// practice; large pictures after them are skipped, never buffered).
pub const MAX_TAG_CAPTURE: usize = 64 * 1024;

/// Keeps the first [`MAX_TAG_CAPTURE`] bytes of the ID3v2 tag being skipped, and the newest
/// complete one (the newest title wins anyway). Memory stays below two captures however many
/// tags a stream sends between two `take` calls.
#[derive(Debug, Default)]
pub struct TagCapture {
    current: Option<(BytesMut, usize)>,
    done: Option<Bytes>,
}

impl TagCapture {
    /// A tag of `len` bytes starts.
    pub fn start(&mut self, len: usize) {
        self.finish();
        let want = len.min(MAX_TAG_CAPTURE);
        self.current = Some((BytesMut::with_capacity(want.min(4096)), want));
    }

    /// Bytes of the tag being skipped, in order.
    pub fn add(&mut self, bytes: &[u8]) {
        if let Some((buf, want)) = &mut self.current {
            let n = (*want - buf.len()).min(bytes.len());
            buf.extend_from_slice(&bytes[..n]);
            if buf.len() == *want {
                self.finish();
            }
        }
    }

    fn finish(&mut self) {
        if let Some((buf, _)) = self.current.take() {
            self.done = Some(buf.freeze());
        }
    }

    /// Bytes held (the tag being captured and the newest complete one).
    pub fn held(&self) -> usize {
        self.current.as_ref().map_or(0, |(b, _)| b.len()) + self.done.as_ref().map_or(0, Bytes::len)
    }

    /// The newest complete tag (or its first [`MAX_TAG_CAPTURE`] bytes) since the last call.
    pub fn take(&mut self) -> Vec<Bytes> {
        self.done.take().into_iter().collect()
    }
}

/// Headers from a *different* stream than the one we were in (other sample rate, layer,
/// profile…) are treated as junk until this many junk bytes have passed. A fake header in junk
/// can claim a frame of several KB; without this rule the splitter would wait for that many
/// bytes before rejecting it, stalling the good frames behind it. The cost: if an encoder
/// really changes parameters mid-connection (rare; encoders reconnect when reconfigured), up
/// to this much of the new stream is dropped before it is accepted.
const RESYNC_ANY_AFTER: u64 = 16 * 1024;

/// Incremental splitter for one [`SyncFormat`].
#[derive(Debug)]
pub struct SyncSplitter<F: SyncFormat> {
    buf: BytesMut,
    /// Bytes of a tag still to skip (tags can be large; they are skipped, never buffered).
    skip: usize,
    /// The start of each skipped ID3v2 tag, for in-band titles.
    tags: TagCapture,
    /// Header of the last frame accepted while in sync.
    synced: Option<F::Header>,
    /// Header of the last accepted frame, kept after sync is lost.
    last: Option<F::Header>,
    /// Junk bytes since the last accepted frame, to detect a source sending something else.
    junk_run: u64,
    dropped: Dropped,
    _format: PhantomData<F>,
}

impl<F: SyncFormat> Default for SyncSplitter<F> {
    fn default() -> Self {
        Self {
            buf: BytesMut::new(),
            skip: 0,
            tags: TagCapture::default(),
            synced: None,
            last: None,
            junk_run: 0,
            dropped: Dropped::default(),
            _format: PhantomData,
        }
    }
}

impl<F: SyncFormat> SyncSplitter<F> {
    /// A splitter at the start of a stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// What was dropped so far.
    pub fn dropped(&self) -> Dropped {
        self.dropped
    }

    /// Junk bytes since the last good frame.
    pub fn junk_run(&self) -> u64 {
        self.junk_run
    }

    /// ID3v2 tags met since the last call (at most [`MAX_TAG_CAPTURE`] bytes of each).
    pub fn take_tags(&mut self) -> Vec<Bytes> {
        self.tags.take()
    }

    /// Header of the last accepted frame.
    pub fn last_header(&self) -> Option<F::Header> {
        self.last
    }

    /// Bytes buffered waiting for the rest of a frame (bounded by the largest frame plus a
    /// header look-ahead).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Feeds bytes in and appends every complete audio frame to `out`.
    pub fn feed(&mut self, mut input: &[u8], out: &mut Vec<Frame<F::Header>>) {
        if self.skip > 0 {
            let n = self.skip.min(input.len());
            self.tags.add(&input[..n]);
            self.skip -= n;
            input = &input[n..];
        }
        self.buf.extend_from_slice(input);
        self.drain(out);
    }

    fn drop_junk(&mut self, n: usize) {
        self.buf.advance(n);
        self.dropped.junk += n as u64;
        self.junk_run += n as u64;
        self.synced = None;
    }

    fn drain(&mut self, out: &mut Vec<Frame<F::Header>>) {
        loop {
            if self.skip > 0 {
                let n = self.skip.min(self.buf.len());
                self.tags.add(&self.buf[..n]);
                self.buf.advance(n);
                self.skip -= n;
                if self.skip > 0 {
                    return;
                }
            }
            if self.buf.len() < F::HEADER_LEN.max(4) {
                return;
            }
            // Tags at a frame boundary.
            if self.buf.starts_with(b"ID3") {
                if self.buf.len() < 10 {
                    return;
                }
                if let Some(len) = id3v2_len(&self.buf) {
                    self.dropped.tags += len as u64;
                    self.tags.start(len);
                    self.skip = len;
                    continue;
                }
            }
            if self.synced.is_some() && self.buf.starts_with(b"TAG") {
                if self.buf.len() < 128 {
                    return;
                }
                self.buf.advance(128);
                self.dropped.tags += 128;
                continue;
            }

            let Some(header) = F::parse(&self.buf) else {
                self.drop_junk(1);
                continue;
            };
            let len = F::frame_len(&header);
            if len < F::HEADER_LEN {
                self.drop_junk(1);
                continue;
            }
            match self.synced {
                Some(prev) if F::same_stream(&prev, &header) => {
                    if self.buf.len() < len {
                        return;
                    }
                }
                _ => {
                    let other_stream = self.last.is_some_and(|l| !F::same_stream(&l, &header));
                    if other_stream && self.junk_run < RESYNC_ANY_AFTER {
                        self.drop_junk(1);
                        continue;
                    }
                    // Not in sync: confirm with the following header before trusting this one.
                    if self.buf.len() < len + F::HEADER_LEN {
                        return;
                    }
                    let next = &self.buf[len..];
                    let confirmed = next.starts_with(b"ID3")
                        || next.starts_with(b"TAG")
                        || F::parse(next).is_some_and(|n| F::same_stream(&n, &header));
                    if !confirmed {
                        self.drop_junk(1);
                        continue;
                    }
                }
            }
            let data = self.buf.split_to(len).freeze();
            self.synced = Some(header);
            self.last = Some(header);
            self.junk_run = 0;
            if F::is_non_audio(&header, &data) {
                self.dropped.non_audio += 1;
                continue;
            }
            out.push(Frame {
                header,
                duration: F::duration(&header),
                data,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tags_of_a_plausible_size_are_skipped() {
        let tag = |size: [u8; 4]| [b"ID3\x04\0\0".as_slice(), &size].concat();
        assert_eq!(id3v2_len(&tag([0, 0, 1, 0])), Some(138));
        // 32 MiB less the header, one byte more, and the most the format allows.
        assert_eq!(id3v2_len(&tag([15, 127, 127, 118])), Some(MAX_TAG));
        assert_eq!(id3v2_len(&tag([15, 127, 127, 119])), None);
        assert_eq!(id3v2_len(&tag([127; 4])), None);
    }

    /// Its content is then junk, so the source is dropped instead of being waited for.
    #[test]
    fn an_endless_tag_is_junk() {
        let mut s = SyncSplitter::<crate::mp3::Mpeg>::new();
        let mut out = Vec::new();
        s.feed(b"ID3\x04\0\0\x7F\x7F\x7F\x7F", &mut out);
        s.feed(&[0; 1000], &mut out);
        assert!(s.junk_run() > 1000 && out.is_empty());
    }
}
