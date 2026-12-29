//! Placing ICY metadata blocks into a listener's audio (spec "Delivery outputs", "Data path").
//!
//! With `Icy-MetaData: 1`, a metadata block follows every `metaint` audio bytes. Observed
//! (Icecast 2.4.4, `tests/fixtures/observed/icecast-2.4.4/icy-mp3-first-block.bin`): the
//! first block a listener receives carries the current title; later blocks are a single
//! `0x00` until the title changes.
//!
//! Nothing is copied: audio chunks are cut with `Bytes::slice` at the block boundaries and the
//! mount's block (encoded once per change) is shared by every listener.

use bytes::Bytes;

use crate::metadata::empty_block;

/// One listener's position in the ICY block schedule.
#[derive(Debug, Clone)]
pub struct IcyCursor {
    metaint: usize,
    /// Audio bytes until the next block.
    until: usize,
    /// Sequence number of the metadata last sent to this listener.
    sent: Option<u64>,
    /// The stream changed under the listener: its player still shows the old title, so the
    /// next block must replace it, with an empty title if the new stream has none.
    stale: bool,
}

impl IcyCursor {
    /// A cursor for a new listener with interval `metaint` (must be > 0).
    pub fn new(metaint: usize) -> Self {
        let metaint = metaint.max(1);
        Self {
            metaint,
            until: metaint,
            sent: None,
            stale: false,
        }
    }

    /// The listener now plays another stream (a fallback switch): the next block carries that
    /// stream's current title, or clears the old one if it has none. Sequence numbers from
    /// different streams are not comparable, so what was sent before is forgotten. The byte
    /// count to the next block is kept, so the `metaint` framing stays exact.
    pub fn switch_stream(&mut self) {
        self.sent = None;
        self.stale = true;
    }

    /// Takes note of `len` audio bytes that go out as they are, if no block is due up to and
    /// including their end. False, and nothing changes, if one is: then use [`IcyCursor::push`].
    pub fn pass(&mut self, len: usize) -> bool {
        let clear = len < self.until;
        if clear {
            self.until -= len;
        }
        clear
    }

    /// Appends `chunk` to `out`, inserting a metadata block every `metaint` audio bytes.
    /// `current` is the mount's current metadata as `(seq, encoded block)`, if any.
    pub fn push(&mut self, chunk: &Bytes, current: Option<(u64, &Bytes)>, out: &mut Vec<Bytes>) {
        let mut rest = chunk.clone();
        while !rest.is_empty() {
            let take = self.until.min(rest.len());
            out.push(rest.split_to(take));
            self.until -= take;
            if self.until == 0 {
                out.push(self.next_block(current));
                self.until = self.metaint;
            }
        }
    }

    fn next_block(&mut self, current: Option<(u64, &Bytes)>) -> Bytes {
        match current {
            Some((seq, block)) if self.sent != Some(seq) => {
                self.sent = Some(seq);
                self.stale = false;
                block.clone()
            }
            None if self.stale => {
                self.stale = false;
                Bytes::from_static(CLEAR_TITLE)
            }
            _ => empty_block(),
        }
    }
}

/// A block with an empty title: `StreamTitle='';` (15 bytes) padded to one 16-byte unit.
const CLEAR_TITLE: &[u8] = b"\x01StreamTitle='';\0";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_streams_resends_or_clears_the_title() {
        let block_a = Bytes::from_static(b"\x01StreamTitle='A';\0\0");
        let block_b = Bytes::from_static(b"\x01StreamTitle='B';\0\0");
        let chunk = Bytes::from(vec![0u8; 4]);
        let mut c = IcyCursor::new(4);
        let mut out = Vec::new();
        c.push(&chunk, Some((7, &block_a)), &mut out);
        assert_eq!(out[1], block_a);
        // Another stream whose seq happens to be the same: still sent.
        c.switch_stream();
        out.clear();
        c.push(&chunk, Some((7, &block_b)), &mut out);
        assert_eq!(out[1], block_b);
        out.clear();
        c.push(&chunk, Some((7, &block_b)), &mut out);
        assert_eq!(&out[1][..], &[0], "unchanged afterwards");
        // A stream with no title: the old one is cleared once.
        c.switch_stream();
        out.clear();
        c.push(&chunk, None, &mut out);
        c.push(&chunk, None, &mut out);
        assert_eq!(&out[1][..], CLEAR_TITLE);
        assert_eq!(CLEAR_TITLE.len(), 17);
        assert_eq!(&out[3][..], &[0]);
    }

    /// Removes the blocks from an interleaved stream, checking each sits exactly every
    /// `metaint` audio bytes. Returns (audio, blocks).
    fn deinterleave(stream: &[u8], metaint: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut audio = Vec::new();
        let mut blocks = Vec::new();
        let mut rest = stream;
        loop {
            let take = metaint.min(rest.len());
            audio.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if rest.is_empty() {
                return (audio, blocks);
            }
            let len = 1 + usize::from(rest[0]) * 16;
            blocks.push(rest[..len].to_vec());
            rest = &rest[len..];
        }
    }

    fn block(text: &str) -> Bytes {
        let mut b = vec![u8::try_from(text.len().div_ceil(16)).unwrap()];
        b.extend_from_slice(text.as_bytes());
        b.resize(1 + usize::from(b[0]) * 16, 0);
        Bytes::from(b)
    }

    fn run(chunks: &[usize], metaint: usize, current: Option<(u64, &Bytes)>) -> Vec<u8> {
        let mut c = IcyCursor::new(metaint);
        let mut out = Vec::new();
        let mut n = 0u8;
        for &len in chunks {
            let chunk = Bytes::from(
                (0..len)
                    .map(|_| {
                        n = n.wrapping_add(1);
                        n
                    })
                    .collect::<Vec<_>>(),
            );
            c.push(&chunk, current, &mut out);
        }
        out.concat()
    }

    #[test]
    fn blocks_sit_exactly_every_metaint_bytes_across_chunk_shapes() {
        let title = block("StreamTitle='A - B';");
        for chunks in [
            vec![1000],
            vec![1, 2, 3, 994],
            vec![100; 10],
            vec![37; 27],
            vec![999, 1],
        ] {
            for metaint in [1, 7, 100, 333, 1000, 5000] {
                let stream = run(&chunks, metaint, Some((1, &title)));
                let (audio, blocks) = deinterleave(&stream, metaint);
                let total: usize = chunks.iter().sum();
                assert_eq!(audio.len(), total, "{chunks:?} metaint {metaint}");
                assert_eq!(
                    blocks.len(),
                    total / metaint,
                    "{chunks:?} metaint {metaint}"
                );
                let expected_audio: Vec<u8> = (1..=total).map(|i| (i % 256) as u8).collect();
                assert_eq!(audio, expected_audio, "audio unchanged");
            }
        }
    }

    #[test]
    fn first_block_has_the_title_then_zero_until_it_changes() {
        let a = block("StreamTitle='A';");
        let b = block("StreamTitle='B';");
        let mut c = IcyCursor::new(10);
        let mut out = Vec::new();
        let chunk = Bytes::from(vec![0u8; 30]);
        c.push(&chunk, Some((1, &a)), &mut out);
        c.push(&chunk, Some((2, &b)), &mut out);
        let blocks: Vec<Bytes> = out.iter().filter(|p| p.len() != 10).cloned().collect();
        assert_eq!(
            blocks,
            [
                a,
                empty_block(),
                empty_block(),
                b,
                empty_block(),
                empty_block()
            ]
        );
    }

    #[test]
    fn no_metadata_means_empty_blocks() {
        let stream = run(&[50], 10, None);
        let (_, blocks) = deinterleave(&stream, 10);
        assert_eq!(blocks, vec![vec![0u8]; 5]);
    }

    /// Using `pass` where it applies changes nothing on the wire.
    #[test]
    fn passing_and_pushing_give_the_same_stream() {
        let title = block("StreamTitle='T';");
        for sizes in [&[1usize, 9, 10, 11, 3][..], &[10], &[4, 6], &[25, 1], &[9]] {
            let (mut a, mut b) = (IcyCursor::new(10), IcyCursor::new(10));
            let (mut pushed, mut mixed) = (Vec::new(), Vec::new());
            let mut passed = 0;
            for &n in sizes.iter().cycle().take(40) {
                let chunk = Bytes::from(vec![7u8; n]);
                a.push(&chunk, Some((1, &title)), &mut pushed);
                if b.pass(n) {
                    passed += 1;
                    mixed.push(chunk);
                } else {
                    b.push(&chunk, Some((1, &title)), &mut mixed);
                }
            }
            assert_eq!(pushed.concat(), mixed.concat(), "{sizes:?}");
            assert!(passed > 0 || sizes.iter().all(|&n| n >= 10));
        }
    }

    #[test]
    fn audio_is_never_copied() {
        let chunk = Bytes::from(vec![7u8; 100]);
        let mut c = IcyCursor::new(30);
        let mut out = Vec::new();
        c.push(&chunk, None, &mut out);
        let audio: Vec<&Bytes> = out.iter().filter(|p| p.len() > 1).collect();
        assert_eq!(
            audio[0].as_ptr(),
            chunk.as_ptr(),
            "slices share the chunk's memory"
        );
        assert_eq!(audio[1].as_ptr(), chunk[30..].as_ptr());
    }
}
