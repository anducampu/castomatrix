//! Groups frames into chunks of about `chunk_duration` (spec "Data path" → chunks, not
//! frames). Chunk boundaries are always frame boundaries.

use std::time::Duration;

use bytes::{Bytes, BytesMut};

/// A chunk is emitted at this size whatever its duration: frames can carry no playback time
/// (Ogg pages whose granule doesn't advance) or very little (tiny FLAC blocks), and what is
/// held here is outside the ring's byte cap.
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;

/// Buffers that grew past this are given back after a chunk instead of being kept.
const KEEP_CAPACITY: usize = 64 * 1024;

/// Collects frames until their total duration reaches the target (or their size
/// [`MAX_CHUNK_BYTES`]), then emits one chunk.
#[derive(Debug)]
pub struct Chunker {
    target: Duration,
    buf: BytesMut,
    duration: Duration,
}

impl Chunker {
    /// A chunker emitting chunks of at least `target` playback time.
    pub fn new(target: Duration) -> Self {
        Self {
            target,
            buf: BytesMut::new(),
            duration: Duration::ZERO,
        }
    }

    /// Adds one frame. Returns a finished chunk and its duration once the target is reached.
    pub fn push(&mut self, frame: &[u8], duration: Duration) -> Option<(Bytes, Duration)> {
        self.buf.extend_from_slice(frame);
        self.duration = self.duration.saturating_add(duration);
        if self.duration >= self.target || self.buf.len() >= MAX_CHUNK_BYTES {
            self.flush()
        } else {
            None
        }
    }

    /// Emits whatever is buffered (at the end of a source), or `None` if empty.
    pub fn flush(&mut self) -> Option<(Bytes, Duration)> {
        if self.buf.is_empty() {
            return None;
        }
        let duration = std::mem::take(&mut self.duration);
        let chunk = if self.buf.capacity() > KEEP_CAPACITY {
            std::mem::take(&mut self.buf)
        } else {
            self.buf.split()
        };
        Some((chunk.freeze(), duration))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_frames_to_the_target_duration() {
        let frame = [1u8; 417];
        let d = Duration::from_nanos(26_122_448);
        let mut c = Chunker::new(Duration::from_millis(50));
        assert_eq!(c.push(&frame, d), None);
        let (bytes, dur) = c.push(&frame, d).unwrap();
        assert_eq!(bytes.len(), 834);
        assert_eq!(dur, d * 2);
        assert_eq!(c.flush(), None, "nothing left");
        c.push(&frame, d);
        let (bytes, dur) = c.flush().unwrap();
        assert_eq!((bytes.len(), dur), (417, d));
    }

    #[test]
    fn frames_without_duration_are_cut_by_size() {
        let mut c = Chunker::new(Duration::from_millis(100));
        let page = vec![0u8; 60_000];
        let mut out = 0;
        for _ in 0..1000 {
            if let Some((b, d)) = c.push(&page, Duration::ZERO) {
                assert!(b.len() < MAX_CHUNK_BYTES + page.len(), "{}", b.len());
                assert_eq!(d, Duration::ZERO);
                out += b.len();
            }
            assert!(
                c.buf.len() < MAX_CHUNK_BYTES
                    && c.buf.capacity() <= 2 * (MAX_CHUNK_BYTES + page.len())
            );
        }
        out += c.flush().map_or(0, |(b, _)| b.len());
        assert_eq!(out, 1000 * page.len(), "nothing lost");
    }

    #[test]
    fn a_long_frame_is_its_own_chunk() {
        let mut c = Chunker::new(Duration::from_millis(20));
        let (b, d) = c.push(&[0u8; 100], Duration::from_millis(26)).unwrap();
        assert_eq!((b.len(), d), (100, Duration::from_millis(26)));
    }
}
