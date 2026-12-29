//! Codec detection from the stream itself (spec "Ingest": "Codec and parameters are detected
//! from the stream, not trusted from headers").
//!
//! - MP3: an MPEG audio header (layer bits not `00`) confirmed by the next frame's header.
//! - AAC: an ADTS header (layer bits `00`) confirmed the same way.
//! - Ogg: an `OggS` capture pattern with stream structure version 0.
//! - Native FLAC: the `fLaC` stream marker.
//!
//! A leading ID3v2 tag (some MP3 encoders send one first) is skipped without buffering it.
//! Bytes before the first sync are tolerated; the splitter drops them as junk.

use bytes::{Bytes, BytesMut};

use crate::Codec;
use crate::adts::Adts;
use crate::mp3::Mpeg;
use crate::sync::{SyncFormat, TagCapture, id3v2_len};

/// Give up after this many bytes (after any leading tag) without finding a known codec.
pub const MAX_SCAN: usize = 64 * 1024;

/// Most bytes of leading tags before the stream counts as unknown: room for large cover art,
/// but a stream of nothing but tags is not waited on forever.
pub const MAX_LEADING_TAGS: u64 = 32 * 1024 * 1024;

/// Result of [`Detector::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection {
    /// More bytes are needed.
    NeedMore,
    /// The codec is known. `replay` holds every byte seen after the leading tag, to feed to
    /// the codec's splitter.
    Found { codec: Codec, replay: Bytes },
    /// No known codec in [`MAX_SCAN`] bytes. `replay` holds them, for opaque relaying.
    Unknown { replay: Bytes },
}

/// Incremental codec detector.
#[derive(Debug, Default)]
pub struct Detector {
    buf: BytesMut,
    /// Bytes of a leading tag still to skip.
    skip: usize,
    /// True once the start of the stream has been checked for a tag.
    tag_checked: bool,
    /// Positions below this were fully examined and matched nothing.
    scanned: usize,
    tag_bytes: u64,
    /// The start of each leading ID3v2 tag, for in-band titles.
    tags: TagCapture,
}

/// Outcome of examining one position.
enum Probe {
    Match(Codec),
    NoMatch,
    /// Something might start here, but more bytes are needed to tell.
    Undecided,
}

fn confirm<F: SyncFormat>(b: &[u8]) -> Probe {
    let Some(h) = F::parse(b) else {
        return Probe::NoMatch;
    };
    let len = F::frame_len(&h);
    match b.get(len..len + F::HEADER_LEN) {
        None => Probe::Undecided,
        Some(next) => match F::parse(next) {
            Some(n) if F::same_stream(&h, &n) => Probe::Match(Codec::Mp3), // codec set by caller
            _ => Probe::NoMatch,
        },
    }
}

fn probe(b: &[u8]) -> Probe {
    if b.len() < 7 {
        return Probe::Undecided;
    }
    if b.starts_with(b"OggS") {
        return if b[4] == 0 {
            Probe::Match(Codec::Ogg)
        } else {
            Probe::NoMatch
        };
    }
    if b.starts_with(b"fLaC") {
        return Probe::Match(Codec::Flac);
    }
    if b[0] != 0xFF {
        return Probe::NoMatch;
    }
    match confirm::<Mpeg>(b) {
        Probe::Match(_) => return Probe::Match(Codec::Mp3),
        Probe::Undecided => return Probe::Undecided,
        Probe::NoMatch => {}
    }
    match confirm::<Adts>(b) {
        Probe::Match(_) => Probe::Match(Codec::Aac),
        other => other,
    }
}

impl Detector {
    /// A detector at the start of a stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes of leading tags skipped.
    pub fn tag_bytes(&self) -> u64 {
        self.tag_bytes
    }

    /// Leading ID3v2 tags (their first [`crate::sync::MAX_TAG_CAPTURE`] bytes) since the last
    /// call.
    pub fn take_tags(&mut self) -> Vec<Bytes> {
        self.tags.take()
    }

    /// Feeds bytes in.
    pub fn feed(&mut self, mut input: &[u8]) -> Detection {
        if self.skip > 0 {
            let n = self.skip.min(input.len());
            self.tags.add(&input[..n]);
            self.skip -= n;
            input = &input[n..];
        }
        self.buf.extend_from_slice(input);

        while !self.tag_checked {
            if self.buf.len() < 10 {
                let maybe_tag = b"ID3".starts_with(&self.buf[..self.buf.len().min(3)]);
                if maybe_tag {
                    return Detection::NeedMore;
                }
            }
            match id3v2_len(&self.buf) {
                Some(_) if self.tag_bytes >= MAX_LEADING_TAGS => {
                    return Detection::Unknown {
                        replay: self.buf.split().freeze(),
                    };
                }
                Some(len) => {
                    self.tag_bytes += len as u64;
                    let here = len.min(self.buf.len());
                    self.tags.start(len);
                    self.tags.add(&self.buf[..here]);
                    let _ = self.buf.split_to(here);
                    self.skip = len - here;
                    if self.skip > 0 {
                        return Detection::NeedMore;
                    }
                    // Another tag may follow; check again.
                }
                None => self.tag_checked = true,
            }
        }

        let mut pos = self.scanned;
        while pos < self.buf.len() {
            match probe(&self.buf[pos..]) {
                Probe::Match(codec) => {
                    return Detection::Found {
                        codec,
                        replay: self.buf.split().freeze(),
                    };
                }
                Probe::NoMatch => {
                    pos += 1;
                    self.scanned = pos;
                }
                Probe::Undecided => break,
            }
        }
        if self.buf.len() >= MAX_SCAN {
            return Detection::Unknown {
                replay: self.buf.split().freeze(),
            };
        }
        Detection::NeedMore
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mp3(n: usize) -> Vec<u8> {
        (0..n)
            .flat_map(|_| crate::mp3::tests::frame_128k(false))
            .collect()
    }
    fn aac(n: usize) -> Vec<u8> {
        (0..n)
            .flat_map(|_| crate::adts::tests::frame(4, 371))
            .collect()
    }

    fn detect(input: &[u8]) -> Detection {
        Detector::new().feed(input)
    }

    fn codec(d: &Detection) -> Option<Codec> {
        match d {
            Detection::Found { codec, .. } => Some(*codec),
            _ => None,
        }
    }

    #[test]
    fn detects_each_codec() {
        assert_eq!(codec(&detect(&mp3(3))), Some(Codec::Mp3));
        assert_eq!(codec(&detect(&aac(3))), Some(Codec::Aac));
        assert_eq!(
            codec(&detect(b"OggS\x00\x02\x00\x00\x00\x00\x00\x00")),
            Some(Codec::Ogg)
        );
        assert_eq!(codec(&detect(b"fLaC\x00\x00\x00\x22")), Some(Codec::Flac));
    }

    #[test]
    fn replay_keeps_every_byte_after_the_tag() {
        let mut input = vec![0x00, 0x11, 0x22]; // junk before sync
        input.extend(mp3(3));
        let Detection::Found { replay, .. } = detect(&input) else {
            panic!("not found");
        };
        assert_eq!(replay, input);
    }

    #[test]
    fn skips_a_leading_id3_tag_even_if_large() {
        let size: usize = 300_000;
        let mut tag = b"ID3\x04\x00\x00".to_vec();
        tag.extend_from_slice(&[
            (size >> 21) as u8 & 0x7F,
            (size >> 14) as u8 & 0x7F,
            (size >> 7) as u8 & 0x7F,
            size as u8 & 0x7F,
        ]);
        let mut d = Detector::new();
        assert_eq!(d.feed(&tag[..5]), Detection::NeedMore, "partial tag header");
        assert_eq!(d.feed(&tag[5..]), Detection::NeedMore);
        for _ in 0..(size / 10_000) {
            assert_eq!(
                d.feed(&[0xFF; 10_000]),
                Detection::NeedMore,
                "tag body is skipped"
            );
        }
        let stream = aac(3);
        let Detection::Found { codec, replay } = d.feed(&stream) else {
            panic!("not found");
        };
        assert_eq!(codec, Codec::Aac);
        assert_eq!(replay, stream, "the tag is not replayed");
        assert_eq!(d.tag_bytes(), 10 + size as u64);
        let tags = d.take_tags();
        assert_eq!(tags.len(), 1, "its start is kept for in-band titles");
        assert_eq!(tags[0].len(), crate::sync::MAX_TAG_CAPTURE);
        assert!(tags[0].starts_with(b"ID3\x04") && tags[0][10..].iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn endless_leading_tags_keep_memory_bounded_and_give_up() {
        // Back-to-back 64 KiB tags: only the newest capture is held, and past
        // MAX_LEADING_TAGS the stream counts as unknown.
        let body = 64 * 1024usize;
        let mut tag = b"ID3\x03\x00\x00".to_vec();
        tag.extend_from_slice(&[
            (body >> 21) as u8 & 0x7F,
            (body >> 14) as u8 & 0x7F,
            (body >> 7) as u8 & 0x7F,
            body as u8 & 0x7F,
        ]);
        tag.extend(std::iter::repeat_n(0x41u8, body));
        let mut d = Detector::new();
        let mut fed = 0u64;
        loop {
            match d.feed(&tag) {
                Detection::NeedMore => {}
                Detection::Unknown { .. } => break,
                Detection::Found { .. } => panic!("no codec in tags"),
            }
            assert!(d.tags.held() <= 2 * crate::sync::MAX_TAG_CAPTURE);
            fed += tag.len() as u64;
            assert!(
                fed <= MAX_LEADING_TAGS + 2 * tag.len() as u64,
                "gave up in time"
            );
        }
        assert_eq!(d.take_tags().len(), 1);
    }

    #[test]
    fn needs_two_frames_and_works_byte_by_byte() {
        let input = mp3(2);
        let mut d = Detector::new();
        let mut found = None;
        for (i, b) in input.iter().enumerate() {
            match d.feed(std::slice::from_ref(b)) {
                Detection::NeedMore => {}
                Detection::Found { codec, replay } => {
                    found = Some((i, codec, replay.len()));
                    break;
                }
                Detection::Unknown { .. } => panic!("unknown"),
            }
        }
        let (at, codec, replay_len) = found.expect("detected");
        assert_eq!(codec, Codec::Mp3);
        assert_eq!(at, 417 + 3, "decided once the second header is complete");
        assert_eq!(replay_len, 417 + 4);
    }

    #[test]
    fn noise_is_unknown_after_the_scan_limit() {
        let noise: Vec<u8> = (0..MAX_SCAN as u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8 & 0x7F)
            .collect();
        let mut d = Detector::new();
        let half = MAX_SCAN / 2;
        assert_eq!(d.feed(&noise[..half]), Detection::NeedMore);
        let Detection::Unknown { replay } = d.feed(&noise[half..]) else {
            panic!("expected unknown");
        };
        assert_eq!(replay.len(), MAX_SCAN);
    }

    #[test]
    fn a_single_fake_header_is_not_enough() {
        let mut input = crate::mp3::tests::frame_128k(false);
        input.extend_from_slice(&[0x12; 600]); // no second header
        assert_eq!(detect(&input), Detection::NeedMore);
    }

    #[test]
    fn ogg_with_a_bad_version_is_not_ogg() {
        assert_eq!(
            detect(b"OggS\x01\x00\x00\x00\x00\x00\x00"),
            Detection::NeedMore
        );
    }
}
