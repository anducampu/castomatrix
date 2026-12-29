//! MPEG audio (MP3, also Layer I/II) frame splitting for pass-through ingest
//! (spec "Ingest", "Data path").
//!
//! Clean-room, from the public MPEG-1/2/2.5 audio frame header layout (ISO/IEC 11172-3 and
//! 13818-3 as described in public documentation): an 11-bit sync word, then version, layer,
//! protection, bitrate index, sample-rate index, padding, private, channel mode, mode
//! extension, copyright, original and emphasis fields.
//!
//! Splitting itself (sync confirmation, resync, tag skipping) is shared with ADTS in
//! [`crate::sync`]; this module only describes the header. Xing/Info/VBRI header frames are
//! marked non-audio so they never reach listeners.

use std::time::Duration;

use crate::sync::{SyncFormat, SyncSplitter};

/// MPEG version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Mpeg1,
    Mpeg2,
    Mpeg25,
}

/// MPEG audio layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    I,
    II,
    III,
}

/// Decoded fields of a frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: Version,
    pub layer: Layer,
    pub crc: bool,
    pub bitrate_kbps: u32,
    pub sample_rate: u32,
    pub padding: bool,
    pub mono: bool,
}

const BITRATES_V1: [[u32; 15]; 3] = [
    [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ], // Layer I
    [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ], // Layer II
    [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ], // Layer III
];
const BITRATES_V2: [[u32; 15]; 2] = [
    [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ], // Layer I
    [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160], // Layer II and III
];

impl Header {
    /// Parses a 4-byte frame header. `None` if it is not a valid, supported header
    /// (reserved values, free-format or invalid bitrate, reserved emphasis).
    pub fn parse(b: [u8; 4]) -> Option<Self> {
        if b[0] != 0xFF || b[1] & 0xE0 != 0xE0 {
            return None;
        }
        let version = match (b[1] >> 3) & 0b11 {
            0b00 => Version::Mpeg25,
            0b10 => Version::Mpeg2,
            0b11 => Version::Mpeg1,
            _ => return None,
        };
        let layer = match (b[1] >> 1) & 0b11 {
            0b01 => Layer::III,
            0b10 => Layer::II,
            0b11 => Layer::I,
            _ => return None,
        };
        let crc = b[1] & 1 == 0;
        let br_index = usize::from(b[2] >> 4);
        if br_index == 0 || br_index == 15 {
            return None; // free format (length unknown) or invalid
        }
        let bitrate_kbps = match (version, layer) {
            (Version::Mpeg1, Layer::I) => BITRATES_V1[0][br_index],
            (Version::Mpeg1, Layer::II) => BITRATES_V1[1][br_index],
            (Version::Mpeg1, Layer::III) => BITRATES_V1[2][br_index],
            (_, Layer::I) => BITRATES_V2[0][br_index],
            (_, _) => BITRATES_V2[1][br_index],
        };
        let base_rate = match (b[2] >> 2) & 0b11 {
            0 => 44_100,
            1 => 48_000,
            2 => 32_000,
            _ => return None,
        };
        let sample_rate = match version {
            Version::Mpeg1 => base_rate,
            Version::Mpeg2 => base_rate / 2,
            Version::Mpeg25 => base_rate / 4,
        };
        if b[3] & 0b11 == 0b10 {
            return None; // reserved emphasis
        }
        Some(Self {
            version,
            layer,
            crc,
            bitrate_kbps,
            sample_rate,
            padding: b[2] & 0b10 != 0,
            mono: b[3] >> 6 == 0b11,
        })
    }

    /// Samples per channel in one frame.
    pub fn samples(&self) -> u32 {
        match (self.layer, self.version) {
            (Layer::I, _) => 384,
            (Layer::II, _) | (Layer::III, Version::Mpeg1) => 1152,
            (Layer::III, _) => 576,
        }
    }

    /// Frame length in bytes, header included.
    pub fn frame_len(&self) -> usize {
        let br = self.bitrate_kbps * 1000;
        let pad = u32::from(self.padding);
        let len = match self.layer {
            Layer::I => (12 * br / self.sample_rate + pad) * 4,
            _ => self.samples() / 8 * br / self.sample_rate + pad,
        };
        len as usize
    }

    /// Playback duration of one frame, from the sample count (no rounding drift beyond 1 ns
    /// per frame).
    pub fn duration(&self) -> Duration {
        Duration::from_nanos(
            u64::from(self.samples()) * 1_000_000_000 / u64::from(self.sample_rate),
        )
    }

    /// Frames of one stream keep version, layer and sample rate.
    fn same_stream(&self, other: &Header) -> bool {
        self.version == other.version
            && self.layer == other.layer
            && self.sample_rate == other.sample_rate
    }

    /// Offset of the Xing/Info tag inside a Layer III frame (after header, CRC, side info).
    fn xing_offset(&self) -> usize {
        let side = match (self.version, self.mono) {
            (Version::Mpeg1, false) => 32,
            (Version::Mpeg1, true) => 17,
            (_, false) => 17,
            (_, true) => 9,
        };
        4 + if self.crc { 2 } else { 0 } + side
    }

    /// True if `frame` (a whole frame starting with this header) is a Xing, Info or VBRI
    /// header frame: an encoder's file header, not audio.
    fn is_vbr_header(&self, frame: &[u8]) -> bool {
        if self.layer != Layer::III {
            return false;
        }
        let at = |off: usize| frame.get(off..off + 4);
        matches!(at(self.xing_offset()), Some(b"Xing" | b"Info")) || at(36) == Some(b"VBRI")
    }
}

/// MPEG audio as a [`SyncFormat`].
#[derive(Debug, Clone, Copy)]
pub struct Mpeg;

impl SyncFormat for Mpeg {
    type Header = Header;
    const HEADER_LEN: usize = 4;

    fn parse(b: &[u8]) -> Option<Header> {
        Header::parse([*b.first()?, *b.get(1)?, *b.get(2)?, *b.get(3)?])
    }
    fn frame_len(h: &Header) -> usize {
        h.frame_len()
    }
    fn duration(h: &Header) -> Duration {
        h.duration()
    }
    fn same_stream(a: &Header, b: &Header) -> bool {
        a.same_stream(b)
    }
    fn is_non_audio(h: &Header, frame: &[u8]) -> bool {
        h.is_vbr_header(frame)
    }
}

/// One MPEG audio frame.
pub type Frame = crate::sync::Frame<Header>;

/// Incremental MPEG audio frame splitter.
pub type Mp3Splitter = SyncSplitter<Mpeg>;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// MPEG-1 Layer III, 128 kbps, 44.1 kHz, stereo, no CRC: 417 bytes (418 padded).
    pub(crate) fn frame_128k(padding: bool) -> Vec<u8> {
        let mut f = vec![0xFF, 0xFB, 0x90 | if padding { 0b10 } else { 0 }, 0x00];
        let len = if padding { 418 } else { 417 };
        f.resize(len, 0x55);
        f
    }

    fn split(input: &[u8]) -> (Vec<Frame>, Mp3Splitter) {
        let mut s = Mp3Splitter::new();
        let mut out = Vec::new();
        s.feed(input, &mut out);
        (out, s)
    }

    fn stream(n: usize) -> Vec<u8> {
        (0..n).flat_map(|i| frame_128k(i % 3 == 1)).collect()
    }

    #[test]
    fn header_fields_and_lengths() {
        let h = Header::parse([0xFF, 0xFB, 0x90, 0x00]).unwrap();
        assert_eq!(
            (h.version, h.layer, h.bitrate_kbps, h.sample_rate),
            (Version::Mpeg1, Layer::III, 128, 44_100)
        );
        assert_eq!(h.frame_len(), 417);
        assert_eq!(h.samples(), 1152);
        assert_eq!(h.duration(), Duration::from_nanos(26_122_448));
        // MPEG-2 Layer III, 64 kbps, 22.05 kHz: 576 samples, 72*64000/22050 = 208 bytes.
        let h2 = Header::parse([0xFF, 0xF3, 0x80, 0xC0]).unwrap();
        assert_eq!(
            (h2.version, h2.bitrate_kbps, h2.sample_rate, h2.mono),
            (Version::Mpeg2, 64, 22_050, true)
        );
        assert_eq!(h2.frame_len(), 208);
        assert_eq!(h2.samples(), 576);
        // MPEG-1 Layer II, 192 kbps, 48 kHz: 144*192000/48000 = 576 bytes.
        let h3 = Header::parse([0xFF, 0xFD, 0xA4, 0x00]).unwrap();
        assert_eq!(
            (h3.layer, h3.bitrate_kbps, h3.sample_rate),
            (Layer::II, 192, 48_000)
        );
        assert_eq!(h3.frame_len(), 576);
        // MPEG-1 Layer I, 384 kbps, 48 kHz: (12*384000/48000)*4 = 384 bytes.
        let h4 = Header::parse([0xFF, 0xFF, 0xC4, 0x00]).unwrap();
        assert_eq!(
            (h4.layer, h4.frame_len(), h4.samples()),
            (Layer::I, 384, 384)
        );
    }

    #[test]
    fn rejects_invalid_headers() {
        for b in [
            [0xFF, 0xFB, 0x00, 0x00], // free format
            [0xFF, 0xFB, 0xF0, 0x00], // bitrate index 15
            [0xFF, 0xFB, 0x9C, 0x00], // sample rate 3
            [0xFF, 0xEB, 0x90, 0x00], // version "reserved" (01)
            [0xFF, 0xF9, 0x90, 0x00], // layer "reserved" (00)
            [0xFF, 0xFB, 0x90, 0x02], // emphasis reserved
            [0xFE, 0xFB, 0x90, 0x00], // no sync
            [0xFF, 0x1B, 0x90, 0x00], // partial sync
        ] {
            assert!(Header::parse(b).is_none(), "{b:02x?}");
        }
    }

    #[test]
    fn splits_frames_with_padding() {
        let (frames, s) = split(&stream(10));
        // The last frame can't be confirmed while not in sync... but we are in sync after the
        // first, so all 10 come out.
        assert_eq!(frames.len(), 10);
        assert_eq!(frames[1].data.len(), 418);
        assert_eq!(frames[0].data.len(), 417);
        assert_eq!(s.dropped(), crate::sync::Dropped::default());
        assert_eq!(s.buffered(), 0);
    }

    #[test]
    fn byte_by_byte_feeding_gives_the_same_frames() {
        let input = stream(6);
        let mut s = Mp3Splitter::new();
        let mut out = Vec::new();
        for b in &input {
            s.feed(std::slice::from_ref(b), &mut out);
        }
        // Until sync is confirmed the first frame needs the next header; afterwards each frame
        // comes out as soon as it is complete.
        assert_eq!(out.len(), 6);
        let joined: Vec<u8> = out.iter().flat_map(|f| f.data.to_vec()).collect();
        assert_eq!(joined, input);
    }

    #[test]
    fn resyncs_after_garbage() {
        let mut input = stream(3);
        input.extend_from_slice(&[0x00, 0xFF, 0xFB, 0x12, 0x34, 0xFF]); // junk with a fake sync
        input.extend(stream(3));
        let (frames, s) = split(&input);
        assert_eq!(frames.len(), 6);
        assert_eq!(s.dropped().junk, 6);
        assert_eq!(s.junk_run(), 0);
    }

    #[test]
    fn a_lone_valid_header_in_noise_is_not_trusted() {
        let mut input = vec![0u8; 100];
        input.extend_from_slice(&frame_128k(false)); // one frame, followed by noise, not a header
        input.extend_from_slice(&[0x11; 500]);
        let (frames, s) = split(&input);
        assert!(frames.is_empty());
        assert!(s.junk_run() > 500);
    }

    #[test]
    fn skips_id3v2_at_start_and_between_frames() {
        let mut tag = b"ID3\x04\x00\x00".to_vec();
        tag.extend_from_slice(&[0, 0, 0x02, 0x00]); // 256-byte body (syncsafe)
        tag.extend(std::iter::repeat_n(0xFFu8, 256)); // body full of sync-like bytes
        let mut input = tag.clone();
        input.extend(stream(3));
        input.extend(tag);
        input.extend(stream(3));
        let (frames, mut s) = split(&input);
        assert_eq!(frames.len(), 6);
        assert_eq!(s.dropped().tags, 2 * 266);
        assert_eq!(s.dropped().junk, 0);
        let tags = s.take_tags();
        assert_eq!(tags.len(), 1, "the newest is kept for in-band titles");
        assert!(tags[0].len() == 266 && tags[0].starts_with(b"ID3"));
        assert!(s.take_tags().is_empty());
    }

    #[test]
    fn keeps_only_the_start_of_a_large_tag_fed_byte_by_byte() {
        use crate::sync::MAX_TAG_CAPTURE;
        let size: usize = 100_000;
        let mut tag = b"ID3\x03\x00\x00".to_vec();
        tag.extend_from_slice(&[
            (size >> 21) as u8 & 0x7F,
            (size >> 14) as u8 & 0x7F,
            (size >> 7) as u8 & 0x7F,
            size as u8 & 0x7F,
        ]);
        tag.extend((0..size).map(|i| i as u8));
        let mut input = stream(2);
        input.extend(&tag);
        input.extend(stream(2));
        let mut s = Mp3Splitter::new();
        let mut frames = Vec::new();
        for chunk in input.chunks(777) {
            s.feed(chunk, &mut frames);
        }
        assert_eq!(frames.len(), 4);
        let tags = s.take_tags();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].len(), MAX_TAG_CAPTURE);
        assert_eq!(&tags[0][..], &tag[..MAX_TAG_CAPTURE]);
    }

    #[test]
    fn skips_large_id3_without_buffering_it() {
        let size: usize = 1 << 20; // 1 MiB of cover art
        let mut s = Mp3Splitter::new();
        let mut out = Vec::new();
        let syncsafe = [
            (size >> 21) as u8 & 0x7F,
            (size >> 14) as u8 & 0x7F,
            (size >> 7) as u8 & 0x7F,
            size as u8 & 0x7F,
        ];
        let mut head = b"ID3\x03\x00\x00".to_vec();
        head.extend_from_slice(&syncsafe);
        s.feed(&head, &mut out);
        for _ in 0..(size / 4096) {
            s.feed(&[0xFF; 4096], &mut out);
            assert!(s.buffered() < 8192, "tag bytes must not be buffered");
        }
        s.feed(&stream(2), &mut out);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn drops_xing_and_info_frames() {
        let mut xing = frame_128k(false);
        xing[36..40].copy_from_slice(b"Xing"); // 4 + 32 side info, MPEG-1 stereo
        let mut info = frame_128k(false);
        info[36..40].copy_from_slice(b"Info");
        let mut input = xing;
        input.extend(stream(2));
        input.extend(info);
        input.extend(stream(2));
        let (frames, s) = split(&input);
        assert_eq!(frames.len(), 4);
        assert_eq!(s.dropped().non_audio, 2);
    }

    #[test]
    fn drops_id3v1_tags_between_tracks() {
        let mut input = stream(2);
        let mut tag = b"TAG".to_vec();
        tag.resize(128, b' ');
        input.extend(tag);
        input.extend(stream(2));
        let (frames, s) = split(&input);
        assert_eq!(frames.len(), 4);
        assert_eq!(s.dropped().tags, 128);
    }

    #[test]
    fn random_input_never_panics_and_stays_bounded() {
        let mut state: u64 = 0xdead_beef_cafe_f00d;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut s = Mp3Splitter::new();
        let mut out = Vec::new();
        for i in 0..20_000u64 {
            let len = usize::try_from(next() % 700).unwrap();
            let mut piece: Vec<u8> = (0..len)
                .map(|_| u8::try_from(next() & 0xFF).unwrap())
                .collect();
            if i % 7 == 0 {
                piece.extend(frame_128k(next() % 2 == 0));
            }
            if i % 11 == 0 {
                piece.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x01\x00");
            }
            s.feed(&piece, &mut out);
            out.clear();
            assert!(s.buffered() < 8 * 1024, "buffer grew to {}", s.buffered());
        }
    }
}
