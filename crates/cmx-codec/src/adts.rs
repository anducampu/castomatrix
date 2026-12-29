//! AAC in ADTS framing (AAC-LC, HE-AAC, HE-AACv2), the format Icecast sources send for AAC
//! (observed: Icecast 2.4.4 relays `audio/aac` ADTS from ffmpeg unchanged).
//!
//! Clean-room, from the public ADTS header layout (ISO/IEC 13818-7 / 14496-3 as described in
//! public documentation): 12-bit sync `0xFFF`, ID, layer (always `00`), protection-absent,
//! profile, sampling-frequency index, private bit, channel configuration, four copy/home bits,
//! 13-bit frame length (header included), 11-bit buffer fullness and the number of raw data
//! blocks minus one. 7 bytes, or 9 with a CRC.
//!
//! HE-AAC note: with implicit SBR/PS signalling the header carries the *core* sample rate
//! (half the output rate). Durations are still exact, because the core rate and the core
//! sample count (1024 per raw block) go together.

use std::time::Duration;

use crate::sync::{SyncFormat, SyncSplitter};

/// Sampling-frequency index table.
const SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

/// Decoded fields of an ADTS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// `false`: MPEG-4, `true`: MPEG-2.
    pub mpeg2: bool,
    pub crc: bool,
    /// Audio object type minus one (1 = AAC-LC).
    pub profile: u8,
    /// Core sample rate (half the output rate for HE-AAC with implicit SBR).
    pub sample_rate: u32,
    /// 0 means "defined in the stream" (program config element).
    pub channel_config: u8,
    /// Frame length in bytes, header included.
    pub frame_len: usize,
    /// Raw data blocks in this frame (1–4).
    pub blocks: u8,
}

impl Header {
    /// Parses a header from the first 7 bytes of `b`.
    pub fn parse(b: &[u8]) -> Option<Self> {
        let b: [u8; 7] = b.get(..7)?.try_into().ok()?;
        if b[0] != 0xFF || b[1] & 0xF6 != 0xF0 {
            return None; // sync 0xFFF and layer 00
        }
        let sfi = usize::from((b[2] >> 2) & 0x0F);
        let sample_rate = *SAMPLE_RATES.get(sfi)?;
        let crc = b[1] & 1 == 0;
        let frame_len =
            (usize::from(b[3] & 0x03) << 11) | (usize::from(b[4]) << 3) | usize::from(b[5] >> 5);
        let header_len = if crc { 9 } else { 7 };
        if frame_len <= header_len {
            return None;
        }
        Some(Self {
            mpeg2: b[1] & 0x08 != 0,
            crc,
            profile: b[2] >> 6,
            sample_rate,
            channel_config: ((b[2] & 0x01) << 2) | (b[3] >> 6),
            frame_len,
            blocks: (b[6] & 0x03) + 1,
        })
    }

    /// Playback duration: 1024 samples per raw data block.
    pub fn duration(&self) -> Duration {
        Duration::from_nanos(
            u64::from(self.blocks) * 1024 * 1_000_000_000 / u64::from(self.sample_rate),
        )
    }
}

/// ADTS as a [`SyncFormat`].
#[derive(Debug, Clone, Copy)]
pub struct Adts;

impl SyncFormat for Adts {
    type Header = Header;
    const HEADER_LEN: usize = 7;

    fn parse(b: &[u8]) -> Option<Header> {
        Header::parse(b)
    }
    fn frame_len(h: &Header) -> usize {
        h.frame_len
    }
    fn duration(h: &Header) -> Duration {
        h.duration()
    }
    fn same_stream(a: &Header, b: &Header) -> bool {
        a.mpeg2 == b.mpeg2
            && a.profile == b.profile
            && a.sample_rate == b.sample_rate
            && a.channel_config == b.channel_config
    }
}

/// One ADTS frame.
pub type Frame = crate::sync::Frame<Header>;

/// Incremental ADTS frame splitter.
pub type AdtsSplitter = SyncSplitter<Adts>;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An ADTS frame: MPEG-4, no CRC, AAC-LC, sample-rate index `sfi`, stereo, `len` bytes,
    /// one raw block.
    pub(crate) fn frame(sfi: u8, len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len];
        f[0] = 0xFF;
        f[1] = 0xF1; // sync, MPEG-4, layer 00, protection absent
        f[2] = (1 << 6) | (sfi << 2); // profile 1 (LC), channel config high bit 0
        f[3] = (2 << 6) | ((len >> 11) as u8 & 0x03); // channel config 2 (stereo)
        f[4] = (len >> 3) as u8;
        f[5] = ((len & 0x07) as u8) << 5 | 0x1F; // buffer fullness 0x7FF (VBR)
        f[6] = 0xFC; // fullness low bits, 1 raw block
        for (i, b) in f.iter_mut().enumerate().skip(7) {
            *b = (i % 200) as u8 + 1;
        }
        f
    }

    #[test]
    fn parses_header_fields() {
        let h = Header::parse(&frame(4, 371)).unwrap();
        assert_eq!(h.sample_rate, 44_100);
        assert_eq!(
            (h.profile, h.channel_config, h.frame_len, h.blocks),
            (1, 2, 371, 1)
        );
        assert!(!h.crc && !h.mpeg2);
        assert_eq!(h.duration(), Duration::from_nanos(23_219_954)); // 1024 / 44100 s
        // HE-AAC at 48 kHz output: the header says 24 kHz core, same 42.67 ms frame.
        let he = Header::parse(&frame(6, 200)).unwrap();
        assert_eq!(he.sample_rate, 24_000);
        assert_eq!(he.duration(), Duration::from_nanos(42_666_666));
    }

    #[test]
    fn crc_and_multiple_blocks() {
        let mut f = frame(3, 600);
        f[1] = 0xF0; // protection present: 9-byte header
        f[6] = 0xFC | 0x03; // 4 raw blocks
        let h = Header::parse(&f).unwrap();
        assert!(h.crc);
        assert_eq!(h.blocks, 4);
        assert_eq!(h.duration(), Duration::from_nanos(85_333_333)); // 4096 / 48000 s
    }

    #[test]
    fn rejects_invalid_headers() {
        let good = frame(4, 371);
        let mut mp3_like = good.clone();
        mp3_like[1] = 0xFB; // layer bits 01: MPEG audio, not ADTS
        let mut bad_rate = good.clone();
        bad_rate[2] = (1 << 6) | (13 << 2);
        let mut too_short = frame(4, 371);
        too_short[3] &= !0x03;
        too_short[4] = 0;
        too_short[5] &= 0x1F; // frame length 0
        for (name, f) in [("mp3", mp3_like), ("rate", bad_rate), ("len", too_short)] {
            assert!(Header::parse(&f).is_none(), "{name}");
        }
        assert!(Header::parse(&good[..6]).is_none(), "needs 7 bytes");
    }

    #[test]
    fn splits_a_stream_and_resyncs() {
        let mut input: Vec<u8> = [371, 380, 365, 400]
            .iter()
            .flat_map(|&l| frame(4, l))
            .collect();
        input.extend_from_slice(&[0xFF, 0xF1, 0x00, 0x13]); // junk with a fake sync
        input.extend((0..5).flat_map(|_| frame(4, 371)));
        let mut s = AdtsSplitter::new();
        let mut out = Vec::new();
        s.feed(&input, &mut out);
        assert_eq!(out.len(), 9);
        assert_eq!(out[1].data.len(), 380);
        assert_eq!(s.dropped().junk, 4);
    }

    #[test]
    fn a_rate_change_is_accepted_after_the_resync_window() {
        let mut input: Vec<u8> = (0..3).flat_map(|_| frame(4, 371)).collect();
        input.extend((0..80).flat_map(|_| frame(3, 371))); // 48 kHz from here, ~30 KB
        let mut s = AdtsSplitter::new();
        let mut out = Vec::new();
        s.feed(&input, &mut out);
        let new_rate = out
            .iter()
            .filter(|f| f.header.sample_rate == 48_000)
            .count();
        assert_eq!(out.len() - new_rate, 3);
        assert!(
            new_rate > 30,
            "new stream accepted after the window: {new_rate}"
        );
        assert!(s.dropped().junk >= 16 * 1024, "{:?}", s.dropped());
    }

    #[test]
    fn a_fake_long_frame_after_junk_does_not_stall() {
        let mut input: Vec<u8> = (0..4).flat_map(|_| frame(4, 371)).collect();
        // Junk whose bytes form a valid header for another stream claiming an 8 KB frame.
        input.extend_from_slice(&[0xFF, 0xF1, 0x00, 0x13]);
        input.extend((0..3).flat_map(|_| frame(4, 371)));
        let mut s = AdtsSplitter::new();
        let mut out = Vec::new();
        s.feed(&input, &mut out);
        assert_eq!(
            out.len(),
            7,
            "frames after the fake header come out at once"
        );
    }

    #[test]
    fn random_input_never_panics_and_stays_bounded() {
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut s = AdtsSplitter::new();
        let mut out = Vec::new();
        for i in 0..20_000u64 {
            let len = usize::try_from(next() % 700).unwrap();
            let mut piece: Vec<u8> = (0..len)
                .map(|_| u8::try_from(next() & 0xFF).unwrap())
                .collect();
            if i % 5 == 0 {
                piece.extend(frame(
                    u8::try_from(next() % 13).unwrap(),
                    8 + usize::try_from(next() % 2000).unwrap(),
                ));
            }
            s.feed(&piece, &mut out);
            out.clear();
            assert!(s.buffered() < 16 * 1024, "buffer grew to {}", s.buffered());
        }
    }
}
