//! Native FLAC streams (`audio/flac`, not in Ogg), for pass-through.
//!
//! Clean-room, from the public FLAC format specification (RFC 9639):
//! - The stream starts with `fLaC` and metadata blocks (1 header byte: "last" flag and type;
//!   24-bit length). `STREAMINFO` (type 0, 34 bytes) comes first and holds the sample rate.
//!   That whole header is captured and sent to every new listener first.
//! - Frames start with a 14-bit sync code (`0xFFF8`/`0xFFF9` with the blocking-strategy bit),
//!   block-size and sample-rate codes, channel assignment, sample size, a UTF-8-style coded
//!   frame/sample number, optional block size and sample rate fields, and a CRC-8 of the
//!   header. A frame ends with a CRC-16 of the whole frame.
//!
//! Frame headers carry no length, so a frame runs until the next valid header, and is only
//! accepted when its CRC-16 matches: false syncs inside audio data are rejected. The cost is
//! one frame of extra delay (typically 4096 samples, ~90 ms).

use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};

use crate::AudioFrame;

/// Largest stream header captured (metadata can carry cover art).
pub const MAX_HEADER: usize = 1024 * 1024;
/// Largest frame accepted; longer means lost sync.
pub const MAX_FRAME: usize = 256 * 1024;
/// Scan-work budget. Bytes scanned for frame candidates that turned out false are paid from a
/// credit of at most `MAX_WASTED_SCAN`, refilled by `WASTE_PER_INPUT_BYTE` per byte received.
/// A crafted stream full of fake headers would otherwise cost quadratic CPU (each fake header
/// scans up to its size bound); with the budget, work stays linear in the recent input, also
/// when fakes alternate with tiny valid frames or follow a long good stream. A real stream
/// wastes almost nothing: a false header needs a CRC-8 match.
pub const MAX_WASTED_SCAN: u64 = 8 * 1024 * 1024;
/// See [`MAX_WASTED_SCAN`].
pub const WASTE_PER_INPUT_BYTE: u64 = 16;

/// CRC-8, polynomial 0x07, initial value 0 (FLAC frame headers).
pub fn crc8(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 {
                (crc << 1) ^ 0x07
            } else {
                crc << 1
            };
        }
    }
    crc
}

const CRC16_TABLE: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x8005
            } else {
                crc << 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Continues a CRC-16, polynomial 0x8005, initial value 0, MSB first (FLAC frame footers).
pub fn crc16(mut crc: u16, data: &[u8]) -> u16 {
    for &b in data {
        crc = (crc << 8) ^ CRC16_TABLE[usize::from((crc >> 8) as u8 ^ b)];
    }
    crc
}

/// What the splitter produces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlacEvent {
    /// `fLaC` and every metadata block: listeners get this before any frame.
    Header { bytes: Bytes, sample_rate: u32 },
    /// One audio frame.
    Audio(AudioFrame),
    /// A further `fLaC` stream header in the middle of the stream, as when files are joined end
    /// to end. Only its metadata is of use (the title): a player can't take a second stream
    /// header mid-stream, so it is not relayed. Frames after it use its `STREAMINFO`.
    Tags(Bytes),
}

/// The body of the first `VORBIS_COMMENT` block (type 4) in a native FLAC stream header
/// (`fLaC` then metadata blocks: 1 byte last-flag and type, 3 bytes big-endian length).
pub fn vorbis_comment(header: &[u8]) -> Option<&[u8]> {
    let mut at = 4usize;
    if !header.starts_with(b"fLaC") {
        return None;
    }
    loop {
        let h = header.get(at..at + 4)?;
        let len = (usize::from(h[1]) << 16) | (usize::from(h[2]) << 8) | usize::from(h[3]);
        let body = header.get(at + 4..at + 4 + len)?;
        if h[0] & 0x7F == 4 {
            return Some(body);
        }
        if h[0] & 0x80 != 0 {
            return None;
        }
        at += 4 + len;
    }
}

/// Why a FLAC stream can't be relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlacError {
    /// Missing `fLaC`, `STREAMINFO` not first, or a zero sample rate.
    BadHeader,
    /// Metadata larger than [`MAX_HEADER`].
    HeaderTooLarge,
}

/// Fields needed from a frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameHeader {
    len: usize,
    block_size: u32,
    sample_rate: Option<u32>,
    /// Variable block size: `number` is a sample number, not a frame number.
    variable: bool,
    number: u64,
    channels: u32,
    /// Bits per sample, `None`: from `STREAMINFO`.
    bits: Option<u32>,
}

impl FrameHeader {
    /// The coded number the next frame must carry.
    fn next_number(&self) -> u64 {
        if self.variable {
            self.number + u64::from(self.block_size)
        } else {
            self.number + 1
        }
    }

    /// Upper bound on this frame's length: never more than the same samples stored verbatim,
    /// plus header, padding and footer. Scanning further means the header was false.
    fn max_len(&self, stream_bits: u32) -> usize {
        let bits = u64::from(self.bits.unwrap_or(stream_bits).max(8));
        // Side channels in stereo decorrelation carry one extra bit.
        let raw = u64::from(self.block_size) * u64::from(self.channels) * (bits + 1) / 8;
        usize::try_from(raw)
            .unwrap_or(MAX_FRAME)
            .saturating_add(1024)
            .min(MAX_FRAME)
    }
}

/// Parses a frame header at the start of `b`. `Ok(None)`: need more bytes; `Err(())`: not a
/// valid header.
fn frame_header(b: &[u8]) -> Result<Option<FrameHeader>, ()> {
    if b.len() < 5 {
        return Ok(None);
    }
    if b[0] != 0xFF || b[1] & 0xFE != 0xF8 {
        return Err(());
    }
    let bs_code = b[2] >> 4;
    let sr_code = b[2] & 0x0F;
    let channels = b[3] >> 4;
    let sample_size = (b[3] >> 1) & 0x07;
    if bs_code == 0 || sr_code == 15 || channels > 10 || sample_size == 3 || b[3] & 1 != 0 {
        return Err(());
    }
    // UTF-8-style coded number: the count of leading 1 bits gives the extra byte count.
    let ones = b[4].leading_ones();
    let extra = match ones {
        0 => 0,
        2..=7 => (ones - 1) as usize,
        _ => return Err(()),
    };
    let mut pos = 5 + extra;
    if b.len() < pos {
        return Ok(None);
    }
    if b[5..pos].iter().any(|&c| c & 0xC0 != 0x80) {
        return Err(());
    }
    let mut number = u64::from(b[4] & 0x7F_u8.checked_shr(ones).unwrap_or(0));
    for &c in &b[5..pos] {
        number = (number << 6) | u64::from(c & 0x3F);
    }
    let channel_count = if channels < 8 {
        u32::from(channels) + 1
    } else {
        2
    };
    let bits = match sample_size {
        1 => Some(8),
        2 => Some(12),
        4 => Some(16),
        5 => Some(20),
        6 => Some(24),
        7 => Some(32),
        _ => None,
    };
    // Optional block-size and sample-rate fields follow, then the CRC-8.
    let bs_extra = match bs_code {
        6 => 1,
        7 => 2,
        _ => 0,
    };
    let sr_extra = match sr_code {
        12 => 1,
        13 | 14 => 2,
        _ => 0,
    };
    if b.len() < pos + bs_extra + sr_extra + 1 {
        return Ok(None);
    }
    let block_size = match bs_code {
        1 => 192,
        2..=5 => 576 << (bs_code - 2),
        6 => u32::from(b[pos]) + 1,
        7 => u32::from(u16::from_be_bytes([b[pos], b[pos + 1]])) + 1,
        _ => 256 << (bs_code - 8),
    };
    pos += bs_extra;
    let sample_rate = match sr_code {
        0 => None,
        1 => Some(88_200),
        2 => Some(176_400),
        3 => Some(192_000),
        4 => Some(8_000),
        5 => Some(16_000),
        6 => Some(22_050),
        7 => Some(24_000),
        8 => Some(32_000),
        9 => Some(44_100),
        10 => Some(48_000),
        11 => Some(96_000),
        12 => Some(u32::from(b[pos]) * 1000),
        13 => Some(u32::from(u16::from_be_bytes([b[pos], b[pos + 1]]))),
        _ => Some(u32::from(u16::from_be_bytes([b[pos], b[pos + 1]])) * 10),
    };
    pos += sr_extra;
    if crc8(&b[..pos]) != b[pos] {
        return Err(());
    }
    Ok(Some(FrameHeader {
        len: pos + 1,
        block_size,
        sample_rate: sample_rate.filter(|&r| r > 0),
        variable: b[1] & 1 != 0,
        number,
        channels: channel_count,
        bits,
    }))
}

/// Longest playback time one frame may claim.
const MAX_FRAME_DURATION: Duration = Duration::from_secs(10);

#[derive(Debug)]
enum State {
    /// Reading `fLaC` and the metadata blocks.
    Header,
    /// Splitting frames.
    Frames {
        sample_rate: u32,
        /// Bits per sample from `STREAMINFO`, for frames that don't say.
        bits: u32,
        /// Scan position inside the buffered frame candidate, and the CRC-16 of
        /// `buf[..scan - 2]` (the bytes that would precede a footer ending at `scan`).
        scan: usize,
        crc: u16,
    },
}

/// Work wasted on false candidates, against a credit earned by input and capped, so it stays
/// bounded per unit of time however long the stream has run.
#[derive(Debug)]
struct Budget {
    credit: u64,
    /// Work wasted so far.
    wasted: u64,
    /// The credit ran out: the stream is lost for good.
    lost: bool,
}

impl Budget {
    fn new() -> Self {
        Self {
            credit: MAX_WASTED_SCAN,
            wasted: 0,
            lost: false,
        }
    }

    fn earn(&mut self, input: usize) {
        let earned = (input as u64).saturating_mul(WASTE_PER_INPUT_BYTE);
        self.credit = self.credit.saturating_add(earned).min(MAX_WASTED_SCAN);
    }

    fn spend(&mut self, work: usize) {
        let work = work as u64;
        self.wasted = self.wasted.saturating_add(work);
        self.lost |= work > self.credit;
        self.credit = self.credit.saturating_sub(work);
    }
}

/// Incremental native-FLAC splitter.
#[derive(Debug)]
pub struct FlacSplitter {
    buf: BytesMut,
    state: State,
    junk: u64,
    junk_run: u64,
    budget: Budget,
    /// Where the next metadata block header starts, and what `STREAMINFO` said, while a stream
    /// header (the first, or a later one) is being read.
    header_pos: usize,
    info: Option<(u32, u32)>,
}

impl Default for FlacSplitter {
    fn default() -> Self {
        Self::new()
    }
}

impl FlacSplitter {
    /// A splitter at the start of a stream (which must begin with `fLaC`).
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
            state: State::Header,
            junk: 0,
            junk_run: 0,
            budget: Budget::new(),
            header_pos: 4,
            info: None,
        }
    }

    /// Junk bytes dropped while resyncing.
    pub fn junk(&self) -> u64 {
        self.junk
    }

    /// Junk bytes since the last good frame; `u64::MAX` once the scan-work budget
    /// ([`MAX_WASTED_SCAN`]) is spent, so callers drop the stream.
    pub fn junk_run(&self) -> u64 {
        if self.budget.lost {
            u64::MAX
        } else {
            self.junk_run
        }
    }

    /// Bytes buffered (bounded by [`MAX_HEADER`] or [`MAX_FRAME`] plus one input).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Feeds bytes in and appends events to `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<FlacEvent>) -> Result<(), FlacError> {
        self.budget.earn(input.len());
        self.buf.extend_from_slice(input);
        if matches!(self.state, State::Header) {
            let Some((len, sample_rate, bits)) = self.header_len()? else {
                return Ok(());
            };
            out.push(FlacEvent::Header {
                bytes: self.buf.split_to(len).freeze(),
                sample_rate,
            });
            self.header_pos = 4;
            self.info = None;
            self.state = State::Frames {
                sample_rate,
                bits,
                scan: 0,
                crc: 0,
            };
        }
        self.frames(out);
        Ok(())
    }

    /// Emits the last frame at the end of the stream, if the remaining bytes form one.
    pub fn finish(&mut self, out: &mut Vec<FlacEvent>) {
        let State::Frames { sample_rate, .. } = self.state else {
            return;
        };
        if let Ok(Some(h)) = frame_header(&self.buf) {
            let n = self.buf.len();
            if n >= h.len + 2
                && crc16(0, &self.buf[..n - 2])
                    == u16::from_be_bytes([self.buf[n - 2], self.buf[n - 1]])
            {
                let data = self.buf.split().freeze();
                out.push(FlacEvent::Audio(frame(data, h, sample_rate)));
            }
        }
    }

    /// Length of the complete stream header and the sample rate, once buffered.
    fn header_len(&mut self) -> Result<Option<(usize, u32, u32)>, FlacError> {
        walk_header(&self.buf, &mut self.header_pos, &mut self.info)
    }

    /// A stream header at the start of the buffer while splitting frames: `Some(true)` once it
    /// is complete and emitted, `None` while more bytes are needed, `Some(false)` if it is not
    /// a valid header (its first byte is then junk). Bounded by [`MAX_HEADER`] like the first.
    fn later_header(&mut self, out: &mut Vec<FlacEvent>) -> Option<bool> {
        match walk_header(&self.buf, &mut self.header_pos, &mut self.info) {
            Ok(None) => None,
            done => {
                let reached = self.header_pos;
                self.header_pos = 4;
                self.info = None;
                let Ok(Some((len, rate, b))) = done else {
                    // Only its first byte is dropped, so the bytes this walk went through are
                    // scanned again, and may hold more fakes: charge them, as for a false frame.
                    self.budget.spend(reached.saturating_add(4));
                    return Some(false);
                };
                // Not a good frame: `junk_run` goes on, so junk between tiny headers still
                // adds up to a lost stream.
                out.push(FlacEvent::Tags(self.buf.split_to(len).freeze()));
                self.state = State::Frames {
                    sample_rate: rate,
                    bits: b,
                    scan: 0,
                    crc: 0,
                };
                Some(true)
            }
        }
    }

    fn drop_junk(&mut self, n: usize) {
        self.buf.advance(n);
        self.junk += n as u64;
        self.junk_run += n as u64;
        if let State::Frames { scan, crc, .. } = &mut self.state {
            *scan = 0;
            *crc = 0;
        }
    }

    fn frames(&mut self, out: &mut Vec<FlacEvent>) {
        /// Outcome of scanning for the end of the frame at the start of the buffer.
        enum Found {
            Frame(usize),
            /// The next frame's header is here but this frame's CRC-16 failed: corrupt.
            Corrupt(usize),
            /// Scanned past the size bound: this header was false.
            False,
        }
        loop {
            if self.budget.lost {
                return; // lost: stop spending CPU on this stream
            }
            let State::Frames {
                sample_rate, bits, ..
            } = self.state
            else {
                return;
            };
            // A further stream header (files joined end to end), or else a frame, starts here.
            if starts_like_header(&self.buf) {
                match self.later_header(out) {
                    Some(true) => continue,
                    None => return,
                    Some(false) => {
                        self.drop_junk(1);
                        continue;
                    }
                }
            }
            let header = match frame_header(&self.buf) {
                Ok(Some(h)) => h,
                Ok(None) => return,
                Err(()) => {
                    self.drop_junk(1);
                    continue;
                }
            };
            let limit = header.max_len(bits);
            let State::Frames { scan, crc, .. } = &mut self.state else {
                return;
            };
            // Look for the next frame header after this header and a 2-byte footer, keeping a
            // running CRC-16 of the bytes before each candidate footer.
            if *scan < header.len + 2 {
                *crc = crc16(0, &self.buf[..header.len]);
                *scan = header.len + 2;
            }
            let mut found = None;
            while *scan + 2 <= self.buf.len() {
                let p = *scan;
                if p > limit {
                    found = Some(Found::False);
                    break;
                }
                if self.buf[p] == 0xFF && self.buf[p + 1] & 0xFE == 0xF8 {
                    match frame_header(&self.buf[p..]) {
                        Ok(Some(next)) => {
                            let footer = u16::from_be_bytes([self.buf[p - 2], self.buf[p - 1]]);
                            if footer == *crc {
                                found = Some(Found::Frame(p));
                                break;
                            }
                            if next.variable == header.variable
                                && next.number == header.next_number()
                            {
                                found = Some(Found::Corrupt(p));
                                break;
                            }
                        }
                        Ok(None) => return, // can't tell yet
                        Err(()) => {}
                    }
                }
                // A frame also ends where a further stream header begins, if its CRC says so.
                if self.buf[p] == b'f' && starts_like_header(&self.buf[p..]) {
                    let footer = u16::from_be_bytes([self.buf[p - 2], self.buf[p - 1]]);
                    if footer == *crc {
                        if self.buf.len() < p + 4 {
                            return; // can't tell yet
                        }
                        found = Some(Found::Frame(p));
                        break;
                    }
                }
                *crc = crc16(*crc, &self.buf[p - 2..p - 1]);
                *scan += 1;
            }
            match found {
                Some(Found::Frame(end)) => {
                    let data = self.buf.split_to(end).freeze();
                    *scan = 0;
                    *crc = 0;
                    self.junk_run = 0;
                    out.push(FlacEvent::Audio(frame(data, header, sample_rate)));
                }
                Some(Found::Corrupt(end)) => self.drop_junk(end),
                Some(Found::False) => {
                    self.budget.spend(limit);
                    self.drop_junk(1);
                }
                None => return,
            }
        }
    }
}

/// True if `b` starts with `fLaC`, or with the start of it at the end of the input.
fn starts_like_header(b: &[u8]) -> bool {
    !b.is_empty() && b.len().min(4) == b"fLaC".iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// Walks the stream header (`fLaC` and its metadata blocks) at the start of `b`: its length,
/// sample rate and bits per sample once all of it is buffered, `None` until then. `header_pos`
/// and `info` keep the walk's place between calls (start them at 4 and `None`), so many small
/// blocks in small reads stay linear.
fn walk_header(
    b: &[u8],
    header_pos: &mut usize,
    info: &mut Option<(u32, u32)>,
) -> Result<Option<(usize, u32, u32)>, FlacError> {
    if b.len() < 4 {
        return Ok(None);
    }
    if &b[..4] != b"fLaC" {
        return Err(FlacError::BadHeader);
    }
    loop {
        let pos = *header_pos;
        if pos > MAX_HEADER {
            return Err(FlacError::HeaderTooLarge);
        }
        let Some(h) = b.get(pos..pos + 4) else {
            return Ok(None);
        };
        let last = h[0] & 0x80 != 0;
        let kind = h[0] & 0x7F;
        let len = (usize::from(h[1]) << 16) | (usize::from(h[2]) << 8) | usize::from(h[3]);
        if pos == 4 {
            // STREAMINFO first, 34 bytes, sample rate in 20 bits at offset 10.
            if kind != 0 || len != 34 {
                return Err(FlacError::BadHeader);
            }
            let Some(si) = b.get(8..8 + 34) else {
                return Ok(None);
            };
            let rate =
                (u32::from(si[10]) << 12) | (u32::from(si[11]) << 4) | (u32::from(si[12]) >> 4);
            if rate == 0 {
                return Err(FlacError::BadHeader);
            }
            let bits = ((u32::from(si[12] & 1) << 4) | (u32::from(si[13]) >> 4)) + 1;
            *info = Some((rate, bits));
        } else if kind == 127 {
            return Err(FlacError::BadHeader); // invalid block type
        }
        let end = pos + 4 + len;
        if end > MAX_HEADER {
            return Err(FlacError::HeaderTooLarge);
        }
        if last {
            return Ok((b.len() >= end)
                .then_some(())
                .and(*info)
                .map(|(r, bits)| (end, r, bits)));
        }
        *header_pos = end;
    }
}

fn frame(data: Bytes, h: FrameHeader, stream_rate: u32) -> AudioFrame {
    let rate = h.sample_rate.unwrap_or(stream_rate).max(1);
    let duration = Duration::from_nanos(u64::from(h.block_size) * 1_000_000_000 / u64::from(rate));
    AudioFrame {
        data,
        // Only absurd rates (1 Hz is valid) give more; each such frame would move the mount
        // clock by hours and empty the ring.
        duration: duration.min(MAX_FRAME_DURATION),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn finds_the_vorbis_comment_block() {
        let mut h = b"fLaC".to_vec();
        h.extend_from_slice(&[0x00, 0, 0, 34]);
        h.extend_from_slice(&[0; 34]);
        h.extend_from_slice(&[0x01, 0, 0, 3, 0, 0, 0]); // padding
        h.extend_from_slice(&[0x84, 0, 0, 5]);
        h.extend_from_slice(b"hello");
        assert_eq!(vorbis_comment(&h), Some(&b"hello"[..]));
        // Last block before any comment, truncated input, not FLAC.
        let mut no_vc = b"fLaC".to_vec();
        no_vc.extend_from_slice(&[0x80, 0, 0, 34]);
        no_vc.extend_from_slice(&[0; 34]);
        no_vc.extend_from_slice(&[0x84, 0, 0, 1, 0]);
        assert_eq!(vorbis_comment(&no_vc), None);
        for cut in 0..h.len() {
            assert_eq!(vorbis_comment(&h[..cut]), None);
        }
        assert_eq!(vorbis_comment(b"OggS"), None);
    }

    #[test]
    fn a_frame_never_claims_hours() {
        let h = FrameHeader {
            len: 10,
            block_size: 65_536,
            sample_rate: None,
            variable: false,
            number: 0,
            channels: 2,
            bits: None,
        };
        assert_eq!(
            frame(Bytes::new(), h, 1).duration,
            MAX_FRAME_DURATION,
            "1 Hz is a valid rate"
        );
    }

    /// 1 MiB of tiny metadata blocks in small reads: the walk must not restart at every read.
    #[test]
    fn many_small_header_blocks_cost_linear_work() {
        let mut h = b"fLaC\x00\x00\x00\x22".to_vec();
        let mut si = [0u8; 34];
        si[10..14].copy_from_slice(&[0x0A, 0xC4, 0x42, 0xF0]);
        h.extend_from_slice(&si);
        while h.len() < MAX_HEADER - 8 {
            h.extend_from_slice(&[1, 0, 0, 0]); // empty PADDING
        }
        h.extend_from_slice(&[0x81, 0, 0, 0]);
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        let started = std::time::Instant::now();
        for piece in h.chunks(16) {
            s.feed(piece, &mut out).unwrap();
        }
        assert!(matches!(&out[..], [FlacEvent::Header { bytes, .. }] if bytes.len() == h.len()));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn crc_check_values() {
        // CRC-8/SMBUS and CRC-16/UMTS (BUYPASS) catalogue check values for "123456789".
        assert_eq!(crc8(b"123456789"), 0xF4);
        assert_eq!(crc16(0, b"123456789"), 0xFEE8);
    }

    /// `fLaC` + STREAMINFO (44.1 kHz) + a VORBIS_COMMENT block (last).
    pub(crate) fn stream_header() -> Vec<u8> {
        let mut h = b"fLaC".to_vec();
        h.extend_from_slice(&[0x00, 0, 0, 34]);
        let mut si = [0u8; 34];
        si[0..2].copy_from_slice(&4096u16.to_be_bytes());
        si[2..4].copy_from_slice(&4096u16.to_be_bytes());
        // 44100 Hz = 0x0AC44 in 20 bits; 2 channels; 16 bits
        si[10] = 0x0A;
        si[11] = 0xC4;
        si[12] = 0x42;
        si[13] = 0xF0;
        h.extend_from_slice(&si);
        let comment = b"\x0c\x00\x00\x00castomatrix!\x00\x00\x00\x00";
        h.extend_from_slice(&[0x84, 0, 0, comment.len() as u8]);
        h.extend_from_slice(comment);
        h
    }

    /// A frame: 4096-sample blocks (code 12), 44.1 kHz (code 9), stereo, 16-bit, frame number
    /// `n` (< 128, one coded byte), `body` bytes of "audio", valid CRC-8 and CRC-16.
    pub(crate) fn frame_bytes(n: u8, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0xFF, 0xF8, (12 << 4) | 9, (1 << 4) | (4 << 1), n];
        f.push(crc8(&f));
        f.extend_from_slice(body);
        let crc = crc16(0, &f);
        f.extend_from_slice(&crc.to_be_bytes());
        f
    }

    fn body(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 31) as u8).wrapping_add(seed) & 0x7F)
            .collect()
    }

    fn run(input: &[u8]) -> (Vec<FlacEvent>, FlacSplitter) {
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        s.feed(input, &mut out).unwrap();
        (out, s)
    }

    #[test]
    fn header_then_frames() {
        let mut input = stream_header();
        for i in 0..4 {
            input.extend(frame_bytes(i, &body(i, 900)));
        }
        let (events, s) = run(&input);
        let FlacEvent::Header { bytes, sample_rate } = &events[0] else {
            panic!("{events:?}");
        };
        assert_eq!((bytes.len(), *sample_rate), (stream_header().len(), 44_100));
        // The last frame waits for the next header (or `finish`).
        assert_eq!(events.len(), 1 + 3);
        let FlacEvent::Audio(f) = &events[1] else {
            panic!()
        };
        assert_eq!(f.data.len(), 6 + 900 + 2);
        assert_eq!(f.duration, Duration::from_nanos(92_879_818)); // 4096 / 44100 s
        assert_eq!(s.junk(), 0);
    }

    #[test]
    fn finish_emits_the_last_frame() {
        let mut input = stream_header();
        input.extend(frame_bytes(0, &body(1, 500)));
        input.extend(frame_bytes(1, &body(2, 500)));
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        s.feed(&input, &mut out).unwrap();
        assert_eq!(out.len(), 2);
        s.finish(&mut out);
        assert_eq!(out.len(), 3);
        assert_eq!(s.buffered(), 0);
    }

    #[test]
    fn a_fake_sync_inside_audio_is_not_a_frame_boundary() {
        let mut fake = body(3, 400);
        // A plausible frame header (with a valid CRC-8) in the middle of the audio data.
        let h = frame_bytes(9, &[]);
        fake.splice(100..100, h[..6].iter().copied());
        let mut input = stream_header();
        input.extend(frame_bytes(0, &fake));
        input.extend(frame_bytes(1, &body(4, 400)));
        input.extend(frame_bytes(2, &body(5, 400)));
        let (events, _) = run(&input);
        let FlacEvent::Audio(first) = &events[1] else {
            panic!()
        };
        assert_eq!(
            first.data.len(),
            6 + fake.len() + 2,
            "CRC-16 rejects the fake boundary"
        );
    }

    #[test]
    fn byte_by_byte_feeding_gives_the_same_frames() {
        let mut input = stream_header();
        for i in 0..5 {
            input.extend(frame_bytes(i, &body(i, 300)));
        }
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        for b in &input {
            s.feed(std::slice::from_ref(b), &mut out).unwrap();
        }
        s.finish(&mut out);
        assert_eq!(out.len(), 6);
        let total: usize = out
            .iter()
            .map(|e| match e {
                FlacEvent::Header { bytes, .. } => bytes.len(),
                FlacEvent::Audio(f) => f.data.len(),
                FlacEvent::Tags(bytes) => bytes.len(),
            })
            .sum();
        assert_eq!(total, input.len());
    }

    /// A stream header like [`stream_header`], with another vendor string (same length) and,
    /// optionally, another sample rate (`STREAMINFO` bytes 10..13).
    fn other_header(rate: Option<[u8; 3]>) -> Vec<u8> {
        let mut h = stream_header();
        let at = h.windows(12).position(|w| w == b"castomatrix!").unwrap();
        h[at..at + 12].copy_from_slice(b"second file!");
        if let Some(r) = rate {
            h[8 + 10..8 + 13].copy_from_slice(&r);
        }
        h
    }

    /// Two files joined end to end: header, frames, header, frames.
    fn joined(second: &[u8]) -> Vec<u8> {
        let mut input = stream_header();
        for i in 0..3 {
            input.extend(frame_bytes(i, &body(i, 700)));
        }
        input.extend_from_slice(second);
        for i in 0..3 {
            input.extend(frame_bytes(i, &body(i + 10, 700)));
        }
        input
    }

    fn kinds(events: &[FlacEvent]) -> String {
        events
            .iter()
            .map(|e| match e {
                FlacEvent::Header { .. } => 'H',
                FlacEvent::Audio(_) => 'a',
                FlacEvent::Tags(_) => 'T',
            })
            .collect()
    }

    #[test]
    fn a_later_stream_header_gives_its_tags_and_loses_no_frame() {
        let second = other_header(None);
        let input = joined(&second);
        for piece in [input.len(), 1, 7] {
            let mut s = FlacSplitter::new();
            let mut out = Vec::new();
            for p in input.chunks(piece) {
                s.feed(p, &mut out).unwrap();
            }
            s.finish(&mut out);
            assert_eq!(kinds(&out), "HaaaTaaa", "pieces of {piece}");
            assert!(matches!(&out[4], FlacEvent::Tags(b) if b[..] == second[..]));
            assert_eq!(
                vorbis_comment(match &out[4] {
                    FlacEvent::Tags(b) => b,
                    _ => unreachable!(),
                })
                .map(|c| &c[4..16]),
                Some(&b"second file!"[..])
            );
            assert_eq!(s.junk(), 0, "pieces of {piece}");
            let audio: usize = out
                .iter()
                .map(|e| match e {
                    FlacEvent::Audio(f) => f.data.len(),
                    _ => 0,
                })
                .sum();
            assert_eq!(audio, 6 * (6 + 700 + 2));
        }
    }

    #[test]
    fn frames_after_a_later_header_use_its_sample_rate() {
        // 48 kHz (0x0BB80) in the second header; frames that take their rate from STREAMINFO.
        let second = other_header(Some([0x0B, 0xB8, 0x02]));
        let from_streaminfo = |n: u8| {
            let mut f = vec![0xFF, 0xF8, 12 << 4, (1 << 4) | (4 << 1), n];
            f.push(crc8(&f));
            f.extend(body(n, 300));
            let crc = crc16(0, &f);
            f.extend_from_slice(&crc.to_be_bytes());
            f
        };
        let mut input = stream_header();
        input.extend(from_streaminfo(0));
        input.extend(from_streaminfo(1));
        input.extend_from_slice(&second);
        input.extend(from_streaminfo(0));
        input.extend(from_streaminfo(1));
        let (mut out, mut s) = run(&input);
        s.finish(&mut out);
        let durations: Vec<Duration> = out
            .iter()
            .filter_map(|e| match e {
                FlacEvent::Audio(f) => Some(f.duration),
                _ => None,
            })
            .collect();
        let at_44k = Duration::from_nanos(4096 * 1_000_000_000 / 44_100);
        let at_48k = Duration::from_nanos(4096 * 1_000_000_000 / 48_000);
        assert_eq!(durations, [at_44k, at_44k, at_48k, at_48k]);
    }

    /// Fake stream headers that each chain through to the end of the input and then fail:
    /// walking each would cost work quadratic in the input. The walks are charged to the scan
    /// budget, so the stream is given up as lost instead.
    #[test]
    fn failing_later_headers_cost_linear_work() {
        let mut input = stream_header();
        input.extend(frame_bytes(0, &body(0, 300)));
        // Units of a PADDING block header whose 42-byte body is `fLaC` + STREAMINFO: a walk
        // from any of these `fLaC`s goes on through every later unit.
        let mut si = [0u8; 34];
        si[10..14].copy_from_slice(&[0x0A, 0xC4, 0x42, 0xF0]);
        let unit: Vec<u8> = [&[0x01, 0, 0, 42][..], b"fLaC", &[0, 0, 0, 34], &si].concat();
        while input.len() < MAX_HEADER - 64 {
            input.extend_from_slice(&unit);
        }
        input.extend_from_slice(&[0x7F, 0, 0, 0]); // invalid block type: every walk fails here
        let started = std::time::Instant::now();
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        for piece in input.chunks(64 * 1024) {
            s.feed(piece, &mut out).unwrap();
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(s.junk_run(), u64::MAX, "given up as lost");
    }

    /// A valid header doesn't count as a good frame: junk around tiny headers still adds up.
    #[test]
    fn later_headers_do_not_reset_the_junk_run() {
        let mut input = stream_header();
        input.extend(frame_bytes(0, &body(0, 300)));
        input.extend(frame_bytes(1, &body(1, 300)));
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        s.feed(&input, &mut out).unwrap();
        // The last frame ends at a header; then junk and a header, ten times.
        let mut more = other_header(None);
        for _ in 0..10 {
            more.extend_from_slice(&[0x55; 100]);
            more.extend(other_header(None));
        }
        s.feed(&more, &mut out).unwrap();
        assert_eq!(
            out.iter()
                .filter(|e| matches!(e, FlacEvent::Tags(_)))
                .count(),
            11
        );
        assert_eq!(s.junk_run(), 1_000);
    }

    #[test]
    fn a_broken_later_header_is_junk_and_frames_go_on() {
        // `fLaC` with an invalid first block, then frames again.
        let garbage = b"fLaC\x7f\x00\x00\x04abcd";
        let input = joined(garbage);
        let (mut out, mut s) = run(&input);
        s.finish(&mut out);
        assert_eq!(kinds(&out), "Haaaaaa");
        assert_eq!(s.junk(), garbage.len() as u64);
    }

    #[test]
    fn corruption_is_skipped_and_sync_recovers() {
        let mut input = stream_header();
        input.extend(frame_bytes(0, &body(1, 300)));
        let mut bad = frame_bytes(1, &body(2, 300));
        bad[50] ^= 0x01; // CRC-16 no longer matches
        input.extend(bad);
        for i in 2..5 {
            input.extend(frame_bytes(i, &body(i, 300)));
        }
        let (events, s) = run(&input);
        let audio = events
            .iter()
            .filter(|e| matches!(e, FlacEvent::Audio(_)))
            .count();
        // Frames 0, 2 and 3 come out at once (4 waits for its successor); the corrupt frame 1
        // is dropped as soon as frame 2's header shows up, not after a long scan.
        assert_eq!(audio, 3);
        assert_eq!(s.junk(), 6 + 300 + 2);
    }

    #[test]
    fn bad_headers_are_rejected() {
        let mut s = FlacSplitter::new();
        assert_eq!(
            s.feed(b"OggS....", &mut Vec::new()),
            Err(FlacError::BadHeader)
        );
        let mut no_streaminfo = b"fLaC".to_vec();
        no_streaminfo.extend_from_slice(&[0x84, 0, 0, 4, 1, 2, 3, 4]);
        let mut s = FlacSplitter::new();
        assert_eq!(
            s.feed(&no_streaminfo, &mut Vec::new()),
            Err(FlacError::BadHeader)
        );
        let mut huge = stream_header()[..42].to_vec();
        huge.extend_from_slice(&[0x86, 0x20, 0, 0]); // a 2 MiB picture block
        let mut s = FlacSplitter::new();
        assert_eq!(
            s.feed(&huge, &mut Vec::new()),
            Err(FlacError::HeaderTooLarge)
        );
    }

    /// Adversarial input: back-to-back fake frame headers (valid CRC-8, largest size bound)
    /// with a varying byte between them so CRC-16 footers rarely match. Without the budget
    /// each fake header rescans up to 256 KiB (quadratic CPU); with it, total scan work stays
    /// within 8 MiB + 16 × input and the flood is processed quickly.
    #[test]
    fn fake_header_flood_costs_linear_work() {
        let mut header = vec![
            0xFF,
            0xF8,
            (7 << 4) | 9,
            (7 << 4) | (7 << 1),
            0x00,
            0xFF,
            0xFF,
        ];
        header.push(crc8(&header));
        let mut flood = Vec::new();
        let mut i = 0u32;
        while flood.len() < 4 * 1024 * 1024 {
            flood.extend_from_slice(&header);
            flood.push((i.wrapping_mul(2_654_435_761) >> 24) as u8 & 0x7F);
            i += 1;
        }
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        s.feed(&stream_header(), &mut out).unwrap();
        let started = std::time::Instant::now();
        let mut received = 0;
        for piece in flood.chunks(16 * 1024) {
            s.feed(piece, &mut out).unwrap();
            received += piece.len() as u64;
            out.clear();
            assert!(
                s.budget.wasted
                    <= MAX_WASTED_SCAN + WASTE_PER_INPUT_BYTE * received + MAX_FRAME as u64,
                "scan work above budget: {} for {received} input",
                s.budget.wasted,
            );
        }
        assert!(
            s.budget.wasted > 1024 * 1024,
            "the flood must actually exercise false scans"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(s.buffered() <= MAX_FRAME + 16 * 1024);
    }

    #[test]
    fn random_input_never_panics_and_stays_bounded() {
        let mut state: u64 = 0xf1ac_0000_dead_beef;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut s = FlacSplitter::new();
        let mut out = Vec::new();
        s.feed(&stream_header(), &mut out).unwrap();
        for i in 0..5_000u64 {
            let len = usize::try_from(next() % 700).unwrap();
            let mut piece: Vec<u8> = (0..len)
                .map(|_| u8::try_from(next() & 0xFF).unwrap())
                .collect();
            if i % 3 == 0 {
                piece.extend(frame_bytes(
                    u8::try_from(i % 100).unwrap(),
                    &body(i as u8, 200),
                ));
            }
            s.feed(&piece, &mut out).unwrap();
            out.clear();
            assert!(
                s.buffered() <= MAX_FRAME + 2_000,
                "buffer grew to {}",
                s.buffered()
            );
        }
    }
}
