//! Ogg pages (RFC 3533, the public Ogg encapsulation format description).
//!
//! A page is a 27-byte header (`OggS`, version 0, header-type flags, 64-bit granule position,
//! serial number, page sequence number, CRC-32, segment count), a segment table, and a body
//! whose length is the sum of the segment table. Packets are split into 255-byte segments; a
//! segment shorter than 255 ends a packet, and a page whose last segment is 255 continues its
//! last packet on the next page.

use bytes::{Buf, Bytes, BytesMut};

/// Fixed header length.
pub const HEADER_LEN: usize = 27;
/// Largest possible page: header, 255 lacing values, 255 × 255 body bytes.
pub const MAX_PAGE: usize = HEADER_LEN + 255 + 255 * 255;

/// CRC-work budget: bytes CRC-checked on pages that failed are paid from a credit of at most
/// `MAX_WASTED_CRC`, refilled by `WASTE_PER_INPUT_BYTE` per byte received. Fake `OggS` headers
/// claiming large bodies would otherwise cost quadratic CPU; with the budget work stays linear
/// in the recent input (a long good stream saves up no more than the cap). Out of credit, the
/// stream counts as lost sync.
pub const MAX_WASTED_CRC: u64 = 8 * 1024 * 1024;
/// See [`MAX_WASTED_CRC`].
pub const WASTE_PER_INPUT_BYTE: u64 = 16;

/// Header-type flag: this page continues a packet from the previous page.
pub const FLAG_CONTINUED: u8 = 0x01;
/// Header-type flag: first page of a logical stream.
pub const FLAG_BOS: u8 = 0x02;
/// Header-type flag: last page of a logical stream.
pub const FLAG_EOS: u8 = 0x04;

/// CRC-32 used by Ogg: polynomial 0x04C11DB7, MSB first, initial value 0, no final XOR.
const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            r = if r & 0x8000_0000 != 0 {
                (r << 1) ^ 0x04C1_1DB7
            } else {
                r << 1
            };
            bit += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
};

/// Continues an Ogg CRC over `data`.
pub fn crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = (crc << 8) ^ CRC_TABLE[((crc >> 24) as u8 ^ b) as usize];
    }
    crc
}

/// One complete, CRC-checked page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The whole page as received (header, segment table, body).
    pub data: Bytes,
}

impl Page {
    /// Header-type flags.
    pub fn flags(&self) -> u8 {
        self.data[5]
    }
    /// First page of a logical stream.
    pub fn is_bos(&self) -> bool {
        self.flags() & FLAG_BOS != 0
    }
    /// Last page of a logical stream.
    pub fn is_eos(&self) -> bool {
        self.flags() & FLAG_EOS != 0
    }
    /// Granule position; `None` when no packet ends on this page (−1 on the wire).
    pub fn granule(&self) -> Option<u64> {
        let g = u64::from_le_bytes(self.data[6..14].try_into().unwrap_or([0xFF; 8]));
        (g != u64::MAX).then_some(g)
    }
    /// Logical stream serial number.
    pub fn serial(&self) -> u32 {
        u32::from_le_bytes(self.data[14..18].try_into().unwrap_or([0; 4]))
    }
    /// Page sequence number.
    pub fn sequence(&self) -> u32 {
        u32::from_le_bytes(self.data[18..22].try_into().unwrap_or([0; 4]))
    }

    fn lacing(&self) -> &[u8] {
        let n = usize::from(self.data[26]);
        &self.data[HEADER_LEN..HEADER_LEN + n]
    }

    /// The packet pieces on this page, in order: `(bytes, ends_here)`. The first piece
    /// continues the previous page's packet when [`FLAG_CONTINUED`] is set; the last piece
    /// continues on the next page when `ends_here` is false.
    pub fn pieces(&self) -> Vec<(&[u8], bool)> {
        let lacing = self.lacing();
        let mut body = &self.data[HEADER_LEN + lacing.len()..];
        let mut out = Vec::new();
        let mut len = 0usize;
        for (i, &l) in lacing.iter().enumerate() {
            len += usize::from(l);
            let last = i == lacing.len() - 1;
            if l < 255 || last {
                let (piece, rest) = body.split_at(len.min(body.len()));
                out.push((piece, l < 255));
                body = rest;
                len = 0;
            }
        }
        out
    }

    /// Number of packets that end on this page.
    pub fn packets_ending(&self) -> usize {
        self.lacing().iter().filter(|&&l| l < 255).count()
    }
}

/// Counters of what the splitter dropped.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PageDropped {
    /// Bytes skipped while looking for a page.
    pub junk: u64,
    /// Pages that failed the CRC check.
    pub bad_crc: u64,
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
            credit: MAX_WASTED_CRC,
            wasted: 0,
            lost: false,
        }
    }

    fn earn(&mut self, input: usize) {
        let earned = (input as u64).saturating_mul(WASTE_PER_INPUT_BYTE);
        self.credit = self.credit.saturating_add(earned).min(MAX_WASTED_CRC);
    }

    fn spend(&mut self, work: usize) {
        let work = work as u64;
        self.wasted = self.wasted.saturating_add(work);
        self.lost |= work > self.credit;
        self.credit = self.credit.saturating_sub(work);
    }
}

/// Incremental page splitter: finds `OggS`, checks version and CRC, resyncs on anything else.
#[derive(Debug)]
pub struct PageSplitter {
    buf: BytesMut,
    junk_run: u64,
    budget: Budget,
    dropped: PageDropped,
}

impl Default for PageSplitter {
    fn default() -> Self {
        Self {
            buf: BytesMut::new(),
            junk_run: 0,
            budget: Budget::new(),
            dropped: PageDropped::default(),
        }
    }
}

impl PageSplitter {
    /// A splitter at the start of a stream.
    pub fn new() -> Self {
        Self::default()
    }

    /// What was dropped so far.
    pub fn dropped(&self) -> PageDropped {
        self.dropped
    }

    /// Junk bytes since the last good page; `u64::MAX` once the CRC-work budget
    /// ([`MAX_WASTED_CRC`]) is spent, so callers drop the stream.
    pub fn junk_run(&self) -> u64 {
        if self.budget.lost {
            u64::MAX
        } else {
            self.junk_run
        }
    }

    /// Bytes buffered waiting for the rest of a page (at most [`MAX_PAGE`] plus one input).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Feeds bytes in and appends every complete, valid page to `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<Page>) {
        self.budget.earn(input.len());
        self.buf.extend_from_slice(input);
        loop {
            if self.budget.lost {
                // Lost: stop spending CPU, keep memory bounded.
                let n = self.buf.len();
                self.skip(n);
                return;
            }
            match self.buf.windows(4).position(|w| w == b"OggS") {
                None => {
                    // Keep up to 3 bytes: they may be the start of a capture pattern.
                    let keep = self.buf.len().min(3);
                    self.skip(self.buf.len() - keep);
                    return;
                }
                Some(0) => {}
                Some(n) => {
                    self.skip(n);
                    continue;
                }
            }
            if self.buf.len() < HEADER_LEN {
                return;
            }
            if self.buf[4] != 0 {
                self.skip(1); // unknown stream structure version
                continue;
            }
            let segments = usize::from(self.buf[26]);
            if self.buf.len() < HEADER_LEN + segments {
                return;
            }
            let body: usize = self.buf[HEADER_LEN..HEADER_LEN + segments]
                .iter()
                .map(|&l| usize::from(l))
                .sum();
            let total = HEADER_LEN + segments + body;
            if self.buf.len() < total {
                return;
            }
            let stored =
                u32::from_le_bytes([self.buf[22], self.buf[23], self.buf[24], self.buf[25]]);
            let mut crc = crc32(0, &self.buf[..22]);
            crc = crc32(crc, &[0; 4]);
            crc = crc32(crc, &self.buf[26..total]);
            if crc != stored {
                self.dropped.bad_crc += 1;
                self.budget.spend(total);
                self.skip(1);
                continue;
            }
            out.push(Page {
                data: self.buf.split_to(total).freeze(),
            });
            self.junk_run = 0;
        }
    }

    fn skip(&mut self, n: usize) {
        self.buf.advance(n);
        self.dropped.junk += n as u64;
        self.junk_run += n as u64;
    }
}

/// Builds a valid page (for tests and for writing chained streams later).
pub fn build_page(
    flags: u8,
    granule: Option<u64>,
    serial: u32,
    sequence: u32,
    lacing: &[u8],
    body: &[u8],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(HEADER_LEN + lacing.len() + body.len());
    p.extend_from_slice(b"OggS");
    p.push(0);
    p.push(flags);
    p.extend_from_slice(&granule.unwrap_or(u64::MAX).to_le_bytes());
    p.extend_from_slice(&serial.to_le_bytes());
    p.extend_from_slice(&sequence.to_le_bytes());
    p.extend_from_slice(&[0; 4]);
    p.push(u8::try_from(lacing.len()).unwrap_or(255));
    p.extend_from_slice(lacing);
    p.extend_from_slice(body);
    let crc = crc32(0, &p);
    p[22..26].copy_from_slice(&crc.to_le_bytes());
    p
}

/// Lacing values for one whole packet of `len` bytes.
pub fn lacing_for(len: usize) -> Vec<u8> {
    let mut l = vec![255u8; len / 255];
    l.push((len % 255) as u8);
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_the_standard_check_value() {
        // CRC-32 with poly 0x04C11DB7, init 0, no reflection, no final XOR over "123456789":
        // the catalogued CRC-32/CKSUM check value 0x765E7680 without its final XOR.
        assert_eq!(crc32(0, b"123456789"), 0x765E_7680 ^ 0xFFFF_FFFF);
    }

    fn page(flags: u8, granule: Option<u64>, seq: u32, packet: &[u8]) -> Vec<u8> {
        build_page(
            flags,
            granule,
            0x1234,
            seq,
            &lacing_for(packet.len()),
            packet,
        )
    }

    #[test]
    fn parses_fields_and_pieces() {
        let raw = page(FLAG_BOS, Some(0), 0, b"OpusHead-ish");
        let mut s = PageSplitter::new();
        let mut out = Vec::new();
        s.feed(&raw, &mut out);
        let p = &out[0];
        assert!(p.is_bos() && !p.is_eos());
        assert_eq!(
            (p.granule(), p.serial(), p.sequence()),
            (Some(0), 0x1234, 0)
        );
        assert_eq!(p.pieces(), vec![(&b"OpusHead-ish"[..], true)]);
        assert_eq!(p.packets_ending(), 1);
    }

    #[test]
    fn packets_spanning_pages() {
        let big = vec![7u8; 600]; // 255 + 255 + 90
        let first = build_page(0, None, 1, 3, &[255, 255], &big[..510]);
        let second = build_page(
            FLAG_CONTINUED,
            Some(960),
            1,
            4,
            &[90, 5],
            &[&big[510..], &[9u8; 5][..]].concat(),
        );
        let mut s = PageSplitter::new();
        let mut out = Vec::new();
        s.feed(&[first, second].concat(), &mut out);
        assert_eq!(out[0].granule(), None, "no packet ends on the first page");
        assert_eq!(out[0].pieces(), vec![(&big[..510], false)]);
        assert_eq!(out[0].packets_ending(), 0);
        assert_eq!(out[1].pieces().len(), 2);
        assert_eq!(out[1].packets_ending(), 2);
    }

    #[test]
    fn split_at_every_byte() {
        let stream: Vec<u8> = (0..5u32)
            .flat_map(|i| page(0, Some(u64::from(i) * 960), i, &[i as u8; 300]))
            .collect();
        let mut s = PageSplitter::new();
        let mut out = Vec::new();
        for b in &stream {
            s.feed(std::slice::from_ref(b), &mut out);
        }
        assert_eq!(out.len(), 5);
        assert_eq!(
            out.iter().map(|p| p.data.len()).sum::<usize>(),
            stream.len()
        );
        assert_eq!(s.dropped(), PageDropped::default());
    }

    #[test]
    fn bad_crc_and_junk_are_skipped() {
        let mut corrupt = page(0, Some(1), 1, b"payload one");
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        let mut input = b"junk before OggSx".to_vec();
        input.extend(corrupt);
        input.extend(page(0, Some(2), 2, b"payload two"));
        let mut s = PageSplitter::new();
        let mut out = Vec::new();
        s.feed(&input, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].sequence(), 2);
        assert_eq!(s.dropped().bad_crc, 1);
        assert!(s.dropped().junk > 0);
    }

    /// A long good stream must not save up credit for a flood: the work allowed depends on
    /// recent input only, also when valid pages in between keep the junk run short.
    #[test]
    fn a_long_good_stream_saves_up_no_budget() {
        let mut s = PageSplitter::new();
        let mut out = Vec::new();
        let body = vec![1u8; 60_000];
        let good = build_page(0, Some(1), 2, 1, &lacing_for(50_000), &body[..50_000]);
        for _ in 0..4_000 {
            s.feed(&good, &mut out); // 200 MB
            out.clear();
        }
        let mut fake = b"OggS\x00\x00".to_vec();
        fake.extend_from_slice(&[0; 20]);
        fake.push(255);
        fake.extend(std::iter::repeat_n(255u8, 255));
        let small = page(0, Some(2), 2, b"x");
        let mut sent = 0u64;
        while s.junk_run() != u64::MAX {
            for _ in 0..40 {
                s.feed(&fake, &mut out);
                sent += fake.len() as u64;
            }
            s.feed(&small, &mut out);
            out.clear();
            assert!(
                sent < 8 * 1024 * 1024,
                "still not lost after {sent} bytes of fakes"
            );
        }
        assert!(s.budget.wasted < 2 * MAX_WASTED_CRC + WASTE_PER_INPUT_BYTE * sent);
    }

    /// Adversarial input: `OggS` headers claiming the largest body, all with a wrong CRC.
    /// Each would CRC-check up to 64 KiB; total CRC work must stay within the budget.
    #[test]
    fn fake_page_flood_costs_linear_work() {
        let mut fake = b"OggS\x00\x00".to_vec();
        fake.extend_from_slice(&[0; 20]); // granule, serial, sequence, CRC (wrong)
        fake.push(255);
        fake.extend(std::iter::repeat_n(255u8, 255)); // claims 65 025 body bytes
        let flood: Vec<u8> = fake.iter().copied().cycle().take(4 * 1024 * 1024).collect();
        let mut s = PageSplitter::new();
        let mut out = Vec::new();
        let started = std::time::Instant::now();
        let mut received = 0;
        for piece in flood.chunks(16 * 1024) {
            s.feed(piece, &mut out);
            received += piece.len() as u64;
            assert!(
                s.budget.wasted
                    <= MAX_WASTED_CRC + WASTE_PER_INPUT_BYTE * received + MAX_PAGE as u64,
                "CRC work above budget"
            );
        }
        assert!(out.is_empty());
        assert!(
            s.budget.wasted > 1024 * 1024,
            "the flood must actually exercise failed CRCs"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert!(s.buffered() <= MAX_PAGE + 16 * 1024);
    }

    #[test]
    fn random_input_never_panics_and_stays_bounded() {
        let mut state: u64 = 0x0bad_5eed_1234_5678;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut s = PageSplitter::new();
        let mut out = Vec::new();
        for i in 0..20_000u64 {
            let len = usize::try_from(next() % 900).unwrap();
            let mut piece: Vec<u8> = (0..len)
                .map(|_| u8::try_from(next() & 0xFF).unwrap())
                .collect();
            if i % 9 == 0 {
                piece.extend_from_slice(b"OggS\x00");
            }
            if i % 13 == 0 {
                piece.extend(page(
                    0,
                    Some(i),
                    u32::try_from(i).unwrap(),
                    &piece.clone()[..piece.len().min(400)],
                ));
            }
            s.feed(&piece, &mut out);
            for p in out.drain(..) {
                let _ = (p.pieces(), p.granule(), p.is_bos());
            }
            assert!(
                s.buffered() <= MAX_PAGE + 2000,
                "buffer grew to {}",
                s.buffered()
            );
        }
    }
}
