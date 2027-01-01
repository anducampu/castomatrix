//! Cuts long pages into short ones.
//!
//! ffmpeg puts about 1 s of audio on a page. When a new chain starts (the server's for a title, or the source's own), VLC 3
//! then loses sound: about 1 s of the programme and 0.9 s of silence with Opus and Vorbis, all of it from there on with FLAC.
//! With short pages it plays on (observed, `docs/COMPATIBILITY.md` notes 14 and 15).
//!
//! Packets stay as they are; only the pages around them change. Each new page needs its granule position, so the samples in
//! each packet are counted:
//! - FLAC: a packet is one frame, and its header says how many (RFC 9639, section 9.1).
//! - Opus: the packet's first byte says how long its frames are and how many there are (RFC 6716, section 3).
//! - Vorbis: a packet gives a quarter of its block and a quarter of the one before (Vorbis I, section 1.3.2). Its first bits name
//!   its mode, and the setup header says which block size each mode has.

use std::time::Duration;

use crate::page::{FLAG_CONTINUED, FLAG_EOS, Page, build_page, lacing_for};
use crate::stream::{MAX_FULL_PAGE_DURATION, OggCodec};

/// Pages up to this long are left alone.
const LONG: Duration = Duration::from_millis(250);

/// A new page holds as many whole frames as fit in this time, at least one.
const TARGET: Duration = Duration::from_millis(100);

/// Samples (per channel) in the frame that starts with `b`; `None` if it is no FLAC frame header.
fn frame_samples(b: &[u8]) -> Option<u64> {
    if *b.first()? != 0xFF || *b.get(1)? & 0xFE != 0xF8 {
        return None;
    }
    let code = u32::from(*b.get(2)? >> 4);
    // The frame or sample number: 1 to 7 bytes, coded like UTF-8.
    let after_number = 4 + match b.get(4)?.leading_ones() {
        0 => 1,
        n @ 2..=7 => n as usize,
        _ => return None,
    };
    match code {
        1 => Some(192),
        2..=5 => Some(576 << (code - 2)),
        6 => Some(u64::from(*b.get(after_number)?) + 1),
        7 => {
            let n = b.get(after_number..after_number + 2)?;
            Some(u64::from(u16::from_be_bytes([n[0], n[1]])) + 1)
        }
        8..=15 => Some(256 << (code - 8)),
        _ => None,
    }
}

/// Samples at 48 kHz in an Opus packet (RFC 6716, sections 3.1 and 3.2); `None` if it can't be one.
fn opus_samples(b: &[u8]) -> Option<u64> {
    let toc = *b.first()?;
    let config = toc >> 3;
    let frame = match config {
        // SILK: 10, 20, 40, 60 ms.
        0..=11 => [480, 960, 1920, 2880][usize::from(config & 3)],
        // Hybrid: 10, 20 ms.
        12..=15 => 480 << (config & 1),
        // CELT: 2.5, 5, 10, 20 ms.
        _ => 120 << (config & 3),
    };
    let frames = match toc & 3 {
        0 => 1,
        1 | 2 => 2,
        _ => u64::from(*b.get(1)? & 0x3F),
    };
    let samples = frame * frames;
    (1..=5760).contains(&samples).then_some(samples)
}

/// What a Vorbis header says about the block size of a packet.
#[derive(Debug)]
struct Modes {
    /// Block size of each mode.
    blocks: Vec<u64>,
    /// The bits of a packet's first byte that hold its mode, once the packet type is shifted out.
    mask: u8,
}

impl Modes {
    /// From the identification and the setup header.
    ///
    /// The modes are the last thing in the setup header (Vorbis I, section 4.2.4): their number less one in 6 bits, then for each 1 bit
    /// for the block size, 16 + 16 bits that are always zero and 8 bits for the mapping (below 64), then one set bit. So
    /// they are read from the end, without decoding the codebooks before them. In theory other bits can look like that too;
    /// [`Cutter::cut`] therefore checks every page of Vorbis against its granule position.
    fn read(identification: &[u8], setup: &[u8]) -> Option<Self> {
        const MODE: usize = 1 + 16 + 16 + 8;
        const COUNT: usize = 6;
        let sizes = *identification.get(28)?;
        let (short, long) = (sizes & 15, sizes >> 4);
        if !(6..=13).contains(&short) || !(short..=13).contains(&long) {
            return None;
        }
        let setup = setup.strip_prefix(b"\x05vorbis")?;
        // Bits count from the lowest of each byte.
        let bits = |at: usize, n: usize| {
            (0..n).fold(0u32, |v, i| {
                let bit = setup[(at + i) / 8] >> ((at + i) % 8) & 1;
                v | u32::from(bit) << i
            })
        };
        let last = setup.last().filter(|&&b| b != 0)?;
        let end = setup.len() * 8 - 1 - last.leading_zeros() as usize;
        // Fewer modes than there are can look right, as a low mapping number reads as a low count; so the most that fit.
        (1..=64usize).rev().find_map(|n| {
            let first = end.checked_sub(n * MODE)?;
            let count = first.checked_sub(COUNT)?;
            if bits(count, COUNT) as usize != n - 1 {
                return None;
            }
            let blocks = (0..n).map(|i| {
                let at = first + i * MODE;
                let good = bits(at + 1, 32) == 0 && bits(at + 33, 8) < 64;
                good.then(|| 1 << if bits(at, 1) == 1 { long } else { short })
            });
            Some(Self {
                blocks: blocks.collect::<Option<_>>()?,
                mask: (n.next_power_of_two() - 1) as u8,
            })
        })
    }

    /// The block size of an audio packet.
    fn block(&self, packet: &[u8]) -> Option<u64> {
        let first = *packet.first()?;
        if first & 1 != 0 {
            return None; // a header
        }
        let mode = first >> 1 & self.mask;
        self.blocks.get(usize::from(mode)).copied()
    }
}

/// How to count the samples in a packet.
#[derive(Debug)]
enum Count {
    Flac,
    Opus,
    Vorbis {
        /// `None`: a header that can't be read, so nothing is cut.
        modes: Option<Modes>,
        /// Block size of the packet before.
        last: Option<u64>,
    },
}

impl Count {
    /// Samples in the packet that starts with `b`; to be called for every packet, in order.
    fn samples(&mut self, b: &[u8]) -> Option<u64> {
        match self {
            Self::Flac => frame_samples(b),
            Self::Opus => opus_samples(b),
            Self::Vorbis { modes, last } => {
                let block = modes.as_ref().and_then(|m| m.block(b));
                let before = std::mem::replace(last, block);
                // The first packet of a chain gives no sound by itself.
                Some(before.map_or(0, |before| (before + block.unwrap_or(0)) / 4))
                    .filter(|_| block.is_some())
            }
        }
    }
}

/// What goes on one new page: pieces of packets, and the samples of the packets that end in them.
type Group<'a> = (Vec<(&'a [u8], bool)>, u64);

/// Cuts the long pages of one chain.
#[derive(Debug)]
pub(crate) struct Cutter {
    count: Count,
    rate: u32,
    /// Samples in the packet that goes on on the next page, if known.
    open: Option<u64>,
}

impl Cutter {
    /// For a chain at `rate` Hz with these header packets.
    pub(crate) fn new(codec: OggCodec, rate: u32, header: &[Vec<u8>]) -> Self {
        let count = match codec {
            OggCodec::Flac => Count::Flac,
            OggCodec::Opus => Count::Opus,
            OggCodec::Vorbis => Count::Vorbis {
                modes: match header {
                    [identification, _, setup] => Modes::read(identification, setup),
                    _ => None,
                },
                last: None,
            },
        };
        Self {
            count,
            rate,
            open: None,
        }
    }

    /// The pages to send instead of `page`, the chain's next; `None`: leave it, as it is short, or not what it should be. The new
    /// pages are numbered from the page's own number on. `before` is the granule position of the page before.
    pub(crate) fn cut(&mut self, page: &Page, before: u64) -> Option<Vec<Page>> {
        let pieces = page.pieces();
        let continued = page.flags() & FLAG_CONTINUED != 0;
        // Every packet is counted, whatever becomes of the page: Vorbis needs the one before.
        let mut lengths = Vec::with_capacity(pieces.len());
        let mut open = self.open.take().filter(|_| continued);
        for (i, &(piece, ends)) in pieces.iter().enumerate() {
            let samples = if i == 0 && continued {
                open.take()
            } else {
                self.count.samples(piece)
            };
            if !ends {
                self.open = samples;
            }
            lengths.push(samples);
        }

        let end = page.granule()?;
        if pieces.len() < 2 {
            return None;
        }
        let rate = self.rate;
        let samples_in = |d: Duration| u128::from(rate) * d.as_millis() / 1000;

        // Groups of pieces, with the samples that end in each. The first piece of a continued page has its header on the page
        // before, so its length may be unknown: it gets a page of its own.
        let mut groups: Vec<Group> = Vec::new();
        let mut total = 0u64;
        let mut all_known = true;
        for (i, (&(piece, ends), length)) in pieces.iter().zip(lengths).enumerate() {
            let samples = match length {
                _ if !ends => 0, // it counts where it ends
                Some(n) => n,
                None if i == 0 && continued => {
                    all_known = false;
                    0
                }
                None => return None,
            };
            total += samples;
            let own_page = i == 1 && continued && ends;
            match groups.last_mut() {
                Some((group, held))
                    if !own_page
                        && (!ends || u128::from(*held + samples) <= samples_in(TARGET)) =>
                {
                    group.push((piece, ends));
                    *held += samples;
                }
                _ => groups.push((vec![(piece, ends)], samples)),
            }
        }
        let length = u128::from(total);
        if groups.len() < 2
            || length <= samples_in(LONG)
            || length > samples_in(MAX_FULL_PAGE_DURATION)
        {
            return None;
        }

        let adds_up = all_known && before.checked_add(total) == Some(end);
        let last_length = groups.last().map_or(0, |(_, samples)| *samples);
        let mut granule = if page.is_eos() && all_known && before.saturating_add(total) > end {
            // The last page may end before its last packet does, to give the stream its exact length (RFC 7845, section 4.4;
            // Vorbis I, appendix A.2). Only the last new page may be the shorter one.
            // A position near the highest number is a broken source's.
            let others = before.checked_add(total - last_length);
            if others.is_none_or(|others| others > end) {
                return None;
            }
            before
        } else if adds_up || !matches!(self.count, Count::Vorbis { .. }) {
            // Counted back from the page's own position, which holds whatever came before.
            end.checked_sub(total)?
        } else {
            return None;
        };
        let last = groups.len() - 1;
        let mut out = Vec::with_capacity(groups.len());
        for (i, (group, samples)) in groups.into_iter().enumerate() {
            // Only the page's own position is sure to be right at its end.
            granule = if i == last { end } else { granule + samples };
            let mut flags = page.flags() & !(FLAG_CONTINUED | FLAG_EOS);
            if i == 0 {
                flags |= page.flags() & FLAG_CONTINUED;
            }
            if i == last {
                flags |= page.flags() & FLAG_EOS;
            }
            let mut lacing = Vec::new();
            let mut body = Vec::new();
            for (piece, ends) in group {
                if ends {
                    lacing.extend(lacing_for(piece.len()));
                } else {
                    lacing.resize(lacing.len() + piece.len() / 255, 255);
                }
                body.extend_from_slice(piece);
            }
            let sequence = page.sequence().wrapping_add(i as u32);
            out.push(Page {
                data: build_page(
                    flags,
                    Some(granule),
                    page.serial(),
                    sequence,
                    &lacing,
                    &body,
                )
                .into(),
            });
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::{OggEvent, OggSplitter};

    /// Cuts one page of FLAC whose place in the chain isn't known.
    fn cut(page: &Page, rate: u32) -> Option<Vec<Page>> {
        Cutter::new(OggCodec::Flac, rate, &[]).cut(page, 0)
    }

    /// Found by fuzzing: the page before claims a position so high that adding to it overflows.
    #[test]
    fn a_last_page_after_an_impossible_position_is_left_alone() {
        // 20 packets of one 20 ms frame each.
        let packet = [0x78, 0, 0];
        let lacing: Vec<u8> = (0..20).flat_map(|_| lacing_for(packet.len())).collect();
        let page = Page {
            data: build_page(FLAG_EOS, Some(19_100), 1, 2, &lacing, &packet.repeat(20)).into(),
        };
        let mut opus = Cutter::new(OggCodec::Opus, 48_000, &[]);
        assert!(opus.cut(&page, 0).is_some(), "shorter than its packets");
        for before in [u64::MAX, u64::MAX - 1, u64::MAX - 19_000] {
            assert!(opus.cut(&page, before).is_none(), "{before}");
        }
    }

    /// A frame of 4608 samples (code 5) with `len` bytes in all.
    fn frame(number: u8, len: usize) -> Vec<u8> {
        let mut f = vec![0xFF, 0xF8, 0x5A, 0x08, number];
        f.resize(len, number);
        f
    }

    fn page(flags: u8, granule: u64, seq: u32, packets: &[Vec<u8>], open: usize) -> Page {
        let mut lacing: Vec<u8> = packets.iter().flat_map(|p| lacing_for(p.len())).collect();
        let mut body = packets.concat();
        lacing.resize(lacing.len() + open, 255);
        body.extend(vec![0xFF; open * 255]);
        Page {
            data: build_page(flags, Some(granule), 9, seq, &lacing, &body).into(),
        }
    }

    fn packets(pages: &[Page]) -> Vec<Vec<u8>> {
        pages
            .iter()
            .flat_map(|p| {
                p.pieces()
                    .into_iter()
                    .map(|(b, _)| b.to_vec())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[test]
    fn block_sizes_from_the_frame_header() {
        let size = |rest: &[u8]| frame_samples(&[&[0xFF, 0xF8][..], rest].concat());
        assert_eq!(size(&[0x1A, 8, 0]), Some(192));
        assert_eq!(size(&[0x2A, 8, 0]), Some(576));
        assert_eq!(size(&[0x5A, 8, 0]), Some(4608));
        assert_eq!(size(&[0x8A, 8, 0]), Some(256));
        assert_eq!(size(&[0xFA, 8, 0]), Some(32_768));
        // After the number, which may be longer than a byte.
        assert_eq!(size(&[0x6A, 8, 0, 99]), Some(100));
        assert_eq!(size(&[0x7A, 8, 0xC4, 0x80, 0x03, 0xFF]), Some(1024));
        assert_eq!(size(&[0x7A, 8, 0xC4, 0x80, 0x03]), None, "cut off");
        assert_eq!(size(&[0x0A, 8, 0]), None, "reserved");
        assert_eq!(size(&[0x5A, 8, 0x80]), None, "no such number");
        assert_eq!(size(&[0x5A, 8]), None);
        assert_eq!(frame_samples(&[0xFF, 0xFB, 0x5A, 8, 0]), None, "MP3");
        assert_eq!(frame_samples(&[]), None);
    }

    #[test]
    fn a_long_page_becomes_one_page_per_frame() {
        // As from ffmpeg: 11 frames of 96 ms. One is a multiple of 255 long.
        let frames: Vec<_> = (0..11)
            .map(|i| frame(i, 510 + usize::from(i) * 7))
            .collect();
        let long = page(FLAG_EOS, 100_000 + 11 * 4608, 7, &frames, 0);
        let out = cut(&long, 48_000).unwrap();
        assert_eq!(packets(&out), frames);
        for (i, p) in out.iter().enumerate() {
            assert_eq!(p.granule(), Some(100_000 + (i as u64 + 1) * 4608));
            assert_eq!((p.serial(), p.sequence()), (9, 7 + i as u32));
            assert_eq!(p.is_eos(), i == 10, "only the last page ends the chain");
        }
    }

    #[test]
    fn small_frames_share_a_page() {
        // 192 samples: 4 ms at 48 kHz, 25 of them in 100 ms.
        let frames: Vec<_> = (0..100)
            .map(|i| vec![0xFF, 0xF8, 0x1A, 8, i, 1, 2, 3])
            .collect();
        let out = cut(&page(0, 19_200, 0, &frames, 0), 48_000).unwrap();
        assert_eq!(
            out.iter().map(Page::packets_ending).collect::<Vec<_>>(),
            [25; 4]
        );
        assert_eq!(packets(&out), frames);
    }

    #[test]
    fn frames_that_span_pages_stay_whole() {
        // It starts with the rest of a frame and ends with the beginning of one.
        let mut frames: Vec<_> = (0..5).map(|i| frame(i, 300)).collect();
        frames[0] = vec![7; 40];
        let long = page(FLAG_CONTINUED, 50_000, 3, &frames, 2);
        let out = cut(&long, 48_000).unwrap();
        assert_eq!(
            packets(&out).concat(),
            [frames.concat(), vec![0xFF; 510]].concat()
        );
        let first: Vec<_> = out.iter().map(|p| p.flags() & FLAG_CONTINUED).collect();
        assert_eq!(first, [FLAG_CONTINUED, 0, 0, 0, 0]);
        assert_eq!(out[0].granule(), Some(50_000 - 4 * 4608));
        assert_eq!(out[4].granule(), Some(50_000));
        assert!(!out[4].pieces().last().unwrap().1, "still goes on");
    }

    #[test]
    fn anything_else_is_left_alone() {
        let frames: Vec<_> = (0..11).map(|i| frame(i, 300)).collect();
        let end = 11 * 4608;
        assert!(cut(&page(0, end, 0, &frames, 0), 48_000).is_some());
        assert!(
            cut(&page(0, end, 0, &frames, 0), 384_000).is_none(),
            "short"
        );
        assert!(
            cut(&page(0, end, 0, &frames, 0), 1000).is_none(),
            "50 s on a page"
        );
        assert!(
            cut(&page(0, end - 1, 0, &frames, 0), 48_000).is_none(),
            "before 0"
        );
        assert!(
            cut(&page(0, end, 0, &frames[..1], 0), 8000).is_none(),
            "one frame"
        );
        let mut odd = frames;
        odd[6][1] = 0;
        assert!(
            cut(&page(0, end, 0, &odd, 0), 48_000).is_none(),
            "not a frame"
        );
        odd[6].clear();
        assert!(
            cut(&page(0, end, 0, &odd, 0), 48_000).is_none(),
            "empty packet"
        );
    }

    #[test]
    fn a_stream_keeps_its_time_and_counts_its_pages() {
        // Mapping header at 48 kHz, one more header packet.
        let mut head = b"\x7FFLAC\x01\x00\x00\x01fLaC\x00\x00\x00\x22".to_vec();
        head.extend([0; 10]);
        head.extend([0x0B, 0xB8, 0x00]);
        head.extend([0; 21]);
        let frames: Vec<_> = (0..11).map(|i| frame(i, 300)).collect();
        let mut stream = build_page(2, Some(0), 9, 0, &lacing_for(head.len()), &head);
        stream.extend(build_page(
            0,
            Some(0),
            9,
            1,
            &lacing_for(4),
            &[0x84, 0, 0, 0],
        ));
        for i in 0..3 {
            stream.extend_from_slice(&page(0, (i + 1) * 11 * 4608, 2 + i as u32, &frames, 0).data);
        }
        // A short one after them is numbered on.
        stream.extend_from_slice(&page(0, 34 * 4608, 5, &frames[..1], 0).data);

        let mut events = Vec::new();
        OggSplitter::new().feed(&stream, &mut events).unwrap();
        assert!(matches!(events[0], OggEvent::Header { .. }));
        assert_eq!(events.len(), 1 + 34);
        for (i, e) in events[1..].iter().enumerate() {
            let OggEvent::Audio { page, duration } = e else {
                panic!("{e:?}")
            };
            assert_eq!(*duration, Duration::from_millis(96));
            let page = Page { data: page.clone() };
            assert_eq!(page.sequence(), 2 + i as u32);
        }
    }

    #[test]
    fn opus_packet_lengths() {
        let ms = |b: &[u8]| opus_samples(b).map(|n| n as f64 / 48.0);
        assert_eq!(ms(&[0 << 3]), Some(10.0), "SILK");
        assert_eq!(ms(&[11 << 3]), Some(60.0));
        assert_eq!(ms(&[12 << 3]), Some(10.0), "hybrid");
        assert_eq!(ms(&[15 << 3]), Some(20.0));
        assert_eq!(ms(&[16 << 3]), Some(2.5), "CELT");
        assert_eq!(ms(&[31 << 3]), Some(20.0));
        assert_eq!(ms(&[31 << 3 | 1]), Some(40.0), "two frames");
        assert_eq!(ms(&[31 << 3 | 2]), Some(40.0));
        assert_eq!(ms(&[31 << 3 | 3, 0xC6]), Some(120.0), "six, with flags");
        assert_eq!(ms(&[31 << 3 | 3, 7]), None, "more than 120 ms");
        assert_eq!(ms(&[31 << 3 | 3, 0]), None, "none");
        assert_eq!(ms(&[31 << 3 | 3]), None, "cut off");
        assert_eq!(ms(&[]), None);
    }

    /// 50 packets of 20 ms, each different; one is a multiple of 255 long.
    fn opus_packets() -> Vec<Vec<u8>> {
        (0..50u8)
            .map(|i| [vec![31 << 3], vec![i; 205 + usize::from(i)]].concat())
            .collect()
    }

    fn granules(pages: &[Page]) -> Vec<u64> {
        pages.iter().map(|p| p.granule().unwrap()).collect()
    }

    #[test]
    fn a_long_page_of_opus_becomes_ten() {
        let mut cutter = Cutter::new(OggCodec::Opus, 48_000, &[]);
        let out = cutter
            .cut(&page(0, 1_048_000, 4, &opus_packets(), 0), 1_000_000)
            .unwrap();
        assert_eq!(packets(&out), opus_packets());
        let expected: Vec<_> = (1..=10).map(|i| 1_000_000 + i * 4800).collect();
        assert_eq!(granules(&out), expected);
    }

    #[test]
    fn the_last_page_may_end_inside_its_last_packet() {
        let last = |end| {
            Cutter::new(OggCodec::Opus, 48_000, &[])
                .cut(&page(FLAG_EOS, end, 4, &opus_packets(), 0), 0)
        };
        let out = last(48_000 - 700).unwrap();
        assert_eq!(
            granules(&out)[..9],
            [
                4800, 9600, 14_400, 19_200, 24_000, 28_800, 33_600, 38_400, 43_200
            ]
        );
        assert_eq!(out[9].granule(), Some(48_000 - 700));
        assert!(out[9].is_eos());
        assert!(last(48_000 - 4801).is_none(), "more than one new page");
    }

    /// A Vorbis header with blocks of 256 and 2048 samples, whose modes have these block sizes (1: long) and mappings. `shift`
    /// more bits come before them.
    fn vorbis_header(modes: &[(u8, u8)], shift: usize) -> Vec<Vec<u8>> {
        let mut identification = b"\x01vorbis".to_vec();
        identification.extend([0; 21]);
        identification.extend([0xB8, 1]);
        let mut bits = vec![true; 100 + shift];
        let mut put = |v: usize, n: usize| bits.extend((0..n).map(|i| v >> i & 1 == 1));
        put(modes.len() - 1, 6);
        for &(long, mapping) in modes {
            put(long.into(), 1);
            put(0, 32);
            put(mapping.into(), 8);
        }
        put(1, 1);
        let mut setup = b"\x05vorbis".to_vec();
        setup.extend(bits.chunks(8).map(|c| {
            c.iter()
                .enumerate()
                .fold(0u8, |v, (i, &b)| v | u8::from(b) << i)
        }));
        vec![identification, b"\x03vorbis".to_vec(), setup]
    }

    #[test]
    fn vorbis_modes_from_the_end_of_the_setup_header() {
        for shift in 0..8 {
            let read = |modes: &[(u8, u8)]| {
                let h = vorbis_header(modes, shift);
                Modes::read(&h[0], &h[2]).map(|m| (m.blocks, m.mask))
            };
            assert_eq!(read(&[(0, 0), (1, 1)]), Some((vec![256, 2048], 1)));
            assert_eq!(read(&[(1, 0)]), Some((vec![2048], 0)));
            assert_eq!(
                read(&[(0, 0), (1, 1), (1, 2)]),
                Some((vec![256, 2048, 2048], 3))
            );
            let most = read(&[(1, 5); 64]).unwrap();
            assert_eq!((most.0.len(), most.1), (64, 63));
        }
        let good = vorbis_header(&[(0, 0), (1, 1)], 0);
        assert!(Modes::read(&good[0][..28], &good[2]).is_none());
        for n in 0..good[2].len() - 13 {
            Modes::read(&good[0], &good[2][..n]); // no panic
        }
        assert!(Modes::read(&good[0], b"\x05vorbis").is_none());
        assert!(Modes::read(&good[0], b"\x05vorbis\0").is_none());
        let mut odd = good[0].clone();
        odd[28] = 0x8B;
        assert!(Modes::read(&odd, &good[2]).is_none(), "short above long");
    }

    /// 60 packets, every sixth of a short block (first byte: mode 0), and the samples in all of them after a short one.
    fn vorbis_packets() -> (Vec<Vec<u8>>, u64) {
        let packets = (0..60u8).map(|i| vec![if i % 6 == 5 { 0 } else { 2 }, i, i]);
        // In each six: four times long after long, then short after long and long after short.
        (packets.collect(), 40 * 1024 + 20 * 576)
    }

    #[test]
    fn long_pages_of_vorbis_are_cut_where_the_blocks_end() {
        let (frames, samples) = vorbis_packets();
        let header = vorbis_header(&[(0, 0), (1, 1)], 3);
        let mut cutter = Cutter::new(OggCodec::Vorbis, 48_000, &header);
        // The chain's first packet gives nothing.
        let out = cutter.cut(&page(0, samples - 576, 3, &frames, 0), 0);
        let out = out.unwrap();
        assert_eq!(packets(&out), frames);
        // 0 + 4 x 1024 + 576; another 576 would be more than 100 ms.
        assert_eq!(out[0].granule(), Some(4 * 1024 + 576));
        assert!(granules(&out).is_sorted());
        assert_eq!(out.last().unwrap().granule(), Some(samples - 576));
        let end = samples - 576 + samples;
        assert!(
            cutter
                .cut(&page(0, end, 9, &frames, 0), samples - 576)
                .is_some()
        );
        // A page that doesn't add up is left alone, and the one after it is right again.
        assert!(
            cutter
                .cut(&page(0, end + 999, 9, &frames, 0), end)
                .is_none()
        );
        let next = end + 999 + samples;
        assert!(
            cutter
                .cut(&page(0, next, 9, &frames, 0), end + 999)
                .is_some()
        );
        // Nor is anything cut without a header that can be read.
        let mut blind = Cutter::new(OggCodec::Vorbis, 48_000, &header[..2]);
        assert!(
            blind
                .cut(&page(0, samples - 576, 3, &frames, 0), 0)
                .is_none()
        );
    }

    #[test]
    fn a_vorbis_packet_on_two_pages_counts_where_it_ends() {
        let header = vorbis_header(&[(1, 0)], 0);
        let mut cutter = Cutter::new(OggCodec::Vorbis, 48_000, &header);
        let whole: Vec<_> = (0..30u8).map(|i| vec![0, i]).collect();
        let lacing: Vec<u8> = [vec![2; 30], vec![255]].concat();
        let body = [whole.concat(), vec![0; 255]].concat();
        let one = Page {
            data: build_page(0, Some(29 * 1024), 9, 3, &lacing, &body).into(),
        };
        let out = cutter.cut(&one, 0).unwrap();
        assert_eq!(out.last().unwrap().granule(), Some(29 * 1024));
        let mut rest = whole.clone();
        rest[0] = vec![9; 7]; // the end of that packet
        let two = page(FLAG_CONTINUED, 59 * 1024, 4, &rest, 0);
        let out = cutter.cut(&two, 29 * 1024).unwrap();
        assert_eq!(out[0].granule(), Some(30 * 1024));
        assert_eq!(out[0].flags(), FLAG_CONTINUED);
        assert_eq!(packets(&out), rest);
        assert_eq!(out.last().unwrap().granule(), Some(59 * 1024));
    }
}
