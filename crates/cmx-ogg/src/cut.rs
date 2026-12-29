//! Cuts long pages of FLAC into short ones.
//!
//! ffmpeg puts about 1 s of FLAC on a page. VLC 3 plays that until a new chain starts (the server's for a title, or the
//! source's own) and then drops all sound as "too late"; with short pages it plays on (observed, `docs/COMPATIBILITY.md` note 14).
//!
//! Packets stay as they are; only the pages around them change. A FLAC packet is one frame, and the frame's header says how many
//! samples it holds (RFC 9639, section 9.1), which gives each new page its granule position.

use std::time::Duration;

use crate::page::{FLAG_CONTINUED, FLAG_EOS, Page, build_page, lacing_for};
use crate::stream::MAX_FULL_PAGE_DURATION;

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

/// What goes on one new page: pieces of packets, and the samples of the frames that end in them.
type Group<'a> = (Vec<(&'a [u8], bool)>, u64);

/// The pages to send instead of `page`, a page of FLAC frames at `rate` Hz; `None`: leave it, as it is short, or not
/// what it should be. The new pages are numbered from the page's own number on.
pub(crate) fn cut(page: &Page, rate: u32) -> Option<Vec<Page>> {
    let end = page.granule()?;
    let pieces = page.pieces();
    if pieces.len() < 2 {
        return None;
    }
    let samples_in = |d: Duration| u128::from(rate) * d.as_millis() / 1000;
    let continued = page.flags() & FLAG_CONTINUED != 0;

    // Groups of pieces, with the samples that end in each. The first piece of a continued page has its header on the page
    // before, and a last one that goes on has no end yet: neither needs its length known.
    let mut groups: Vec<Group> = Vec::new();
    let mut total = 0u64;
    for (i, &(piece, ends)) in pieces.iter().enumerate() {
        if i == 0 && continued {
            groups.push((vec![(piece, ends)], 0));
            continue;
        }
        let samples = if ends { frame_samples(piece)? } else { 0 };
        total += samples;
        let own_page = i == 1 && continued;
        match groups.last_mut() {
            Some((group, held))
                if !own_page && (!ends || u128::from(*held + samples) <= samples_in(TARGET)) =>
            {
                group.push((piece, ends));
                *held += samples;
            }
            _ => groups.push((vec![(piece, ends)], samples)),
        }
    }
    let length = u128::from(total);
    if groups.len() < 2 || length <= samples_in(LONG) || length > samples_in(MAX_FULL_PAGE_DURATION)
    {
        return None;
    }

    // Counted back from the page's own position, which holds whatever came before.
    let mut granule = end.checked_sub(total)?;
    let last = groups.len() - 1;
    let mut out = Vec::with_capacity(groups.len());
    for (i, (group, samples)) in groups.into_iter().enumerate() {
        granule += samples;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::{OggEvent, OggSplitter};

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
}
