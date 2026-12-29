//! Ends an Ogg stream that its source left open: an encoder that crashed, or a listener who is moved to another mount.
//!
//! Without a last page with the EOS flag, Firefox 161 stops for good when the next stream begins, and VLC 3 reports a broken stream
//! (observed 2026-12-29 with prepared streams, `docs/COMPATIBILITY.md` note 16). An empty EOS page satisfies VLC but not
//! Firefox. One that repeats the last packet and keeps the granule position works in both, and in Chromium and mpv: by
//! RFC 7845 (section 4.4) and the Vorbis I specification (A.2) the position of the last page says where the audio ends, so a
//! player leaves the repeated packet out. FLAC has no such rule; there the last frame, at most 100 ms of ffmpeg's, may be heard twice.

use bytes::Bytes;

use crate::page::{FLAG_CONTINUED, FLAG_EOS, HEADER_LEN, Page, build_page, lacing_for};

/// The last of the whole pages in `bytes`, which must begin with one. The checksums are not looked at: these are our own.
fn last_page(bytes: &Bytes) -> Option<Page> {
    let mut at = 0;
    let mut last = None;
    while bytes.get(at..at + 4) == Some(b"OggS") {
        let Some(&segments) = bytes.get(at + HEADER_LEN - 1) else {
            break;
        };
        let body = at + HEADER_LEN + usize::from(segments);
        let Some(lacing) = bytes.get(at + HEADER_LEN..body) else {
            break;
        };
        let end = body + lacing.iter().map(|&l| usize::from(l)).sum::<usize>();
        if end > bytes.len() {
            break;
        }
        last = Some(at..end);
        at = end;
    }
    last.map(|range| Page {
        data: bytes.slice(range),
    })
}

/// The page that ends the stream whose latest pages are `sent`; `None` if it has ended, or `sent` holds no page.
/// `audio`: the last page holds audio, not headers.
pub fn closing_page(sent: &Bytes, audio: bool) -> Option<Bytes> {
    let last = last_page(sent)?;
    if last.is_eos() {
        return None;
    }
    let pieces = last.pieces();
    // The last packet that is whole on this page.
    let packet = pieces
        .iter()
        .enumerate()
        .rfind(|&(i, &(_, ends))| ends && (i > 0 || last.flags() & FLAG_CONTINUED == 0))
        .map(|(_, &(packet, _))| packet)
        .filter(|p| audio && !p.is_empty());
    let (lacing, body) = match packet {
        Some(p) => (lacing_for(p.len()), p),
        None => (Vec::new(), &[][..]),
    };
    let sequence = last.sequence().wrapping_add(1);
    let page = build_page(
        FLAG_EOS,
        last.granule(),
        last.serial(),
        sequence,
        &lacing,
        body,
    );
    Some(page.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page::PageSplitter;

    fn page(flags: u8, granule: Option<u64>, seq: u32, packets: &[&[u8]], open: usize) -> Vec<u8> {
        let mut lacing: Vec<u8> = packets.iter().flat_map(|p| lacing_for(p.len())).collect();
        lacing.resize(lacing.len() + open, 255);
        let mut body = packets.concat();
        body.resize(body.len() + open * 255, 9);
        build_page(flags, granule, 77, seq, &lacing, &body)
    }

    fn closed(sent: Vec<u8>, audio: bool) -> Option<Page> {
        let bytes = closing_page(&sent.into(), audio)?;
        let mut pages = Vec::new();
        PageSplitter::new().feed(&bytes, &mut pages);
        assert_eq!(pages.len(), 1, "one page with a good checksum");
        assert_eq!(pages[0].data, bytes);
        assert_eq!(pages[0].flags(), FLAG_EOS);
        assert_eq!(pages[0].serial(), 77);
        pages.pop()
    }

    #[test]
    fn repeats_the_last_packet_and_adds_no_time() {
        let long = [5u8; 600];
        let mut sent = page(0, Some(960), 4, &[b"one"], 0);
        sent.extend(page(0, Some(2880), 5, &[b"two", &long], 0));
        let p = closed(sent, true).unwrap();
        assert_eq!((p.sequence(), p.granule()), (6, Some(2880)));
        assert_eq!(p.pieces(), [(&long[..], true)]);
    }

    #[test]
    fn a_stream_that_has_ended_is_left_alone() {
        assert_eq!(closed(page(FLAG_EOS, Some(1), 5, &[b"x"], 0), true), None);
        assert_eq!(closed(Vec::new(), true), None);
        assert_eq!(closed(b"no pages at all, only text".to_vec(), true), None);
        let cut = page(0, Some(1), 5, &[b"x"], 0);
        for n in 0..cut.len() {
            assert_eq!(closed(cut[..n].to_vec(), true), None, "{n} bytes");
        }
    }

    #[test]
    fn a_packet_that_is_not_whole_is_not_repeated() {
        // One that goes on, after a whole one.
        let p = closed(page(0, Some(9), 1, &[b"whole"], 1), true).unwrap();
        assert_eq!(p.pieces(), [(&b"whole"[..], true)]);
        // Only the end of one from the page before; nothing that ends; headers.
        for (sent, audio) in [
            (page(FLAG_CONTINUED, Some(9), 1, &[b"rest"], 0), true),
            (page(0, None, 1, &[], 2), true),
            (page(0, Some(0), 1, &[b"OpusTags"], 0), false),
        ] {
            let p = closed(sent, audio).unwrap();
            assert!(p.pieces().is_empty());
        }
    }
}
