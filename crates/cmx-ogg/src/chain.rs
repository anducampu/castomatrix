//! Chaining on metadata (spec "Metadata → Opus specifics"): on a title change the
//! server starts a new logical stream on a pass-through Ogg stream, so players that read
//! in-stream comments show the new title. Works the same for Opus, Vorbis and FLAC.
//!
//! [`Rechainer`] sits after [`OggSplitter`](crate::OggSplitter) and rewrites its events:
//! - A title set before a chain's header goes into that header.
//! - The next audio page that ends with a whole packet gets the EOS flag, ending the current
//!   chain, and a new chain begins after it: a new serial, the stored codec header with a
//!   fresh comment packet (`OpusTags`, Vorbis comment, FLAC `VORBIS_COMMENT` block).
//! - Following pages get the new serial, consecutive sequence numbers and a new CRC. Their
//!   granule positions restart as if freshly encoded: 0 at the cut (plus Opus pre-skip, as
//!   RFC 7845 requires of a stream's first audio page), so the chain is consistent on its own.
//!   Page durations are unchanged, so the mount clock doesn't move.
//!
//! Comment formats from the Vorbis I specification (comment header), RFC 7845 §5.2
//! (`OpusTags`) and the FLAC format (`VORBIS_COMMENT` block, type 4) / FLAC Ogg mapping.

use bytes::Bytes;

use crate::page::{FLAG_BOS, FLAG_CONTINUED, FLAG_EOS, Page, PageSplitter, build_page};
use crate::stream::{MAX_HEADER, OggCodec, OggEvent};

/// Comment keys about one track, the source's own values for which are dropped when the title
/// changes: they describe the previous track. Cover art would also be sent again, up to 1 MiB
/// per listener, with every title.
const PER_TRACK: &[&str] = &[
    "TITLE",
    "ARTIST",
    "ALBUM",
    "ALBUMARTIST",
    "ALBUM ARTIST",
    "VERSION",
    "DATE",
    "YEAR",
    "TRACK",
    "TRACKNUMBER",
    "TRACKTOTAL",
    "TOTALTRACKS",
    "DISC",
    "DISCNUMBER",
    "DISCTOTAL",
    "TOTALDISCS",
    "ISRC",
    "LYRICS",
    "UNSYNCEDLYRICS",
    "METADATA_BLOCK_PICTURE",
    "COVERART",
    "COVERARTMIME",
];

/// Most header packets kept to rebuild a header (FLAC may have many metadata blocks; real
/// ones have a handful, and each costs a page of its own).
const MAX_PACKETS: usize = 256;

/// A source chain's header, split into packets.
#[derive(Debug, Clone)]
struct Chain {
    codec: OggCodec,
    sample_rate: u32,
    packets: Vec<Vec<u8>>,
    /// Opus pre-skip (48 kHz samples); 0 for the others.
    pre_skip: u64,
}

/// Our chain, while one is running in place of the source's.
#[derive(Debug, Clone, Copy)]
struct Ours {
    serial: u32,
    next_seq: u32,
    /// Subtracted from source granule positions.
    base: u64,
}

/// A chain about to start, built from the waiting title.
struct NextChain {
    header: OggEvent,
    serial: u32,
    next_seq: u32,
    pre_skip: u64,
}

/// Rewrites a pass-through Ogg stream into a new chain on each title change.
#[derive(Debug, Default)]
pub struct Rechainer {
    chain: Option<Chain>,
    ours: Option<Ours>,
    /// Comments for the next chain (`KEY`, value), newest request only.
    pending: Option<Vec<(String, String)>>,
    /// What the running chain was given as comments; `None`: it has the source's.
    title: Option<Vec<(String, String)>>,
    /// A new chain is wanted though the title stays.
    renew: bool,
    /// Source serial and last source granule (end of the previous page).
    src_serial: u32,
    last_granule: u64,
    /// Our last granule written (to go on from when the source's position goes back).
    last_out_granule: u64,
    chains_made: u32,
}

impl Rechainer {
    /// A rechainer with nothing to do yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks for a new chain carrying `comments` (`KEY`, value; keys in upper case) at the next
    /// possible page. A newer request replaces one not yet applied. None is made if the running
    /// chain has these comments already.
    pub fn retitle(&mut self, comments: Vec<(String, String)>) {
        self.pending = (self.title.as_ref() != Some(&comments)).then_some(comments);
    }

    /// True while the comments are the source's own: no title was given, or asked for.
    pub fn has_own_comments(&self) -> bool {
        self.title.is_none() && self.pending.is_none()
    }

    /// Asks for a new chain with the same comments at the next possible page: only the serial
    /// changes. A listener must not meet the same serial twice (RFC 3533 wants them unique), so
    /// a mount that listeners left, and may come back to, needs another by then.
    pub fn renew(&mut self) {
        self.renew = true;
    }

    /// Chains made so far.
    pub fn chains_made(&self) -> u32 {
        self.chains_made
    }

    /// Passes `event` through, rewritten as needed, appending the result to `out`.
    pub fn process(&mut self, event: OggEvent, out: &mut Vec<OggEvent>) {
        match event {
            OggEvent::Header {
                codec,
                sample_rate,
                pages,
            } => {
                // The source started a chain of its own: relayed unchanged, unless a title is
                // waiting. It then goes into this header, in place of the source's.
                let list = all_pages(&pages);
                if let Some(first) = list.first() {
                    self.src_serial = first.serial();
                }
                self.chain = Some(Chain::parse(codec, sample_rate, &pages));
                self.ours = None;
                self.last_granule = 0;
                self.last_out_granule = 0;
                self.title = None;
                self.renew = false;
                let pages = match self.titled_header() {
                    Some((titled, next_seq)) => {
                        self.title = self.pending.take();
                        self.chains_made = self.chains_made.wrapping_add(1);
                        self.ours = Some(Ours {
                            serial: self.src_serial,
                            next_seq,
                            base: 0,
                        });
                        titled
                    }
                    None => pages,
                };
                out.push(OggEvent::Header {
                    codec,
                    sample_rate,
                    pages,
                });
            }
            OggEvent::Audio { page, duration } => {
                let Some(p) = first_page(&page) else {
                    out.push(OggEvent::Audio { page, duration });
                    return;
                };
                // A title waits: this page ends the running chain if a whole packet ends it.
                let next = self.next_chain(&p);
                let eos = if next.is_some() { FLAG_EOS } else { 0 };
                let out_page = match &mut self.ours {
                    Some(ours) => {
                        // The source's position went back without a new chain: go on from
                        // where our chain is.
                        if p.granule().is_some_and(|g| g < self.last_granule) {
                            let g = p.granule().unwrap_or(0);
                            ours.base = g.wrapping_sub(self.last_out_granule);
                        }
                        // All bits set means "no granule".
                        let g = p
                            .granule()
                            .map(|g| g.wrapping_sub(ours.base).min(u64::MAX - 1));
                        if let Some(g) = g {
                            self.last_out_granule = g;
                        }
                        let seq = ours.next_seq;
                        ours.next_seq = seq.wrapping_add(1);
                        let flags = (p.flags() & !FLAG_BOS) | eos;
                        Bytes::from(rewrite(&p, flags, g, ours.serial, seq))
                    }
                    None if eos != 0 => Bytes::from(rewrite(
                        &p,
                        p.flags() | eos,
                        p.granule(),
                        p.serial(),
                        p.sequence(),
                    )),
                    None => page,
                };
                if let Some(g) = p.granule() {
                    self.last_granule = g;
                }
                if p.is_eos() {
                    // The source's chain ends here (a new BOS follows, if anything).
                    self.ours = None;
                }
                out.push(OggEvent::Audio {
                    page: out_page,
                    duration,
                });
                if let Some(next) = next {
                    out.push(next.header);
                    // The next page plays from 0 in the new chain (pre-skip added for Opus).
                    self.ours = Some(Ours {
                        serial: next.serial,
                        next_seq: next.next_seq,
                        base: self.last_granule.saturating_sub(next.pre_skip),
                    });
                    self.last_out_granule = 0;
                }
            }
        }
    }

    /// The chain's header with the waiting title, under the source's serial, and the next
    /// sequence number. `None`: no title waits, or the header can't be rebuilt.
    fn titled_header(&self) -> Option<(Bytes, u32)> {
        let packets = self.chain.as_ref()?.with_comments(self.pending.as_ref()?)?;
        let (pages, next_seq) = paginate(&packets, self.src_serial);
        (pages.len() <= MAX_HEADER).then(|| (Bytes::from(pages), next_seq))
    }

    /// The chain that starts after page `p`, with the waiting title, when `p` can end the
    /// running chain: a whole packet ends it (so the next page starts a fresh one), and the
    /// source's chain doesn't end there anyway. Takes the title; one whose header can't be
    /// rebuilt is dropped and the stream relayed as it is.
    ///
    /// The old chain's last audio page carries the EOS flag, rather than an empty EOS page
    /// after it: Firefox 161 stops playing at an EOS page without audio (observed with a
    /// served capture: no EOS, an empty EOS page, or one with granule −1 all stopped it).
    fn next_chain(&mut self, p: &Page) -> Option<NextChain> {
        let whole = p.pieces().last().is_some_and(|&(_, ends)| ends);
        if (self.pending.is_none() && !self.renew) || p.is_eos() || p.granule().is_none() || !whole
        {
            return None;
        }
        let chain = self.chain.as_ref()?;
        self.renew = false;
        let comments = self.pending.take().or_else(|| self.title.clone());
        let packets = match &comments {
            Some(comments) => chain.with_comments(comments)?,
            None => chain.same_comments()?,
        };
        let old = self.ours.map_or(self.src_serial, |o| o.serial);
        let made = self.chains_made.wrapping_add(1);
        let serial = self.new_serial(old, made);
        let (pages, next_seq) = paginate(&packets, serial);
        // Checked before the old chain is ended: an EOS without a new header after it would
        // stop every player.
        if pages.len() > MAX_HEADER {
            return None;
        }
        self.chains_made = made;
        self.title = comments;
        Some(NextChain {
            header: OggEvent::Header {
                codec: chain.codec,
                sample_rate: chain.sample_rate,
                pages: Bytes::from(pages),
            },
            serial,
            next_seq,
            pre_skip: chain.pre_skip,
        })
    }

    /// A serial unlike the source's and the one just ended.
    fn new_serial(&self, old: u32, made: u32) -> u32 {
        let mut s = self.src_serial.wrapping_add(made.wrapping_mul(0x9E37_79B9));
        while s == old || s == self.src_serial {
            s = s.wrapping_add(1);
        }
        s
    }
}

/// The comment body (after its magic) in a chain's header pages: `OpusTags`, the Vorbis
/// comment header, or the FLAC `VORBIS_COMMENT` block. For in-band titles.
pub fn header_comments(codec: OggCodec, pages: &Bytes) -> Option<Vec<u8>> {
    let chain = Chain::parse(codec, 0, pages);
    let body = match codec {
        OggCodec::Opus => chain.packets.get(1)?.strip_prefix(b"OpusTags")?,
        OggCodec::Vorbis => chain.packets.get(1)?.strip_prefix(b"\x03vorbis")?,
        OggCodec::Flac => chain
            .packets
            .iter()
            .skip(1)
            .find(|p| p.first().is_some_and(|b| b & 0x7F == 4))?
            .get(4..)?,
    };
    Some(body.to_vec())
}

/// The packets in a chain's header pages.
pub(crate) fn header_packets(codec: OggCodec, pages: &Bytes) -> Vec<Vec<u8>> {
    Chain::parse(codec, 0, pages).packets
}

fn all_pages(bytes: &Bytes) -> Vec<Page> {
    let mut splitter = PageSplitter::new();
    let mut pages = Vec::new();
    splitter.feed(bytes, &mut pages);
    pages
}

fn first_page(bytes: &Bytes) -> Option<Page> {
    all_pages(bytes).into_iter().next()
}

/// `page` with new flags, granule, serial and sequence, and its CRC recomputed.
pub(crate) fn rewrite(
    page: &Page,
    flags: u8,
    granule: Option<u64>,
    serial: u32,
    seq: u32,
) -> Vec<u8> {
    let mut p = page.data.to_vec();
    p[5] = flags;
    p[6..14].copy_from_slice(&granule.unwrap_or(u64::MAX).to_le_bytes());
    p[14..18].copy_from_slice(&serial.to_le_bytes());
    p[18..22].copy_from_slice(&seq.to_le_bytes());
    p[22..26].copy_from_slice(&[0; 4]);
    let crc = crate::page::crc32(0, &p);
    p[22..26].copy_from_slice(&crc.to_le_bytes());
    p
}

/// Header packets as pages: the first packet alone on the BOS page, then each packet starting
/// a new page (allowed by every mapping, and audio must start a fresh page anyway). Returns
/// the pages and the next sequence number.
fn paginate(packets: &[Vec<u8>], serial: u32) -> (Vec<u8>, u32) {
    let mut out = Vec::new();
    let mut seq = 0u32;
    for (i, packet) in packets.iter().enumerate() {
        // Lacing: 255s then the remainder; at most 255 segments per page.
        let mut lacing = vec![255u8; packet.len() / 255];
        lacing.push((packet.len() % 255) as u8);
        let mut offset = 0usize;
        let mut first_page = true;
        for segs in lacing.chunks(255) {
            let len: usize = segs.iter().map(|&l| usize::from(l)).sum();
            let ends = segs.last().is_some_and(|&l| l < 255);
            let mut flags = 0;
            if i == 0 && first_page {
                flags |= FLAG_BOS;
            }
            if !first_page {
                flags |= FLAG_CONTINUED;
            }
            let granule = ends.then_some(0);
            out.extend(build_page(
                flags,
                granule,
                serial,
                seq,
                segs,
                &packet[offset..offset + len],
            ));
            offset += len;
            seq += 1;
            first_page = false;
        }
    }
    (out, seq)
}

impl Chain {
    fn parse(codec: OggCodec, sample_rate: u32, pages: &Bytes) -> Self {
        let list = all_pages(pages);
        let mut packets: Vec<Vec<u8>> = Vec::new();
        let mut current = Vec::new();
        'pages: for p in &list {
            for (piece, ends) in p.pieces() {
                current.extend_from_slice(piece);
                if ends {
                    packets.push(std::mem::take(&mut current));
                    // Audio on the last header page (not allowed, but seen) is not header.
                    let complete = match (codec, packets.first()) {
                        (OggCodec::Opus, _) => packets.len() == 2,
                        (OggCodec::Vorbis, _) => packets.len() == 3,
                        (OggCodec::Flac, Some(h)) if h.len() >= 9 => {
                            let n = usize::from(u16::from_be_bytes([h[7], h[8]]));
                            n > 0 && packets.len() == n + 1
                        }
                        (OggCodec::Flac, _) => false,
                    };
                    if complete {
                        break 'pages;
                    }
                    if packets.len() > MAX_PACKETS {
                        // Not worth rebuilding: no title chains for this one.
                        packets.clear();
                        break 'pages;
                    }
                }
            }
        }
        let pre_skip = match (codec, packets.first()) {
            (OggCodec::Opus, Some(h)) if h.len() >= 12 => {
                u64::from(u16::from_le_bytes([h[10], h[11]]))
            }
            _ => 0,
        };
        Self {
            codec,
            sample_rate,
            packets,
            pre_skip,
        }
    }

    /// The header packets with a fresh comment packet; `None` if the header is malformed.
    fn with_comments(&self, comments: &[(String, String)]) -> Option<Vec<Vec<u8>>> {
        let mut packets = self.packets.clone();
        match self.codec {
            OggCodec::Opus => {
                let old = packets.get(1)?;
                let body = old.strip_prefix(b"OpusTags")?;
                let mut tags = b"OpusTags".to_vec();
                tags.extend(comment_body(body, comments, false));
                packets[1] = tags;
            }
            OggCodec::Vorbis => {
                let old = packets.get(1)?;
                let body = old.strip_prefix(b"\x03vorbis")?;
                let mut c = b"\x03vorbis".to_vec();
                c.extend(comment_body(body, comments, true));
                packets[1] = c;
            }
            OggCodec::Flac => {
                // Packet 0: mapping header with STREAMINFO (its block header at offset 13).
                if packets.first()?.len() < 17 {
                    return None;
                }
                // PICTURE blocks (type 6) show the previous track.
                let before = packets.len();
                let mut first = true;
                packets.retain(|p| {
                    std::mem::take(&mut first) || p.first().is_none_or(|b| b & 0x7F != 6)
                });
                let removed = before - packets.len();
                if removed > 0 {
                    // Only the last block says it is the last.
                    if packets.len() == 1 {
                        packets[0][13] |= 0x80;
                    } else if let Some(b) = packets.last_mut().and_then(|p| p.first_mut()) {
                        *b |= 0x80;
                    }
                }
                let vc = packets
                    .iter()
                    .skip(1)
                    .position(|p| p.first().is_some_and(|b| b & 0x7F == 4))
                    .map(|i| i + 1);
                let old_body = vc.map_or(&[][..], |i| packets[i].get(4..).unwrap_or(&[]));
                let body = comment_body(old_body, comments, false);
                let len = u32::try_from(body.len()).ok().filter(|&l| l < 1 << 24)?;
                let mut block = Vec::with_capacity(4 + body.len());
                match vc {
                    Some(i) => {
                        block.push(packets[i][0] & 0x80 | 4);
                        block.extend_from_slice(&len.to_be_bytes()[1..]);
                        block.extend(body);
                        packets[i] = block;
                    }
                    None => {
                        // No comment block yet: insert one after STREAMINFO. If STREAMINFO
                        // was the last block, the new one becomes last.
                        let last = packets.len() == 1;
                        if last {
                            packets[0][13] &= 0x7F;
                        }
                        block.push(if last { 0x84 } else { 4 });
                        block.extend_from_slice(&len.to_be_bytes()[1..]);
                        block.extend(body);
                        packets.insert(1, block);
                    }
                }
            }
        }
        self.count_headers(&mut packets);
        Some(packets)
    }

    /// The source's own header packets; `None` if there are none. FLAC without any after the
    /// first gets an empty comment block, which the mapping demands: a count of 0 means unknown.
    fn same_comments(&self) -> Option<Vec<Vec<u8>>> {
        if self.codec == OggCodec::Flac && self.packets.len() == 1 {
            return self.with_comments(&[]);
        }
        let mut packets = self.packets.clone();
        self.count_headers(&mut packets);
        (!packets.is_empty()).then_some(packets)
    }

    /// FLAC's first packet says how many follow. Also where the source didn't say (0): then a
    /// player has to guess from the audio where the headers end.
    fn count_headers(&self, packets: &mut [Vec<u8>]) {
        let count = u16::try_from(packets.len().saturating_sub(1)).unwrap_or(0);
        if self.codec == OggCodec::Flac
            && let Some(field) = packets.first_mut().and_then(|p| p.get_mut(7..9))
        {
            field.copy_from_slice(&count.to_be_bytes());
        }
    }
}

/// Vendor string and comments of a comment body (after the magic); `None` if malformed.
fn parse_comments(body: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    fn u32_at(b: &[u8], at: usize) -> Option<usize> {
        let v = b.get(at..at + 4)?;
        usize::try_from(u32::from_le_bytes(v.try_into().ok()?)).ok()
    }
    let vlen = u32_at(body, 0)?;
    let vendor = body.get(4..4 + vlen)?.to_vec();
    let mut at = 4 + vlen;
    let n = u32_at(body, at)?;
    at += 4;
    let mut list = Vec::new();
    for _ in 0..n {
        let len = u32_at(body, at)?;
        list.push(body.get(at + 4..at + 4 + len)?.to_vec());
        at += 4 + len;
    }
    Some((vendor, list))
}

/// A comment body: the source's vendor and its comments except the keys we set, then ours.
/// `framing`: Vorbis ends the comment header with a framing bit.
fn comment_body(old: &[u8], comments: &[(String, String)], framing: bool) -> Vec<u8> {
    let (vendor, old) =
        parse_comments(old).unwrap_or_else(|| (b"Castomatrix".to_vec(), Vec::new()));
    let ours: Vec<Vec<u8>> = comments
        .iter()
        .map(|(k, v)| format!("{}={v}", k.to_ascii_uppercase()).into_bytes())
        .collect();
    let replaced = |c: &[u8]| {
        let key = c.split(|&b| b == b'=').next().unwrap_or(c);
        PER_TRACK
            .iter()
            .any(|m| key.eq_ignore_ascii_case(m.as_bytes()))
            || comments
                .iter()
                .any(|(k, _)| key.eq_ignore_ascii_case(k.as_bytes()))
    };
    let kept: Vec<&Vec<u8>> = old.iter().filter(|c| !replaced(c)).collect();
    let mut out = Vec::new();
    let push_len = |out: &mut Vec<u8>, n: usize| {
        out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    };
    push_len(&mut out, vendor.len());
    out.extend_from_slice(&vendor);
    push_len(&mut out, kept.len() + ours.len());
    for c in kept.into_iter().chain(ours.iter()) {
        push_len(&mut out, c.len());
        out.extend_from_slice(c);
    }
    if framing {
        out.push(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OggSplitter;
    use crate::page::lacing_for;
    use crate::stream::tests::opus_stream;
    use std::time::Duration;

    fn split(bytes: &[u8]) -> Vec<Page> {
        let mut s = PageSplitter::new();
        let mut v = Vec::new();
        s.feed(bytes, &mut v);
        assert_eq!(s.dropped().bad_crc, 0, "every page has a valid CRC");
        assert_eq!(s.dropped().junk, 0);
        v
    }

    fn events_of(stream: &[u8]) -> Vec<OggEvent> {
        let mut s = OggSplitter::new();
        let mut out = Vec::new();
        s.feed(stream, &mut out).unwrap();
        out
    }

    fn title(t: &str) -> Vec<(String, String)> {
        vec![
            ("TITLE".into(), t.into()),
            ("ARTIST".into(), "Ștefan".into()),
        ]
    }

    /// Feeds `events`, asking for a new title before event `at`.
    fn rechain(events: Vec<OggEvent>, at: usize, comments: Vec<(String, String)>) -> Vec<OggEvent> {
        let mut r = Rechainer::new();
        let mut out = Vec::new();
        let mut comments = Some(comments);
        for (i, e) in events.into_iter().enumerate() {
            if i == at {
                r.retitle(comments.take().unwrap());
            }
            r.process(e, &mut out);
        }
        out
    }

    fn bytes(events: &[OggEvent]) -> Vec<u8> {
        let mut v = Vec::new();
        for e in events {
            match e {
                OggEvent::Header { pages, .. } => v.extend_from_slice(pages),
                OggEvent::Audio { page, .. } => v.extend_from_slice(page),
            }
        }
        v
    }

    fn comments_of(packet: &[u8], magic: &[u8]) -> (Vec<u8>, Vec<String>) {
        let (vendor, list) = parse_comments(packet.strip_prefix(magic).unwrap()).unwrap();
        (
            vendor,
            list.into_iter()
                .map(|c| String::from_utf8(c).unwrap())
                .collect(),
        )
    }

    #[test]
    fn a_renewed_chain_differs_only_in_its_serial() {
        let tags = |p: &Page| p.pieces()[0].0.to_vec();
        // With the source's comments, then with a title of ours.
        for ours in [None, Some(title("Crăciun"))] {
            let mut r = Rechainer::new();
            let mut out = Vec::new();
            for (i, e) in events_of(&opus_stream(7, 9, false)).into_iter().enumerate() {
                match (i, &ours) {
                    (0, Some(t)) => r.retitle(t.clone()),
                    (4, _) => r.renew(),
                    _ => {}
                }
                r.process(e, &mut out);
            }
            let pages = split(&bytes(&out));
            assert_well_formed(&pages);
            let headers: Vec<usize> = (0..pages.len()).filter(|&i| pages[i].is_bos()).collect();
            assert_eq!(headers.len(), 2, "renewed once");
            let (a, b) = (headers[0], headers[1]);
            assert_ne!(pages[a].serial(), pages[b].serial());
            assert_eq!(tags(&pages[a]), tags(&pages[b]));
            assert_eq!(tags(&pages[a + 1]), tags(&pages[b + 1]));
            assert!(pages[b - 1].is_eos());
        }
    }

    #[test]
    fn opus_title_change_makes_a_new_chain() {
        // Header + 5 audio pages of 960 samples; retitle before audio page 3.
        let out = rechain(events_of(&opus_stream(7, 5, false)), 3, title("Crăciun"));
        let pages = split(&bytes(&out));
        assert_well_formed(&pages);
        // Source header (2) + 3 audio, the last of them ending the chain, new header (2),
        // 2 audio. No page is added: the EOS flag goes on an audio page (Firefox needs that).
        assert_eq!(pages.len(), 2 + 3 + 2 + 2);
        let eos = &pages[4];
        assert!(eos.is_eos() && eos.serial() == 7 && eos.packets_ending() == 1);
        assert_eq!((eos.sequence(), eos.granule()), (4, Some(2880)));
        assert_eq!(eos.pieces()[0].0, [0xF8; 80], "its audio is kept");
        let bos = &pages[5];
        assert!(bos.is_bos());
        let serial = bos.serial();
        assert_ne!(serial, 7);
        assert!(bos.pieces()[0].0.starts_with(b"OpusHead"));
        let (vendor, list) = comments_of(pages[6].pieces()[0].0, b"OpusTags");
        assert_eq!(vendor, b"encoder!");
        assert_eq!(list, ["TITLE=Crăciun", "ARTIST=Ștefan"]);
        // Audio continues on the new serial; granules restart at the cut plus pre-skip (312).
        for (i, p) in pages[7..].iter().enumerate() {
            assert_eq!(p.serial(), serial);
            assert_eq!(p.sequence(), 2 + i as u32);
            assert!(!p.is_bos());
            assert_eq!(p.granule(), Some(312 + 960 * (i as u64 + 1)));
        }
        // Durations are untouched: the mount clock doesn't move.
        let audio: Duration = out
            .iter()
            .filter_map(|e| match e {
                OggEvent::Audio { duration, .. } => Some(*duration),
                OggEvent::Header { .. } => None,
            })
            .sum();
        assert_eq!(audio, Duration::from_millis(100));
        // The output splits back into two chains, the second with the new header.
        let again = events_of(&bytes(&out));
        let headers = again
            .iter()
            .filter(|e| matches!(e, OggEvent::Header { .. }))
            .count();
        assert_eq!(headers, 2);
    }

    #[test]
    fn a_second_change_ends_our_own_chain() {
        let events = events_of(&opus_stream(7, 6, false));
        let mut r = Rechainer::new();
        let mut out = Vec::new();
        for (i, e) in events.into_iter().enumerate() {
            if i == 2 {
                r.retitle(title("One"));
            }
            if i == 4 {
                r.retitle(title("Two"));
            }
            r.process(e, &mut out);
        }
        assert_eq!(r.chains_made(), 2);
        let pages = split(&bytes(&out));
        assert_well_formed(&pages);
        let eos: Vec<&Page> = pages.iter().filter(|p| p.is_eos()).collect();
        assert_eq!(eos.len(), 2);
        let bos: Vec<&Page> = pages.iter().filter(|p| p.is_bos()).collect();
        assert_eq!(bos.len(), 3);
        assert_eq!(eos[1].serial(), bos[1].serial(), "our first chain is ended");
        assert_ne!(bos[1].serial(), bos[2].serial());
        assert_eq!(eos[1].granule(), Some(312 + 960 * 2));
        let last = pages.last().unwrap();
        assert_eq!(
            (last.serial(), last.granule()),
            (bos[2].serial(), Some(312 + 960 * 2))
        );
    }

    #[test]
    fn never_cuts_inside_a_packet() {
        // Page 2 ends a packet but starts another that page 3 finishes: page 3 ends the chain.
        let mut s = opus_stream(9, 0, false);
        let big = vec![0xF8u8; 300];
        let mut lacing = lacing_for(80);
        lacing.push(255); // the 300-byte packet starts here and goes on
        let body = [&[0xF8u8; 80][..], &big[..255]].concat();
        s.extend(build_page(0, Some(960), 9, 2, &lacing, &body));
        s.extend(build_page(
            FLAG_CONTINUED,
            Some(1920),
            9,
            3,
            &[45],
            &big[255..],
        ));
        s.extend(build_page(
            0,
            Some(2880),
            9,
            4,
            &lacing_for(80),
            &[0xF8; 80],
        ));
        let out = rechain(events_of(&s), 1, title("x"));
        let pages = split(&bytes(&out));
        assert_well_formed(&pages);
        let cut = pages.iter().position(|p| p.is_eos()).unwrap();
        assert_eq!(
            cut, 3,
            "on the page that finishes the packet, not before it"
        );
        assert_eq!(pages[cut].granule(), Some(1920));
        assert!(pages[cut + 1].is_bos());
        assert_eq!(pages.last().unwrap().granule(), Some(312 + 960));
    }

    #[test]
    fn a_title_waiting_when_the_source_ends_its_chain_goes_into_the_next_header() {
        let stream = [opus_stream(1, 2, true), opus_stream(2, 2, false)].concat();
        // Before the source's EOS page: no EOS of ours, the source's next header gets it.
        let out = rechain(events_of(&stream), 2, title("Next"));
        let pages = split(&bytes(&out));
        assert_well_formed(&pages);
        assert_eq!(pages.iter().filter(|p| p.is_eos()).count(), 1);
        assert_eq!(pages.len(), 8);
        assert!(pages[..4].iter().all(|p| p.serial() == 1));
        assert_eq!(
            bytes(&out[..3]),
            opus_stream(1, 2, true),
            "relayed as it was"
        );
        assert!(pages[4..].iter().all(|p| p.serial() == 2));
        let (_, list) = comments_of(pages[5].pieces()[0].0, b"OpusTags");
        assert!(list.contains(&"TITLE=Next".to_owned()), "{list:?}");
    }

    #[test]
    fn source_chains_pass_through_and_keep_other_comments() {
        let tags = {
            let mut t = b"OpusTags".to_vec();
            t.extend(comment_body(
                b"\x03\x00\x00\x00lib\x00\x00\x00\x00",
                &[
                    ("ENCODER".into(), "x".into()),
                    ("TITLE".into(), "Old".into()),
                ],
                false,
            ));
            t
        };
        let (_, list) = comments_of(&tags, b"OpusTags");
        assert_eq!(list, ["ENCODER=x", "TITLE=Old"]);
        let mut chain = Chain {
            codec: OggCodec::Opus,
            sample_rate: 48_000,
            packets: vec![crate::stream::tests::opus_head(), tags],
            pre_skip: 312,
        };
        let new = chain.with_comments(&title("New")).unwrap();
        let (vendor, list) = comments_of(&new[1], b"OpusTags");
        assert_eq!(vendor, b"lib");
        assert_eq!(list, ["ENCODER=x", "TITLE=New", "ARTIST=Ștefan"]);
        // A malformed comment packet: start over with our vendor.
        chain.packets[1] = b"OpusTags\xFF".to_vec();
        let new = chain.with_comments(&title("New")).unwrap();
        assert_eq!(comments_of(&new[1], b"OpusTags").0, b"Castomatrix");
        // A source's own new chain resets everything: no rewriting until the next change.
        let mut r = Rechainer::new();
        let mut out = Vec::new();
        for e in events_of(&[opus_stream(1, 2, true), opus_stream(2, 2, false)].concat()) {
            r.process(e, &mut out);
        }
        assert_eq!(
            bytes(&out),
            [opus_stream(1, 2, true), opus_stream(2, 2, false)].concat()
        );
    }

    #[test]
    fn vorbis_comment_keeps_the_framing_bit() {
        let mut body = Vec::new();
        body.extend_from_slice(&3u32.to_le_bytes());
        body.extend_from_slice(b"vnd");
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(1);
        let mut comment = b"\x03vorbis".to_vec();
        comment.extend(&body);
        let chain = Chain {
            codec: OggCodec::Vorbis,
            sample_rate: 44_100,
            packets: vec![
                b"\x01vorbis-id".to_vec(),
                comment,
                b"\x05vorbis-setup".to_vec(),
            ],
            pre_skip: 0,
        };
        let new = chain.with_comments(&title("T")).unwrap();
        assert_eq!(new.len(), 3);
        assert_eq!(*new[1].last().unwrap(), 1, "framing bit");
        assert_eq!(
            comments_of(&new[1][..new[1].len() - 1], b"\x03vorbis").1,
            ["TITLE=T", "ARTIST=Ștefan"]
        );
        assert_eq!(new[2], b"\x05vorbis-setup");
    }

    fn flac_mapping(count: u16, streaminfo_last: bool) -> Vec<u8> {
        let mut p = b"\x7FFLAC\x01\x00".to_vec();
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(b"fLaC");
        p.push(if streaminfo_last { 0x80 } else { 0 });
        p.extend_from_slice(&[0, 0, 34]);
        p.extend_from_slice(&[0; 34]);
        p
    }

    #[test]
    fn flac_gets_a_comment_block_inserted_or_replaced() {
        // No comment block, STREAMINFO last: one is inserted and becomes last.
        let chain = Chain {
            codec: OggCodec::Flac,
            sample_rate: 44_100,
            packets: vec![flac_mapping(0, true)],
            pre_skip: 0,
        };
        let new = chain.with_comments(&title("T")).unwrap();
        assert_eq!(new.len(), 2);
        // The source didn't say how many packets follow; we do (found by fuzzing: audio that
        // doesn't look like FLAC would count as header).
        assert_eq!(u16::from_be_bytes([new[0][7], new[0][8]]), 1);
        // Also in a renewed chain with the source's comments (found by fuzzing).
        let same = chain.same_comments().unwrap();
        assert_eq!(same.len(), 2, "with an empty comment block");
        assert_eq!(u16::from_be_bytes([same[0][7], same[0][8]]), 1);
        let more = Chain {
            packets: vec![flac_mapping(0, false), new[1].clone()],
            ..chain
        };
        let same = more.same_comments().unwrap();
        assert_eq!(same[1], new[1]);
        assert_eq!(u16::from_be_bytes([same[0][7], same[0][8]]), 1);
        assert_eq!(new[0][13] & 0x80, 0, "STREAMINFO no longer last");
        assert_eq!(new[1][0], 0x84, "VORBIS_COMMENT, last");
        let len = u32::from_be_bytes([0, new[1][1], new[1][2], new[1][3]]) as usize;
        assert_eq!(len, new[1].len() - 4);
        assert_eq!(parse_comments(&new[1][4..]).unwrap().1.len(), 2);

        // Known count, a padding block after: inserted, not last, count + 1.
        let chain = Chain {
            codec: OggCodec::Flac,
            sample_rate: 44_100,
            packets: vec![flac_mapping(1, false), vec![0x81, 0, 0, 0]],
            pre_skip: 0,
        };
        let new = chain.with_comments(&title("T")).unwrap();
        assert_eq!((new.len(), new[1][0], new[2][0]), (3, 4, 0x81));
        assert_eq!(u16::from_be_bytes([new[0][7], new[0][8]]), 2);

        // An existing block is replaced in place, keeping its last flag.
        let mut vc = vec![0x84, 0, 0, 0];
        vc.extend(comment_body(&[], &[("TITLE".into(), "Old".into())], false));
        let chain = Chain {
            codec: OggCodec::Flac,
            sample_rate: 44_100,
            packets: vec![flac_mapping(1, false), vc],
            pre_skip: 0,
        };
        let new = chain.with_comments(&title("New")).unwrap();
        assert_eq!((new.len(), new[1][0]), (2, 0x84));
        assert_eq!(u16::from_be_bytes([new[0][7], new[0][8]]), 1);
        let list = parse_comments(&new[1][4..]).unwrap().1;
        assert_eq!(
            list,
            [b"TITLE=New".to_vec(), "ARTIST=Ștefan".as_bytes().to_vec()]
        );
    }

    /// Page sequence numbers are consecutive per serial, an EOS is followed by a BOS (or the
    /// end), and nothing follows an EOS on its serial.
    fn assert_well_formed(pages: &[Page]) {
        let mut next: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
        let mut ended = std::collections::HashSet::new();
        for (i, p) in pages.iter().enumerate() {
            let serial = p.serial();
            if p.is_bos() {
                next.insert(serial, p.sequence());
                ended.remove(&serial);
            }
            assert!(!ended.contains(&serial), "page {i} after its EOS");
            assert_eq!(next.get(&serial), Some(&p.sequence()), "page {i}");
            next.insert(serial, p.sequence() + 1);
            if p.is_eos() {
                ended.insert(serial);
                assert!(
                    pages.get(i + 1).is_none_or(Page::is_bos),
                    "page {i}: EOS, then no BOS"
                );
            }
        }
    }

    /// An Opus stream whose header has these comments.
    fn opus_with(comments: &[Vec<u8>], audio: u32) -> Vec<u8> {
        let head = crate::stream::tests::opus_head();
        let mut tags = b"OpusTags\x03\x00\x00\x00lib".to_vec();
        tags.extend((comments.len() as u32).to_le_bytes());
        for c in comments {
            tags.extend((c.len() as u32).to_le_bytes());
            tags.extend_from_slice(c);
        }
        let (mut s, mut seq) = paginate(&[head, tags], 7);
        for i in 0..audio {
            let g = u64::from(i + 1) * 960;
            s.extend(build_page(0, Some(g), 7, seq, &lacing_for(80), &[0xF8; 80]));
            seq += 1;
        }
        s
    }

    #[test]
    fn a_header_that_cannot_be_rebuilt_leaves_the_stream_alone() {
        // A comment we keep fills the header almost to the limit; the title no longer fits.
        let mut big = b"ENCODER_SETTINGS=".to_vec();
        big.resize(MAX_HEADER - 6_000, b'x');
        let events = events_of(&opus_with(&[big], 6));
        let before = bytes(&events);
        let out = rechain(events, 3, vec![("TITLE".into(), "t".repeat(5_000))]);
        assert_eq!(bytes(&out), before, "relayed unchanged, no EOS");
        assert_well_formed(&split(&bytes(&out)));
    }

    #[test]
    fn a_title_change_drops_the_previous_tracks_tags_and_art() {
        let mut art = b"METADATA_BLOCK_PICTURE=".to_vec();
        art.resize(500_000, b'A');
        let old = [
            b"ENCODER=x".to_vec(),
            b"TRACKNUMBER=3".to_vec(),
            b"date=1999".to_vec(),
            art,
        ];
        let out = rechain(events_of(&opus_with(&old, 4)), 2, title("New"));
        let headers: Vec<&Bytes> = out
            .iter()
            .filter_map(|e| match e {
                OggEvent::Header { pages, .. } => Some(pages),
                OggEvent::Audio { .. } => None,
            })
            .collect();
        assert_eq!(headers.len(), 2);
        assert!(headers[1].len() < 1_000, "{}", headers[1].len());
        let chain = Chain::parse(OggCodec::Opus, 48_000, headers[1]);
        assert_eq!(
            comments_of(&chain.packets[1], b"OpusTags").1,
            ["ENCODER=x", "TITLE=New", "ARTIST=Ștefan"]
        );
    }

    #[test]
    fn flac_pictures_are_dropped_from_a_new_chain() {
        let chain = Chain {
            codec: OggCodec::Flac,
            sample_rate: 44_100,
            packets: vec![
                flac_mapping(2, false),
                vec![4, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0],
                [&[0x86, 0, 0, 100][..], &[0; 100]].concat(),
            ],
            pre_skip: 0,
        };
        let new = chain.with_comments(&title("T")).unwrap();
        assert_eq!(
            (new.len(), new[1][0]),
            (2, 0x84),
            "the comment block is last now"
        );
        assert_eq!(u16::from_be_bytes([new[0][7], new[0][8]]), 1);
    }

    #[test]
    fn a_title_set_before_the_header_goes_into_it() {
        let out = rechain(events_of(&opus_stream(7, 4, false)), 0, title("Early"));
        let pages = split(&bytes(&out));
        assert_well_formed(&pages);
        assert_eq!(pages.iter().filter(|p| p.is_bos()).count(), 1);
        assert!(pages.iter().all(|p| !p.is_eos() && p.serial() == 7));
        let OggEvent::Header { pages, .. } = &out[0] else {
            panic!("header first");
        };
        let chain = Chain::parse(OggCodec::Opus, 48_000, pages);
        assert!(
            comments_of(&chain.packets[1], b"OpusTags")
                .1
                .contains(&"TITLE=Early".to_owned())
        );
        // Between the header and the first audio page: sequence numbers still line up.
        let out = rechain(events_of(&opus_stream(7, 4, false)), 1, title("Early"));
        assert_well_formed(&split(&bytes(&out)));
    }

    #[test]
    fn positions_go_on_when_the_source_goes_back() {
        let mut stream = opus_stream(7, 3, false);
        for (seq, g) in (5..).zip([960u64, 1920, 2880]) {
            stream.extend(build_page(0, Some(g), 7, seq, &lacing_for(80), &[0xF8; 80]));
        }
        let out = rechain(events_of(&stream), 2, title("T"));
        let pages = split(&bytes(&out));
        let granules: Vec<u64> = pages
            .iter()
            .rev()
            .take(5)
            .rev()
            .map(|p| p.granule().unwrap())
            .collect();
        assert!(granules.is_sorted(), "{granules:?}");
        assert!(granules[4] > granules[1], "{granules:?}");
    }

    #[test]
    fn audio_on_a_header_page_and_endless_packets_are_not_kept() {
        let head = crate::stream::tests::opus_head();
        let tags = b"OpusTags\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
        let mut s = build_page(FLAG_BOS, Some(0), 7, 0, &lacing_for(head.len()), &head);
        let both = [&tags[..], &[0xF8; 80]].concat();
        s.extend(build_page(
            0,
            Some(960),
            7,
            1,
            &[tags.len() as u8, 80],
            &both,
        ));
        assert_eq!(
            Chain::parse(OggCodec::Opus, 48_000, &Bytes::from(s))
                .packets
                .len(),
            2
        );
        let mut s = build_page(
            FLAG_BOS,
            Some(0),
            7,
            0,
            &[51],
            &flac_mapping(0, false)[..51],
        );
        for i in 0..20 {
            s.extend(build_page(0, Some(0), 7, i + 1, &[0; 255], &[]));
        }
        let c = Chain::parse(OggCodec::Flac, 44_100, &Bytes::from(s));
        assert!(c.packets.is_empty() && c.with_comments(&title("T")).is_none());
    }

    #[test]
    fn large_headers_span_pages() {
        let packets = vec![b"OpusHead-ish".to_vec(), vec![7u8; 70_000]];
        let (pages, next) = paginate(&packets, 5);
        let list = split(&pages);
        assert!(list.len() >= 3);
        assert!(list[0].is_bos() && !list[1].is_bos());
        assert_eq!(list[1].flags() & FLAG_CONTINUED, 0);
        assert!(list[2].flags() & FLAG_CONTINUED != 0);
        assert_eq!(next as usize, list.len());
        let mut packet = Vec::new();
        for p in &list[1..] {
            for (piece, _) in p.pieces() {
                packet.extend_from_slice(piece);
            }
        }
        assert_eq!(packet, packets[1]);
        // Pages where no packet ends carry granule -1.
        assert!(
            list[1..list.len() - 1]
                .iter()
                .all(|p| p.granule().is_none())
        );
        assert_eq!(list.last().unwrap().granule(), Some(0));
    }
}
