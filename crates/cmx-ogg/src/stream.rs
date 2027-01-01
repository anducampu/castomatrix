//! Codec identification and header capture for Ogg audio (spec "Metadata → Opus specifics").
//!
//! A listener joining an Ogg stream mid-way can decode nothing without the codec's header
//! packets, so the server keeps the current chain's header pages and sends them to every new
//! listener first. From the public mapping specifications:
//! - Opus (RFC 7845): `OpusHead`, then `OpusTags`; granule positions count 48 kHz samples.
//! - Vorbis (Vorbis I spec): identification (`\x01vorbis`), comment, setup headers.
//! - FLAC in Ogg (FLAC Ogg mapping): first packet `\x7FFLAC`, mapping version, the number of
//!   further header packets, `fLaC` and `STREAMINFO`; then that many metadata packets.
//!
//! All three mappings require the first audio packet to start on a fresh page, so the header
//! pages are whole pages. A new BOS page later in the stream starts a new chain (chained Ogg,
//! used for title changes); its headers replace the old ones.
//!
//! Audio pages are passed on as they came, but for long ones, which are cut into short ones.

use std::time::Duration;

use bytes::{Bytes, BytesMut};

use crate::chain::{header_packets, rewrite};
use crate::cut::Cutter;
use crate::page::{Page, PageDropped, PageSplitter};

/// Largest header we capture (Vorbis comments can carry cover art).
pub const MAX_HEADER: usize = 1024 * 1024;

/// Longest playback time one page may claim whatever it holds. Granule positions come from
/// the source; a jump beyond this is treated as a discontinuity (zero duration, new baseline),
/// never as hours of audio that would overflow arithmetic or wreck the mount clock and ring
/// eviction, unless the page has enough packets to really last that long.
pub const MAX_PAGE_DURATION: Duration = Duration::from_secs(10);

/// Longest playback time of a page full of packets: 255 Opus packets of 120 ms (RFC 6716,
/// RFC 3533) are 30.6 s. Encoders asked for long pages do send those.
pub const MAX_FULL_PAGE_DURATION: Duration = Duration::from_secs(31);

/// Most samples one packet can hold: 120 ms at 48 kHz for Opus (RFC 6716), one largest block
/// for Vorbis (8192, Vorbis I), 65,535 for FLAC (RFC 9639).
fn max_packet_samples(codec: OggCodec) -> u64 {
    match codec {
        OggCodec::Opus => 5760,
        OggCodec::Vorbis => 8192,
        OggCodec::Flac => 65_535,
    }
}

/// Duration of `delta` samples at `rate` on a page where `packets` packets end, or `None` if
/// it is longer than the page can be. 128-bit maths, so no input can overflow.
fn page_duration(delta: u64, rate: u32, codec: OggCodec, packets: usize) -> Option<Duration> {
    let nanos = u128::from(delta) * 1_000_000_000 / u128::from(rate.max(1));
    let nanos = u64::try_from(nanos).ok()?;
    let d = Duration::from_nanos(nanos);
    let full = u64::try_from(packets).unwrap_or(u64::MAX);
    let fits =
        d <= MAX_FULL_PAGE_DURATION && delta <= full.saturating_mul(max_packet_samples(codec));
    (d <= MAX_PAGE_DURATION || fits).then_some(d)
}

/// Codec inside an Ogg stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OggCodec {
    Opus,
    Vorbis,
    Flac,
}

/// What the splitter produces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OggEvent {
    /// A new chain's header pages, complete. Listeners get these before any audio.
    Header {
        codec: OggCodec,
        sample_rate: u32,
        pages: Bytes,
    },
    /// One audio page, with its playback duration (from granule positions).
    Audio { page: Bytes, duration: Duration },
}

/// Why an Ogg stream can't be relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OggError {
    /// The first packet isn't Opus, Vorbis or FLAC.
    UnsupportedCodec,
    /// Header packets larger than [`MAX_HEADER`].
    HeaderTooLarge,
    /// The identification header is too short to read, or doesn't end on the first page.
    BadHeader,
}

#[derive(Debug)]
enum State {
    /// Waiting for a BOS page.
    WaitBos,
    /// Collecting header pages of a new chain.
    Headers {
        serial: u32,
        codec: OggCodec,
        sample_rate: u32,
        /// Header packets still to complete; `None`: FLAC with an unknown count (headers end
        /// at the first audio frame).
        remaining: Option<usize>,
        pages: BytesMut,
    },
    /// Relaying audio pages.
    Audio {
        serial: u32,
        codec: OggCodec,
        sample_rate: u32,
        granule: u64,
        cutter: Cutter,
        /// Pages added so far by cutting long ones; later pages are numbered on.
        added: u32,
    },
}

/// Incremental Ogg splitter with header capture.
#[derive(Debug)]
pub struct OggSplitter {
    pages: PageSplitter,
    scratch: Vec<Page>,
    state: State,
    /// Pages of other logical streams (multiplexing isn't supported), dropped.
    other_serial: u64,
    /// Bytes of valid pages dropped since something was relayed.
    ignored_run: u64,
}

impl Default for OggSplitter {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads the codec and sample rate from a BOS page's first packet. `Ok(None)`-style errors
/// are returned as [`OggError`].
fn identify(packet: &[u8]) -> Result<(OggCodec, u32, Option<usize>), OggError> {
    if packet.starts_with(b"OpusHead") {
        // Opus granule positions are always 48 kHz, whatever the input rate.
        return Ok((OggCodec::Opus, 48_000, Some(2)));
    }
    if packet.starts_with(b"\x01vorbis") {
        let rate = packet
            .get(12..16)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .filter(|&r| r > 0)
            .ok_or(OggError::BadHeader)?;
        return Ok((OggCodec::Vorbis, rate, Some(3)));
    }
    if packet.starts_with(b"\x7FFLAC") {
        // 0x7F "FLAC", major, minor, u16 BE header-packet count, "fLaC", STREAMINFO block
        // header (4 bytes), STREAMINFO (34 bytes; sample rate in 20 bits at offset 10).
        let count = packet.get(7..9).ok_or(OggError::BadHeader)?;
        let count = usize::from(u16::from_be_bytes([count[0], count[1]]));
        let si = packet.get(17..30).ok_or(OggError::BadHeader)?;
        let rate = (u32::from(si[10]) << 12) | (u32::from(si[11]) << 4) | (u32::from(si[12]) >> 4);
        if rate == 0 {
            return Err(OggError::BadHeader);
        }
        let remaining = (count > 0).then_some(count + 1);
        return Ok((OggCodec::Flac, rate, remaining));
    }
    Err(OggError::UnsupportedCodec)
}

impl OggSplitter {
    /// A splitter at the start of a stream.
    pub fn new() -> Self {
        Self {
            pages: PageSplitter::new(),
            scratch: Vec::new(),
            state: State::WaitBos,
            other_serial: 0,
            ignored_run: 0,
        }
    }

    /// Page-level drop counters.
    pub fn dropped(&self) -> PageDropped {
        self.pages.dropped()
    }

    /// Junk bytes since the last good page.
    pub fn junk_run(&self) -> u64 {
        self.pages.junk_run()
    }

    /// Pages of other logical streams that were dropped.
    pub fn other_serial_pages(&self) -> u64 {
        self.other_serial
    }

    /// Bytes of valid pages dropped since the last one that was relayed: a stream that began
    /// without a BOS page, or went on after its EOS, gives nothing to relay.
    pub fn ignored_run(&self) -> u64 {
        self.ignored_run
    }

    fn ignore(&mut self, page: &Page) {
        self.other_serial += 1;
        self.ignored_run = self.ignored_run.saturating_add(page.data.len() as u64);
    }

    /// Feeds bytes in and appends events to `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<OggEvent>) -> Result<(), OggError> {
        self.pages.feed(input, &mut self.scratch);
        let pages = std::mem::take(&mut self.scratch);
        let mut result = Ok(());
        for page in &pages {
            if let Err(e) = self.page(page, out) {
                result = Err(e);
                break;
            }
        }
        self.scratch = pages;
        self.scratch.clear();
        result
    }

    fn page(&mut self, page: &Page, out: &mut Vec<OggEvent>) -> Result<(), OggError> {
        if page.is_bos() {
            let pieces = page.pieces();
            let (first, ends) = pieces.first().copied().unwrap_or_default();
            let (codec, sample_rate, remaining) = identify(first)?;
            // Every mapping wants it whole on a page of its own (RFC 7845, section 3; RFC 9639, section 10.1; Vorbis I,
            // appendix A.2). Counted as whole, it would swallow the next header packet in a new chain.
            if !ends {
                return Err(OggError::BadHeader);
            }
            let mut pages = BytesMut::with_capacity(page.data.len());
            pages.extend_from_slice(&page.data);
            self.state = State::Headers {
                serial: page.serial(),
                codec,
                sample_rate,
                // The BOS page holds exactly the identification packet.
                remaining: remaining.map(|r| r.saturating_sub(1)),
                pages,
            };
            return self.maybe_finish_headers(out);
        }
        match &mut self.state {
            State::WaitBos => {
                // Mid-stream join or junk: nothing can be relayed before a BOS page.
                self.ignore(page);
                Ok(())
            }
            State::Headers {
                serial,
                remaining,
                pages,
                ..
            } => {
                if page.serial() != *serial {
                    self.ignore(page);
                    return Ok(());
                }
                match remaining {
                    Some(r) => *r = r.saturating_sub(page.packets_ending()),
                    None => {
                        // FLAC with an unknown header count: an audio frame (sync 0xFFF8/9)
                        // starting a fresh page ends the headers.
                        let first = page.pieces().first().map(|(p, _)| *p).unwrap_or_default();
                        if !page.data.is_empty()
                            && first.len() >= 2
                            && first[0] == 0xFF
                            && first[1] & 0xFE == 0xF8
                        {
                            let audio = page.clone();
                            self.finish_headers(out)?;
                            return self.page(&audio, out);
                        }
                    }
                }
                if pages.len() + page.data.len() > MAX_HEADER {
                    return Err(OggError::HeaderTooLarge);
                }
                pages.extend_from_slice(&page.data);
                self.maybe_finish_headers(out)
            }
            State::Audio {
                serial,
                codec,
                sample_rate,
                granule,
                cutter,
                added,
            } => {
                if page.serial() != *serial {
                    self.ignore(page);
                    return Ok(());
                }
                let cut = cutter.cut(page, *granule);
                for page in cut.as_deref().unwrap_or(std::slice::from_ref(page)) {
                    let duration = match page.granule() {
                        Some(g) => {
                            // A backwards or implausibly large jump is a discontinuity: count no
                            // time for this page and continue from its granule.
                            let d = g
                                .checked_sub(*granule)
                                .and_then(|delta| {
                                    let packets = page.packets_ending();
                                    page_duration(delta, *sample_rate, *codec, packets)
                                })
                                .unwrap_or(Duration::ZERO);
                            *granule = g;
                            d
                        }
                        None => Duration::ZERO, // no packet ends on this page
                    };
                    let data = if *added == 0 {
                        page.data.clone()
                    } else {
                        let sequence = page.sequence().wrapping_add(*added);
                        rewrite(page, page.flags(), page.granule(), *serial, sequence).into()
                    };
                    out.push(OggEvent::Audio {
                        page: data,
                        duration,
                    });
                }
                if let Some(pages) = &cut {
                    *added = added.wrapping_add(pages.len() as u32 - 1);
                }
                self.ignored_run = 0;
                if page.is_eos() {
                    self.state = State::WaitBos;
                }
                Ok(())
            }
        }
    }

    fn maybe_finish_headers(&mut self, out: &mut Vec<OggEvent>) -> Result<(), OggError> {
        if matches!(
            self.state,
            State::Headers {
                remaining: Some(0),
                ..
            }
        ) {
            self.finish_headers(out)?;
        }
        Ok(())
    }

    fn finish_headers(&mut self, out: &mut Vec<OggEvent>) -> Result<(), OggError> {
        let State::Headers {
            serial,
            codec,
            sample_rate,
            pages,
            ..
        } = std::mem::replace(&mut self.state, State::WaitBos)
        else {
            return Ok(());
        };
        let pages = pages.freeze();
        let cutter = Cutter::new(codec, sample_rate, &header_packets(codec, &pages));
        out.push(OggEvent::Header {
            codec,
            sample_rate,
            pages,
        });
        self.state = State::Audio {
            serial,
            codec,
            sample_rate,
            granule: 0,
            cutter,
            added: 0,
        };
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::page::{FLAG_BOS, FLAG_CONTINUED, FLAG_EOS, build_page, lacing_for};

    pub(crate) fn opus_head() -> Vec<u8> {
        let mut h = b"OpusHead".to_vec();
        h.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]); // v1, 2ch, pre-skip 312, 48 kHz
        h
    }

    /// A small Ogg Opus stream: BOS (OpusHead), OpusTags, then `audio` pages of 20 ms
    /// (960 samples) each, serial `serial`, starting at page sequence 0.
    pub(crate) fn opus_stream(serial: u32, audio: u32, eos: bool) -> Vec<u8> {
        let mut s = build_page(
            FLAG_BOS,
            Some(0),
            serial,
            0,
            &lacing_for(opus_head().len()),
            &opus_head(),
        );
        let tags = b"OpusTags\x08\x00\x00\x00encoder!\x00\x00\x00\x00".to_vec();
        s.extend(build_page(
            0,
            Some(0),
            serial,
            1,
            &lacing_for(tags.len()),
            &tags,
        ));
        for i in 0..audio {
            let flags = if eos && i == audio - 1 { FLAG_EOS } else { 0 };
            let packet = vec![0xF8u8; 80];
            s.extend(build_page(
                flags,
                Some(u64::from(i + 1) * 960),
                serial,
                i + 2,
                &lacing_for(80),
                &packet,
            ));
        }
        s
    }

    fn run(input: &[u8]) -> (Vec<OggEvent>, OggSplitter) {
        let mut s = OggSplitter::new();
        let mut out = Vec::new();
        s.feed(input, &mut out).unwrap();
        (out, s)
    }

    #[test]
    fn opus_headers_then_audio_with_durations() {
        let (events, _) = run(&opus_stream(7, 3, false));
        let OggEvent::Header {
            codec,
            sample_rate,
            pages,
        } = &events[0]
        else {
            panic!("header first: {events:?}");
        };
        assert_eq!((*codec, *sample_rate), (OggCodec::Opus, 48_000));
        assert!(pages.starts_with(b"OggS"));
        assert_eq!(events.len(), 4);
        for e in &events[1..] {
            let OggEvent::Audio { duration, .. } = e else {
                panic!()
            };
            assert_eq!(*duration, Duration::from_millis(20));
        }
    }

    /// Found by fuzzing: a new chain made one packet of it and the tags, so listeners got no tags.
    #[test]
    fn an_identification_header_that_does_not_end_is_refused() {
        let mut head = opus_head();
        head.resize(255, 0);
        let first = |lacing: &[u8]| build_page(FLAG_BOS, Some(0), 7, 0, lacing, &head);
        let feed = |page: Vec<u8>| OggSplitter::new().feed(&page, &mut Vec::new());
        assert_eq!(feed(first(&[255])), Err(OggError::BadHeader));
        assert_eq!(feed(first(&[255, 0])), Ok(()));
    }

    /// A page of 167 Opus packets of 120 ms (20.04 s), as `ffmpeg -page_duration 20000000
    /// -frame_duration 120` sends, is audio, not a discontinuity.
    #[test]
    fn long_pages_full_of_packets_keep_their_duration() {
        // Packets of no frames, so that the pages aren't cut.
        let packet = [vec![0xFB, 0], vec![0; 38]].concat();
        let mut s = opus_stream(7, 0, false);
        let lacing = vec![40u8; 167];
        for i in 1..=3u64 {
            s.extend(build_page(
                0,
                Some(i * 167 * 5760),
                7,
                1 + i as u32,
                &lacing,
                &packet.repeat(167),
            ));
        }
        // The same jump with one packet can't be real.
        s.extend(build_page(0, Some(4 * 167 * 5760), 7, 5, &[40], &packet));
        let (events, _) = run(&s);
        let d: Vec<Duration> = events[1..]
            .iter()
            .map(|e| match e {
                OggEvent::Audio { duration, .. } => *duration,
                OggEvent::Header { .. } => panic!("audio expected"),
            })
            .collect();
        let long = Duration::from_millis(20_040);
        assert_eq!(d, [long, long, long, Duration::ZERO]);
    }

    #[test]
    fn vorbis_headers_may_span_pages() {
        let mut ident = b"\x01vorbis".to_vec();
        ident.extend_from_slice(&[0, 0, 0, 0, 2]);
        ident.extend_from_slice(&44_100u32.to_le_bytes());
        ident.extend_from_slice(&[0; 13]);
        let comment = vec![3u8; 300];
        let setup = vec![5u8; 700];
        let mut s = build_page(FLAG_BOS, Some(0), 9, 0, &lacing_for(ident.len()), &ident);
        // comment + start of setup on page 1, rest of setup on page 2
        let mut lacing = lacing_for(comment.len());
        lacing.extend([255, 255]);
        s.extend(build_page(
            0,
            Some(0),
            9,
            1,
            &lacing,
            &[&comment[..], &setup[..510]].concat(),
        ));
        s.extend(build_page(
            FLAG_CONTINUED,
            Some(0),
            9,
            2,
            &lacing_for(190),
            &setup[510..],
        ));
        s.extend(build_page(
            0,
            Some(44_100),
            9,
            3,
            &lacing_for(50),
            &[1u8; 50],
        ));
        let (events, _) = run(&s);
        let OggEvent::Header {
            codec,
            sample_rate,
            pages,
        } = &events[0]
        else {
            panic!()
        };
        assert_eq!((*codec, *sample_rate), (OggCodec::Vorbis, 44_100));
        assert_eq!(
            pages.len(),
            s.len() - (27 + 1 + 50),
            "three header pages captured"
        );
        let OggEvent::Audio { duration, .. } = &events[1] else {
            panic!()
        };
        assert_eq!(*duration, Duration::from_secs(1));
    }

    #[test]
    fn flac_in_ogg_counts_header_packets() {
        let mut first = b"\x7FFLAC\x01\x00\x00\x01fLaC".to_vec(); // 1 more header packet
        first.extend_from_slice(&[0, 0, 0, 34]); // STREAMINFO block header
        let mut si = [0u8; 34];
        // sample rate 48000 = 0xBB80 in 20 bits at STREAMINFO bytes 10..13
        si[10] = 0x0B;
        si[11] = 0xB8;
        si[12] = 0x00;
        first.extend_from_slice(&si);
        let comment = b"\x84\x00\x00\x08vendor!!".to_vec();
        let mut s = build_page(FLAG_BOS, Some(0), 3, 0, &lacing_for(first.len()), &first);
        s.extend(build_page(
            0,
            Some(0),
            3,
            1,
            &lacing_for(comment.len()),
            &comment,
        ));
        s.extend(build_page(
            0,
            Some(4096),
            3,
            2,
            &lacing_for(40),
            &[&[0xFF, 0xF8][..], &[0u8; 38]].concat(),
        ));
        let (events, _) = run(&s);
        let OggEvent::Header {
            codec, sample_rate, ..
        } = &events[0]
        else {
            panic!()
        };
        assert_eq!((*codec, *sample_rate), (OggCodec::Flac, 48_000));
        let OggEvent::Audio { duration, .. } = &events[1] else {
            panic!()
        };
        assert_eq!(*duration, Duration::from_nanos(85_333_333));
    }

    #[test]
    fn a_new_chain_brings_new_headers() {
        let mut input = opus_stream(1, 2, true);
        input.extend(opus_stream(2, 2, false));
        let (events, _) = run(&input);
        let headers: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, OggEvent::Header { .. }))
            .collect();
        assert_eq!(headers.len(), 2);
        assert_eq!(events.len(), 6);
        assert!(matches!(events[3], OggEvent::Header { .. }), "{events:?}");
    }

    #[test]
    fn joining_mid_stream_waits_for_a_bos() {
        let full = opus_stream(1, 5, false);
        // Cut off the first two (header) pages.
        let skip = 27 + 1 + opus_head().len() + 27 + 1 + 24;
        let (events, s) = run(&full[skip..]);
        assert!(events.is_empty());
        assert_eq!(s.other_serial_pages(), 5);
    }

    #[test]
    fn other_logical_streams_are_dropped() {
        let mut input = opus_stream(1, 1, false);
        input.extend(build_page(0, Some(10), 99, 0, &lacing_for(10), &[0u8; 10]));
        input.extend(build_page(
            0,
            Some(1920),
            1,
            3,
            &lacing_for(80),
            &[0xF8; 80],
        ));
        let (events, s) = run(&input);
        assert_eq!(events.len(), 3);
        assert_eq!(s.other_serial_pages(), 1);
    }

    #[test]
    fn hostile_granules_never_overflow_or_claim_hours() {
        let mut input = opus_stream(5, 1, false);
        // A jump to near u64::MAX, then back down, then a normal step.
        input.extend(build_page(
            0,
            Some(u64::MAX - 1),
            5,
            3,
            &lacing_for(80),
            &[0xF8; 80],
        ));
        input.extend(build_page(
            0,
            Some(1920),
            5,
            4,
            &lacing_for(80),
            &[0xF8; 80],
        ));
        input.extend(build_page(
            0,
            Some(2880),
            5,
            5,
            &lacing_for(80),
            &[0xF8; 80],
        ));
        let (events, _) = run(&input);
        let durations: Vec<Duration> = events
            .iter()
            .filter_map(|e| match e {
                OggEvent::Audio { duration, .. } => Some(*duration),
                _ => None,
            })
            .collect();
        assert_eq!(
            durations,
            [
                Duration::from_millis(20), // first audio page
                Duration::ZERO,            // huge jump: discontinuity
                Duration::ZERO,            // backwards: discontinuity
                Duration::from_millis(20), // normal again from the new baseline
            ]
        );
        let one = |delta, rate| page_duration(delta, rate, OggCodec::Opus, 1);
        assert_eq!(one(u64::MAX, 1), None);
        assert_eq!(one(48_000 * 10, 48_000), Some(Duration::from_secs(10)));
        assert_eq!(one(48_000 * 10 + 1, 48_000), None);
        let full = |secs: u64| page_duration(48_000 * secs, 48_000, OggCodec::Opus, 255);
        assert_eq!(full(30), Some(Duration::from_secs(30)));
        assert_eq!(full(32), None, "longer than any page");
        assert_eq!(
            page_duration(u64::MAX, u32::MAX, OggCodec::Flac, usize::MAX),
            None
        );
    }

    #[test]
    fn rejects_unknown_codecs() {
        let p = build_page(FLAG_BOS, Some(0), 1, 0, &lacing_for(7), b"\x80theora");
        let mut s = OggSplitter::new();
        assert_eq!(s.feed(&p, &mut Vec::new()), Err(OggError::UnsupportedCodec));
    }
}
