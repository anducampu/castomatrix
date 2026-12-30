//! Ogg pages, the codec headers in them, and the chains we make of them for new titles. Pages count
//! only with a correct checksum, which a fuzzer never finds, so they are mostly put right first.

use cmx_ogg::page::{HEADER_LEN, MAX_PAGE, PageDropped, PageSplitter, crc32};
use cmx_ogg::{OggError, OggEvent, OggSplitter, Rechainer, closing_page, header_comments};

struct Found {
    events: Vec<OggEvent>,
    end: Result<(), OggError>,
    dropped: PageDropped,
    /// Valid pages that belong to nothing.
    ignored: u64,
    /// Gave up on the stream: when, depends on how it arrived.
    lost: bool,
}

fn split<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Found {
    let mut splitter = OggSplitter::new();
    let mut events = Vec::new();
    let mut end = Ok(());
    for piece in pieces {
        end = splitter.feed(piece, &mut events);
        if end.is_err() {
            break;
        }
    }
    Found {
        events,
        end,
        dropped: splitter.dropped(),
        ignored: splitter.other_serial_pages(),
        lost: splitter.junk_run() == u64::MAX,
    }
}

fn fix_checksums(data: &mut [u8]) {
    let mut at = 0;
    while let Some(p) = data[at..].windows(4).position(|w| w == b"OggS") {
        at += p;
        let page = &data[at..];
        let len = page.get(26).and_then(|&n| {
            let lacing = page.get(HEADER_LEN..HEADER_LEN + usize::from(n))?;
            let body: usize = lacing.iter().map(|&l| usize::from(l)).sum();
            Some(HEADER_LEN + lacing.len() + body).filter(|&n| n <= page.len())
        });
        let Some(len) = len else {
            at += 4;
            continue;
        };
        let page = &mut data[at..at + len];
        page[4] = 0;
        page[22..26].fill(0);
        let crc = crc32(0, page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        at += len;
    }
}

fn bytes(events: &[OggEvent]) -> Vec<u8> {
    let parts: Vec<&[u8]> = events
        .iter()
        .map(|e| match e {
            OggEvent::Header { pages, .. } => pages.as_ref(),
            OggEvent::Audio { page, .. } => page.as_ref(),
        })
        .collect();
    parts.concat()
}

fn audio_pages(events: &[OggEvent]) -> usize {
    let audio = |e: &&OggEvent| matches!(e, OggEvent::Audio { .. });
    events.iter().filter(audio).count()
}

/// What we send is a clean stream: read again, all of it is used.
fn check_output(events: &[OggEvent]) -> Found {
    let sent = bytes(events);
    let mut pages = Vec::new();
    PageSplitter::new().feed(&sent, &mut pages);
    assert_eq!(
        pages.iter().map(|p| p.data.len()).sum::<usize>(),
        sent.len()
    );
    let again = split([sent.as_slice()]);
    assert_eq!(again.end, Ok(()));
    assert_eq!(again.ignored, 0, "pages without a header");
    // New chains count time anew, so a long page that didn't add up before may now, and be cut.
    assert!(audio_pages(&again.events) >= audio_pages(events));
    again
}

pub fn run(data: &[u8]) {
    let mut data = data.to_vec();
    let mut numbers = crate::Numbers::of(&data);
    if numbers.below(8) > 0 {
        fix_checksums(&mut data);
    }

    let mut pages = PageSplitter::new();
    let mut out = Vec::new();
    for piece in crate::pieces(&data) {
        pages.feed(piece, &mut out);
        assert!(pages.buffered() <= MAX_PAGE + piece.len());
    }
    for page in &out {
        let pieces = page.pieces();
        assert!(pieces.iter().filter(|(_, ends)| *ends).count() == page.packets_ending());
    }

    let whole = split([data.as_slice()]);
    let cut = split(crate::pieces(&data));
    if !whole.lost && !cut.lost {
        assert_eq!(whole.events, cut.events);
        assert_eq!(whole.end, cut.end);
        if whole.end.is_ok() {
            assert_eq!(whole.dropped, cut.dropped);
            assert_eq!(whole.ignored, cut.ignored);
        }
    }
    assert_eq!(check_output(&whole.events).events, whole.events);

    let mut chains = Rechainer::new();
    let mut sent = Vec::new();
    for event in &whole.events {
        if let OggEvent::Header { codec, pages, .. } = event
            && let Some(comments) = header_comments(*codec, pages)
        {
            cmx_meta::inband::from_vorbis_comment(&comments);
        }
        if numbers.below(3) == 0 {
            let title = "x".repeat(numbers.below(400));
            chains.retitle(vec![("TITLE".to_owned(), title)]);
        }
        if numbers.below(4) == 0 {
            chains.renew();
        }
        chains.process(event.clone(), &mut sent);
    }
    assert_eq!(audio_pages(&sent), audio_pages(&whole.events));
    check_output(&sent);

    // Whatever was sent last, the page that ends it is a good one, and ends it.
    if let Some(event) = sent.last() {
        let (last, audio) = match event {
            OggEvent::Header { pages, .. } => (pages, false),
            OggEvent::Audio { page, .. } => (page, true),
        };
        if let Some(end) = closing_page(last, audio) {
            assert_eq!(closing_page(&end, audio), None);
            sent.push(OggEvent::Audio {
                page: end,
                duration: std::time::Duration::ZERO,
            });
            let mut pages = Vec::new();
            PageSplitter::new().feed(&bytes(&sent), &mut pages);
            assert!(pages.last().is_some_and(|p| p.is_eos()));
        }
    }
    closing_page(&bytes::Bytes::from(data), true);
}
