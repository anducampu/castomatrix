//! Native FLAC. Frames count only with two correct checksums, which a fuzzer practically never
//! finds, so they are mostly put right first.

use cmx_codec::flac::{
    FlacError, FlacEvent, FlacSplitter, MAX_FRAME, MAX_HEADER, crc8, crc16, vorbis_comment,
};

struct Found {
    events: Vec<FlacEvent>,
    end: Result<(), FlacError>,
    junk: u64,
    /// Gave up on the stream: when, depends on how it arrived.
    lost: bool,
}

fn split<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Found {
    let mut splitter = FlacSplitter::new();
    let mut events = Vec::new();
    let mut end = Ok(());
    for piece in pieces {
        end = splitter.feed(piece, &mut events);
        if end.is_err() {
            break;
        }
        assert!(splitter.buffered() <= MAX_HEADER.max(MAX_FRAME) + piece.len());
    }
    if end.is_ok() {
        splitter.finish(&mut events);
    }
    Found {
        events,
        end,
        junk: splitter.junk(),
        lost: splitter.junk_run() == u64::MAX,
    }
}

/// Length of what looks like a frame header at the start of `b`, without its checksum.
fn header_len(b: &[u8]) -> Option<usize> {
    if b.len() < 5 || b[0] != 0xFF || b[1] & 0xFE != 0xF8 {
        return None;
    }
    let number = match b[4].leading_ones() {
        0 => 1,
        n @ 2..=7 => n as usize,
        _ => return None,
    };
    let block_size = match b[2] >> 4 {
        6 => 1,
        7 => 2,
        _ => 0,
    };
    let rate = match b[2] & 0x0F {
        12 => 1,
        13 | 14 => 2,
        _ => 0,
    };
    Some(4 + number + block_size + rate).filter(|&n| n < b.len())
}

fn fix_checksums(data: &mut [u8]) {
    let mut frame = None;
    let mut at = 0;
    while at < data.len() {
        let Some(len) = header_len(&data[at..]) else {
            at += 1;
            continue;
        };
        if let Some(start) = frame.filter(|&s| at >= s + 2) {
            let crc = crc16(0, &data[start..at - 2]);
            data[at - 2..at].copy_from_slice(&crc.to_be_bytes());
        }
        data[at + len] = crc8(&data[at..at + len]);
        frame = Some(at);
        at += len + 1;
    }
}

pub fn run(data: &[u8]) {
    let mut data = data.to_vec();
    if crate::Numbers::of(&data).below(4) > 0 {
        fix_checksums(&mut data);
    }
    let whole = split([data.as_slice()]);
    let mut total = whole.junk as usize;
    for (i, event) in whole.events.iter().enumerate() {
        total += match event {
            FlacEvent::Header { bytes, sample_rate } => {
                assert_eq!(i, 0, "one header, before everything else");
                assert!(*sample_rate > 0 && bytes.len() <= MAX_HEADER);
                vorbis_comment(bytes).map(cmx_meta::inband::from_vorbis_comment);
                bytes.len()
            }
            FlacEvent::Tags(bytes) => {
                vorbis_comment(bytes).map(cmx_meta::inband::from_vorbis_comment);
                bytes.len()
            }
            FlacEvent::Audio(frame) => {
                assert!(frame.data.len() <= MAX_FRAME);
                assert_eq!(crc16(0, &frame.data), 0, "a frame with a wrong checksum");
                frame.data.len()
            }
        };
    }
    assert!(total <= data.len());

    let cut = split(crate::pieces(&data));
    if !whole.lost && !cut.lost {
        assert_eq!(whole.events, cut.events);
        assert_eq!(whole.end, cut.end);
        assert_eq!(whole.junk, cut.junk);
    }
}
