//! Metadata blocks: whatever the title is, a player finds the audio and the title again.

use bytes::Bytes;
use cmx_icy::interleave::IcyCursor;
use cmx_icy::metadata::{Charset, encode_block, encode_block_as};
use cmx_meta::Metadata;

/// Reads a block at the start of `b`: its text without the padding, and its length.
fn read(b: &[u8]) -> (&[u8], usize) {
    let len = 1 + usize::from(b[0]) * 16;
    let text = &b[1..len];
    let end = text.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
    (&text[..end], len)
}

fn check_block(block: &[u8], utf8: bool) {
    let (text, len) = read(block);
    assert_eq!(len, block.len());
    assert!(!text.contains(&0));
    let rest = text.strip_prefix(b"StreamTitle='").expect("a title");
    // A player takes the first `';` as the end of the title: only a URL or nothing is after it.
    let end = rest.windows(2).position(|w| w == b"';").expect("its end");
    let after = &rest[end + 2..];
    assert!(after.is_empty() || (after.starts_with(b"StreamUrl='") && after.ends_with(b"';")));
    assert!(!utf8 || std::str::from_utf8(text).is_ok());
}

pub fn run(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.splitn(3, '\n');
    let mut meta = Metadata::from_song(lines.next().unwrap_or_default());
    crate::check_metadata(&meta);
    meta.artwork_url = lines.next().map(cmx_meta::sanitize);
    let block = encode_block(&meta);
    check_block(&block, true);
    check_block(&encode_block_as(&meta, Charset::Latin1), false);

    let mut numbers = crate::Numbers::of(data);
    let metaint = 1 + numbers.below(300);
    let mut cursor = IcyCursor::new(metaint);
    let mut out = Vec::new();
    for (seq, chunk) in crate::pieces(data).into_iter().enumerate() {
        let chunk = Bytes::copy_from_slice(chunk);
        match numbers.below(4) {
            0 => cursor.switch_stream(),
            1 if cursor.pass(chunk.len()) => {
                out.push(chunk);
                continue;
            }
            _ => {}
        }
        let current = (numbers.below(3) > 0).then_some((seq as u64 / 2, &block));
        cursor.push(&chunk, current, &mut out);
    }
    let sent = out.concat();
    let (mut audio, mut rest) = (Vec::new(), sent.as_slice());
    while rest.len() >= metaint {
        audio.extend_from_slice(&rest[..metaint]);
        rest = &rest[metaint..];
        // The block is sent together with the byte before it.
        rest = &rest[read(rest).1..];
    }
    audio.extend_from_slice(rest);
    assert_eq!(audio, data);
}
