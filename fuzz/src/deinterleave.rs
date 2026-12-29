//! A stream with ICY metadata blocks, from a server a relay pulls from.

use bytes::Bytes;
use cmx_icy::deinterleave::{Deinterleaver, Part};
use cmx_icy::metadata::{MAX_PAYLOAD, encode_block, parse_block};
use cmx_meta::Metadata;

/// The audio, and every block with the number of audio bytes before it.
fn split<'a>(
    metaint: usize,
    pieces: impl IntoIterator<Item = &'a [u8]>,
) -> (Vec<u8>, Vec<(usize, Bytes)>) {
    let mut d = Deinterleaver::new(metaint);
    let (mut audio, mut blocks, mut parts) = (Vec::new(), Vec::new(), Vec::new());
    for piece in pieces {
        d.feed(Bytes::copy_from_slice(piece), &mut parts);
        for part in parts.drain(..) {
            match part {
                Part::Audio(a) => {
                    assert!(!a.is_empty() && a.len() <= metaint);
                    audio.extend_from_slice(&a);
                }
                Part::Block(b) => {
                    assert!(audio.len().is_multiple_of(metaint));
                    assert!(!b.is_empty() && b.len() <= MAX_PAYLOAD && b.len().is_multiple_of(16));
                    blocks.push((audio.len(), b));
                }
            }
        }
    }
    (audio, blocks)
}

fn check_block(text: &[u8]) {
    let b = parse_block(text);
    for text in [&b.title, &b.url].into_iter().flatten() {
        crate::check_text(text);
    }
    assert_ne!(b.url.as_deref(), Some(""));
}

pub fn run(data: &[u8]) {
    // Small, so that a short input has many blocks.
    let metaint = 1 + crate::Numbers::of(data).below(40);
    let whole = split(metaint, [data]);
    assert_eq!(whole, split(metaint, crate::pieces(data)));
    for (_, b) in &whole.1 {
        check_block(b);
    }
    check_block(data);

    // Our own blocks say what they said.
    let meta = Metadata::from_song(&String::from_utf8_lossy(data));
    let title = meta.display_title();
    if !title.contains("&#") {
        let read = parse_block(&encode_block(&meta)[1..]);
        assert_eq!(read.title, Some(title.replace("';", "\u{2019};")));
        assert_eq!(read.url, None);
    }
}
