//! Which codec a source sends, from its first bytes.

use bytes::Bytes;
use cmx_codec::Codec;
use cmx_codec::detect::{Detection, Detector, MAX_SCAN};

/// The codec, everything that goes on to its splitter, and the tags before it.
fn detect<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> (Option<Codec>, Vec<u8>, Vec<Bytes>) {
    let mut detector = Detector::new();
    let mut pieces = pieces.into_iter();
    while let Some(piece) = pieces.next() {
        let (codec, replay) = match detector.feed(piece) {
            Detection::NeedMore => continue,
            Detection::Found { codec, replay } => (Some(codec), replay),
            Detection::Unknown { replay } => (None, replay),
        };
        let mut stream = replay.to_vec();
        for piece in pieces {
            stream.extend_from_slice(piece);
        }
        return (codec, stream, detector.take_tags());
    }
    (None, Vec::new(), detector.take_tags())
}

pub fn run(data: &[u8]) {
    let whole = detect([data]);
    assert!(data.ends_with(&whole.1), "the stream was changed");
    // Beyond that, one large read may show what comes too late in small ones.
    if data.len() < MAX_SCAN {
        assert_eq!(whole, detect(crate::pieces(data)));
    }
}
