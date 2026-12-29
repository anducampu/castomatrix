//! A chunked request body.

use bytes::BytesMut;
use cmx_icy::chunked::{ChunkedDecoder, Progress};

/// The payload, and how it ended: how much was used if complete, or the error.
fn decode<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> (BytesMut, String) {
    let mut decoder = ChunkedDecoder::new();
    let mut out = BytesMut::new();
    let mut before = 0;
    for piece in pieces {
        match decoder.decode(piece, &mut out) {
            Ok(Progress::NeedMore) => before += piece.len(),
            Ok(Progress::Done { used }) => {
                assert!(used <= piece.len());
                return (out, format!("done after {}", before + used));
            }
            Err(e) => return (out, format!("{e:?}")),
        }
    }
    (out, "open".to_owned())
}

pub fn run(data: &[u8]) {
    let whole = decode([data]);
    assert!(whole.0.len() <= data.len());
    assert_eq!(whole, decode(crate::pieces(data)));
}
