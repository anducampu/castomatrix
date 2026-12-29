//! What MP3 and ADTS have in common: frames found by their sync word.

use bytes::Bytes;
use cmx_codec::sync::{Dropped, Frame, MAX_TAG_CAPTURE, SyncFormat, SyncSplitter};

/// More than the longest frame (ADTS: 8191 bytes) and the header after it.
const MOST_BUFFERED: usize = 8 * 1024 + 16;

type Found<H> = (Vec<Frame<H>>, Vec<Bytes>, Dropped, u64, usize);

fn split<'a, F: SyncFormat>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Found<F::Header> {
    let mut splitter = SyncSplitter::<F>::new();
    let mut frames = Vec::new();
    for piece in pieces {
        splitter.feed(piece, &mut frames);
        assert!(splitter.buffered() <= MOST_BUFFERED, "holds too much");
    }
    (
        frames,
        splitter.take_tags(),
        splitter.dropped(),
        splitter.junk_run(),
        splitter.buffered(),
    )
}

pub fn check<F: SyncFormat>(data: &[u8])
where
    F::Header: PartialEq + std::fmt::Debug,
{
    let whole = split::<F>([data]);
    let (frames, tags, dropped, _, buffered) = &whole;
    let audio: usize = frames.iter().map(|f| f.data.len()).sum();
    assert!(audio + dropped.junk as usize + buffered <= data.len());
    for f in frames {
        // It is what its header says, also for the next one to read it.
        let h = F::parse(&f.data).expect("a frame");
        assert_eq!(h, f.header);
        assert_eq!(F::frame_len(&h), f.data.len());
        assert!(f.duration.as_secs() < 1);
    }
    for tag in tags {
        assert!(tag.len() <= MAX_TAG_CAPTURE);
    }
    assert_eq!(whole, split::<F>(crate::pieces(data)));
}
