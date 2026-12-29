//! Taking ICY metadata blocks out of a stream a relay pulls: the reverse of
//! [`crate::interleave`]. What a block says is read by [`crate::metadata::parse_block`].

use bytes::{Bytes, BytesMut};

/// A part of the stream, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Audio, as the source sent it.
    Audio(Bytes),
    /// The text of a metadata block with its padding. It applies to the audio after it. Blocks
    /// of length 0 ("no change") are left out.
    Block(Bytes),
}

/// Splits a stream with a metadata block after every `metaint` audio bytes.
#[derive(Debug)]
pub struct Deinterleaver {
    metaint: usize,
    state: State,
}

#[derive(Debug)]
enum State {
    /// This many audio bytes until the next block.
    Audio(usize),
    /// The block's length byte comes next.
    Length,
    /// Inside a block of `len` bytes, at most [`crate::metadata::MAX_PAYLOAD`].
    Block { len: usize, got: BytesMut },
}

impl Deinterleaver {
    /// For a stream announced with `icy-metaint: <metaint>` (must be > 0).
    pub fn new(metaint: usize) -> Self {
        let metaint = metaint.max(1);
        Self {
            metaint,
            state: State::Audio(metaint),
        }
    }

    /// Splits the next bytes of the stream, however the network cut them. Audio is not copied.
    pub fn feed(&mut self, mut input: Bytes, out: &mut Vec<Part>) {
        while !input.is_empty() {
            match &mut self.state {
                State::Audio(left) => {
                    let audio = input.split_to(input.len().min(*left));
                    *left -= audio.len();
                    if *left == 0 {
                        self.state = State::Length;
                    }
                    out.push(Part::Audio(audio));
                }
                State::Length => {
                    let len = usize::from(input.split_to(1)[0]) * 16;
                    self.state = if len == 0 {
                        State::Audio(self.metaint)
                    } else {
                        State::Block {
                            len,
                            got: BytesMut::new(),
                        }
                    };
                }
                State::Block { len, got } => {
                    let take = input.len().min(*len - got.len());
                    got.extend_from_slice(&input.split_to(take));
                    if got.len() == *len {
                        out.push(Part::Block(got.split().freeze()));
                        self.state = State::Audio(self.metaint);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interleave::IcyCursor;
    use crate::metadata::encode_block;
    use cmx_meta::Metadata;

    /// Audio, and each block with the number of audio bytes before it.
    fn read(stream: &[u8], metaint: usize, piece: usize) -> (Vec<u8>, Vec<(usize, Bytes)>) {
        let mut d = Deinterleaver::new(metaint);
        let (mut audio, mut blocks, mut parts) = (Vec::new(), Vec::new(), Vec::new());
        for p in stream.chunks(piece) {
            d.feed(Bytes::copy_from_slice(p), &mut parts);
        }
        for part in parts {
            match part {
                Part::Audio(a) => {
                    assert!(!a.is_empty());
                    audio.extend_from_slice(&a);
                }
                Part::Block(b) => blocks.push((audio.len(), b)),
            }
        }
        (audio, blocks)
    }

    #[test]
    fn undoes_the_interleaver_however_the_stream_is_cut() {
        let audio: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let titles = ["A - One", &"long ".repeat(90)];
        let blocks = titles.map(|t| encode_block(&Metadata::from_song(t)));
        for metaint in [1, 7, 100, 333, 1000, 5000] {
            let (mut c, mut sent) = (IcyCursor::new(metaint), Vec::new());
            for (i, half) in audio.chunks(500).enumerate() {
                let chunk = Bytes::copy_from_slice(half);
                c.push(&chunk, Some((i as u64, &blocks[i])), &mut sent);
            }
            let sent = sent.concat();
            let whole = read(&sent, metaint, sent.len());
            assert_eq!(whole.0, audio, "metaint {metaint}");
            if metaint <= 333 {
                let text: Vec<&[u8]> = whole.1.iter().map(|(_, b)| &b[..]).collect();
                assert_eq!(text, [&blocks[0][1..], &blocks[1][1..]]);
                assert_eq!(whole.1[0].0, metaint);
            }
            for piece in [1, 2, 13, 16, 17, 999] {
                assert_eq!(read(&sent, metaint, piece), whole, "{metaint} in {piece}");
            }
        }
    }

    #[test]
    fn the_observed_stream() {
        let sent = include_bytes!(
            "../../../tests/fixtures/observed/icecast-2.4.4/icy-mp3-first-block.bin"
        );
        let (audio, blocks) = read(sent, 16_000, 1448);
        assert_eq!(audio.len(), 32_000);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].0, 16_000);
        assert!(blocks[0].1.starts_with(b"StreamTitle='"));
    }

    #[test]
    fn audio_is_never_copied() {
        let input = Bytes::from(vec![0u8; 50]);
        let mut out = Vec::new();
        Deinterleaver::new(20).feed(input.clone(), &mut out);
        let starts: Vec<_> = out
            .iter()
            .map(|p| match p {
                Part::Audio(a) => a.as_ptr(),
                Part::Block(_) => panic!("length 0 blocks are left out"),
            })
            .collect();
        assert_eq!(
            starts,
            [input.as_ptr(), input[21..].as_ptr(), input[42..].as_ptr()]
        );
    }
}
