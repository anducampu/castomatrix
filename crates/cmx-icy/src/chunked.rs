//! Streaming decoder for `Transfer-Encoding: chunked` request bodies (RFC 9112 §7.1), used
//! by `PUT` sources (observed: Icecast 2.4.4 accepts chunked `PUT` bodies).
//!
//! Sans-I/O and incremental: feed whatever bytes arrived, get the payload out. Chunk
//! extensions and trailers are accepted and ignored. Lines are length-limited so a client
//! can't make the decoder buffer without bound. Bare `LF` line endings are tolerated, as many
//! embedded clients send them.

use bytes::BytesMut;
use thiserror::Error;

/// Longest chunk-size line (size, extensions) or trailer line.
pub const MAX_LINE: usize = 256;
/// Most trailer bytes accepted after the last chunk.
pub const MAX_TRAILERS: usize = 8 * 1024;

/// Why a chunked body is malformed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ChunkedError {
    #[error("invalid chunk size")]
    BadSize,
    #[error("chunk-size or trailer line longer than {MAX_LINE} bytes")]
    LineTooLong,
    #[error("missing CRLF after chunk data")]
    MissingCrlf,
    #[error("trailers longer than {MAX_TRAILERS} bytes")]
    TrailersTooLong,
}

/// Result of one [`ChunkedDecoder::decode`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// All input was used; the body continues.
    NeedMore,
    /// The final chunk and trailers ended after `used` bytes of this input.
    Done { used: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Reading a chunk-size line; `len` bytes of it so far.
    Size {
        value: u64,
        digits: usize,
        len: usize,
        in_ext: bool,
    },
    /// Inside chunk data.
    Data {
        remaining: u64,
    },
    /// After chunk data: expecting CR (optional) then LF.
    DataEnd {
        saw_cr: bool,
    },
    /// After the last chunk: reading trailer lines until an empty one.
    Trailer {
        line_len: usize,
        total: usize,
    },
    Done,
}

/// Incremental chunked-body decoder.
#[derive(Debug, Clone)]
pub struct ChunkedDecoder {
    state: State,
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedDecoder {
    /// A decoder at the start of a body.
    pub fn new() -> Self {
        Self {
            state: State::Size {
                value: 0,
                digits: 0,
                len: 0,
                in_ext: false,
            },
        }
    }

    /// True once the final chunk and trailers have been read.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Decodes `input`, appending payload bytes to `out`.
    pub fn decode(&mut self, input: &[u8], out: &mut BytesMut) -> Result<Progress, ChunkedError> {
        let mut i = 0;
        while i < input.len() {
            match &mut self.state {
                State::Done => return Ok(Progress::Done { used: i }),
                State::Data { remaining } => {
                    let avail = input.len() - i;
                    let take = usize::try_from(*remaining).map_or(avail, |r| r.min(avail));
                    out.extend_from_slice(&input[i..i + take]);
                    i += take;
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.state = State::DataEnd { saw_cr: false };
                    }
                }
                State::DataEnd { saw_cr } => {
                    match (input[i], *saw_cr) {
                        (b'\r', false) => *saw_cr = true,
                        (b'\n', _) => self.state = Self::new().state,
                        _ => return Err(ChunkedError::MissingCrlf),
                    }
                    i += 1;
                }
                State::Size {
                    value,
                    digits,
                    len,
                    in_ext,
                } => {
                    let b = input[i];
                    i += 1;
                    *len += 1;
                    if *len > MAX_LINE {
                        return Err(ChunkedError::LineTooLong);
                    }
                    match b {
                        b'\n' => {
                            if *digits == 0 {
                                return Err(ChunkedError::BadSize);
                            }
                            self.state = if *value == 0 {
                                State::Trailer {
                                    line_len: 0,
                                    total: 0,
                                }
                            } else {
                                State::Data { remaining: *value }
                            };
                        }
                        b'\r' => {}
                        _ if *in_ext => {}
                        b';' if *digits > 0 => *in_ext = true,
                        b' ' | b'\t' if *digits > 0 => *in_ext = true,
                        _ => {
                            let d = (b as char).to_digit(16).ok_or(ChunkedError::BadSize)?;
                            *value = value
                                .checked_mul(16)
                                .and_then(|v| v.checked_add(u64::from(d)))
                                .ok_or(ChunkedError::BadSize)?;
                            *digits += 1;
                        }
                    }
                }
                State::Trailer { line_len, total } => {
                    let b = input[i];
                    i += 1;
                    *total += 1;
                    if *total > MAX_TRAILERS {
                        return Err(ChunkedError::TrailersTooLong);
                    }
                    match b {
                        b'\n' if *line_len == 0 => {
                            self.state = State::Done;
                            return Ok(Progress::Done { used: i });
                        }
                        b'\n' => *line_len = 0,
                        b'\r' => {}
                        _ => {
                            *line_len += 1;
                            if *line_len > MAX_LINE {
                                return Err(ChunkedError::LineTooLong);
                            }
                        }
                    }
                }
            }
        }
        Ok(if self.state == State::Done {
            Progress::Done { used: i }
        } else {
            Progress::NeedMore
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(input: &[u8]) -> Result<(Vec<u8>, Progress), ChunkedError> {
        let mut d = ChunkedDecoder::new();
        let mut out = BytesMut::new();
        let p = d.decode(input, &mut out)?;
        Ok((out.to_vec(), p))
    }

    #[test]
    fn decodes_a_complete_body() {
        let body = b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\nNEXT";
        let (out, p) = decode_all(body).unwrap();
        assert_eq!(out, b"Wikipedia in\r\n\r\nchunks.");
        assert_eq!(
            p,
            Progress::Done {
                used: body.len() - 4
            }
        );
    }

    #[test]
    fn byte_by_byte_gives_the_same_result() {
        let body = b"4\r\nWiki\r\n5;name=value\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let mut d = ChunkedDecoder::new();
        let mut out = BytesMut::new();
        for (i, b) in body.iter().enumerate() {
            let p = d.decode(std::slice::from_ref(b), &mut out).unwrap();
            let last = i == body.len() - 1;
            assert_eq!(p == (Progress::Done { used: 1 }), last, "at {i}");
        }
        assert_eq!(&out[..], b"Wikipedia");
        assert!(d.is_done());
    }

    #[test]
    fn accepts_bare_lf_and_uppercase_hex() {
        let (out, p) = decode_all(b"A\nabcdefghij\n0\n\n").unwrap();
        assert_eq!(out, b"abcdefghij");
        assert!(matches!(p, Progress::Done { .. }));
    }

    #[test]
    fn large_chunk_split_across_reads() {
        let mut d = ChunkedDecoder::new();
        let mut out = BytesMut::new();
        assert_eq!(d.decode(b"1000\r\n", &mut out), Ok(Progress::NeedMore));
        for _ in 0..16 {
            assert_eq!(d.decode(&[7u8; 256], &mut out), Ok(Progress::NeedMore));
        }
        assert_eq!(out.len(), 4096);
        assert_eq!(
            d.decode(b"\r\n0\r\n\r\n", &mut out),
            Ok(Progress::Done { used: 7 })
        );
    }

    #[test]
    fn rejects_malformed_bodies() {
        for (body, err) in [
            (&b"g\r\n"[..], ChunkedError::BadSize),
            (b"\r\n", ChunkedError::BadSize),
            (b";ext\r\n", ChunkedError::BadSize),
            (b"-1\r\n", ChunkedError::BadSize),
            (b"1ffffffffffffffff\r\n", ChunkedError::BadSize),
            (b"3\r\nabcX", ChunkedError::MissingCrlf),
            (b"3\r\nabc\rX", ChunkedError::MissingCrlf),
        ] {
            assert_eq!(
                decode_all(body).unwrap_err(),
                err,
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
        // Leading zeros don't overflow the size, so only the line limit can stop them.
        let long = [b'0'; MAX_LINE + 1];
        assert_eq!(decode_all(&long).unwrap_err(), ChunkedError::LineTooLong);
        let mut ext = b"1;".to_vec();
        ext.extend(std::iter::repeat_n(b'x', MAX_LINE));
        assert_eq!(decode_all(&ext).unwrap_err(), ChunkedError::LineTooLong);
        let mut trailers = b"0\r\n".to_vec();
        for _ in 0..100 {
            trailers.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        assert_eq!(
            decode_all(&trailers).unwrap_err(),
            ChunkedError::TrailersTooLong
        );
    }

    #[test]
    fn random_input_never_panics() {
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet = b"0123456789abcdefABCDEF;\r\n xyz";
        for _ in 0..5_000 {
            let mut d = ChunkedDecoder::new();
            let mut out = BytesMut::new();
            for _ in 0..(next() % 8) {
                let len = usize::try_from(next() % 64).unwrap();
                let piece: Vec<u8> = (0..len)
                    .map(|_| alphabet[usize::try_from(next() % alphabet.len() as u64).unwrap()])
                    .collect();
                match d.decode(&piece, &mut out) {
                    Ok(Progress::Done { used }) => {
                        assert!(used <= piece.len());
                        break;
                    }
                    Ok(Progress::NeedMore) => {}
                    Err(_) => break,
                }
            }
        }
    }
}
