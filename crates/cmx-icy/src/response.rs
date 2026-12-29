//! Response heads of the servers a relay pulls from.
//!
//! Sans-I/O like [`crate::request`]: [`parse_head`] returns a complete [`ResponseHead`] plus how
//! many bytes it used, or asks for more. What follows is audio.
//!
//! Tolerant where servers are known to be sloppy, as a relay has nothing to gain from refusing
//! a stream that plays elsewhere:
//! - `ICY 200 OK` as the status line (public descriptions of the ICY protocol);
//! - header lines that aren't valid are skipped;
//! - a `Content-Length` that isn't one number is ignored: the stream ends with the connection.

use std::borrow::Cow;

use thiserror::Error;

use crate::query::redacted;
use crate::request::{HeadLimits, find_header};

/// How the server marks the end of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    /// Exactly this many bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Until the server closes the connection: Icecast's streams (observed, 2.4.4 and 2.5.0).
    UntilClose,
}

/// A parsed status line and headers.
///
/// `Debug` hides cookies and sensitive query values of a `Location`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResponseHead {
    /// Status code, e.g. 200.
    pub status: u16,
    /// Header names lowercased, values as sent (not necessarily UTF-8), in order.
    pub headers: Vec<(String, Vec<u8>)>,
    /// How the body is delimited.
    pub body: BodyFraming,
}

impl std::fmt::Debug for ResponseHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let headers: Vec<(&str, String)> = self
            .headers
            .iter()
            .map(|(n, v)| {
                let text = String::from_utf8_lossy(v);
                let shown = match (n.as_str(), text.split_once('?')) {
                    ("set-cookie", _) => "<redacted>".to_owned(),
                    ("location", Some((url, query))) => format!("{url}?{}", redacted(query)),
                    _ => text.into_owned(),
                };
                (n.as_str(), shown)
            })
            .collect();
        f.debug_struct("ResponseHead")
            .field("status", &self.status)
            .field("headers", &headers)
            .field("body", &self.body)
            .finish()
    }
}

impl ResponseHead {
    /// The first value of header `name` (lowercase).
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        find_header(&self.headers, name)
    }

    /// The first value of header `name` (lowercase) if it is valid UTF-8, trimmed.
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header(name)
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(str::trim)
    }

    /// `icy-metaint`: audio bytes between two metadata blocks. `None`: there are no blocks.
    /// An error if it can't be read: without it, blocks can't be told from audio.
    pub fn metaint(&self) -> Result<Option<usize>, ResponseError> {
        let Some(raw) = self.header("icy-metaint") else {
            return Ok(None);
        };
        match number(raw).and_then(|n| usize::try_from(n).ok()) {
            Some(0) => Ok(None),
            Some(n) => Ok(Some(n)),
            None => Err(ResponseError::Metaint),
        }
    }
}

/// Why a response can't be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResponseError {
    #[error("response head larger than {0} bytes")]
    TooLarge(usize),
    #[error("more than {0} header lines")]
    TooManyHeaders(usize),
    #[error("not an HTTP or ICY response")]
    Malformed,
    #[error("unsupported transfer encoding")]
    UnsupportedTransferEncoding,
    #[error("icy-metaint is not a number")]
    Metaint,
}

/// The status line of old ICY servers, up to the code.
const ICY: &[u8] = b"ICY ";
/// What it is read as.
const HTTP: &[u8] = b"HTTP/1.0 ";

/// Parses a response head from the start of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed, `Ok(Some((head, used)))` when complete,
/// where `buf[used..]` is the start of the body.
pub fn parse_head(
    buf: &[u8],
    limits: &HeadLimits,
) -> Result<Option<(ResponseHead, usize)>, ResponseError> {
    if ICY.starts_with(buf) {
        return Ok(None);
    }
    // More than the limit is never looked at.
    let (buf, cut) = match buf.get(..=limits.max_bytes) {
        Some(b) => (b, true),
        None => (buf, false),
    };
    let (text, longer) = match buf.strip_prefix(ICY) {
        Some(rest) => (Cow::Owned([HTTP, rest].concat()), HTTP.len() - ICY.len()),
        None => (Cow::Borrowed(buf), 0),
    };
    let mut slots = vec![httparse::EMPTY_HEADER; limits.max_headers];
    let mut res = httparse::Response::new(&mut slots);
    let mut config = httparse::ParserConfig::default();
    config
        .allow_spaces_after_header_name_in_responses(true)
        .ignore_invalid_headers_in_responses(true);
    let used = match config.parse_response(&mut res, &text) {
        Ok(httparse::Status::Complete(used)) => used - longer,
        Ok(httparse::Status::Partial) if cut => {
            return Err(ResponseError::TooLarge(limits.max_bytes));
        }
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => {
            return Err(ResponseError::TooManyHeaders(limits.max_headers));
        }
        Err(_) => return Err(ResponseError::Malformed),
    };
    if used > limits.max_bytes {
        return Err(ResponseError::TooLarge(limits.max_bytes));
    }
    let headers: Vec<(String, Vec<u8>)> = res
        .headers
        .iter()
        .map(|h| (h.name.to_ascii_lowercase(), h.value.to_vec()))
        .collect();
    let body = body_framing(&headers)?;
    let status = res.code.ok_or(ResponseError::Malformed)?;
    Ok(Some((
        ResponseHead {
            status,
            headers,
            body,
        },
        used,
    )))
}

fn number(raw: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(raw.trim_ascii()).ok()?;
    // `parse` alone would take a sign.
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn body_framing(headers: &[(String, Vec<u8>)]) -> Result<BodyFraming, ResponseError> {
    let values = |name: &'static str| {
        headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.trim_ascii())
    };
    let mut encodings =
        values("transfer-encoding").filter(|v| !v.eq_ignore_ascii_case(b"identity"));
    if let Some(first) = encodings.next() {
        // It wins over a length (RFC 9112 §6.3).
        return if first.eq_ignore_ascii_case(b"chunked") && encodings.next().is_none() {
            Ok(BodyFraming::Chunked)
        } else {
            Err(ResponseError::UnsupportedTransferEncoding)
        };
    }
    let mut lengths = values("content-length").map(number);
    let Some(Some(length)) = lengths.next() else {
        return Ok(BodyFraming::UntilClose);
    };
    Ok(if lengths.all(|l| l == Some(length)) {
        BodyFraming::Length(length)
    } else {
        BodyFraming::UntilClose
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Option<(ResponseHead, usize)>, ResponseError> {
        parse_head(text.as_bytes(), &HeadLimits::default())
    }

    fn head(text: &str) -> ResponseHead {
        parse(text).unwrap().unwrap().0
    }

    /// Head as observed, Icecast 2.4.4 (`get-live.mp3-icy1.headers`).
    const ICECAST: &str = "HTTP/1.0 200 OK\r\nServer: Icecast 2.4.4\r\nConnection: Close\r\n\
        Content-Type: audio/mpeg\r\nicy-genre:Test\r\nicy-name:Obs MP3\r\nicy-pub:0\r\n\
        icy-metadata:1\r\nicy-metaint:16000\r\n\r\n";

    #[test]
    fn icecast_and_icy_heads() {
        let (h, used) = parse(&format!("{ICECAST}\u{1}\u{2}")).unwrap().unwrap();
        assert_eq!((h.status, used), (200, ICECAST.len()));
        assert_eq!(h.header_str("icy-name"), Some("Obs MP3"));
        assert_eq!(h.metaint(), Ok(Some(16_000)));
        assert_eq!(h.body, BodyFraming::UntilClose);

        let icy = "ICY 200 OK\r\nicy-notice1:<BR>x<BR>\r\nicy-metaint: 8192 \r\ncontent-type:audio/aacp\r\n\r\n";
        let (h, used) = parse(&format!("{icy}audio")).unwrap().unwrap();
        assert_eq!((h.status, used), (200, icy.len()));
        assert_eq!(h.metaint(), Ok(Some(8192)));
        assert_eq!(head("ICY 401 Service Unavailable\r\n\r\n").status, 401);
    }

    #[test]
    fn every_cut_asks_for_more() {
        for text in [
            ICECAST,
            "ICY 200 OK\r\nicy-name:x\r\n\r\n",
            "HTTP/1.1 404 No\n\n",
        ] {
            for n in 0..text.len() {
                assert_eq!(parse(&text[..n]), Ok(None), "{n} of {text:?}");
            }
            assert_eq!(parse(text).unwrap().unwrap().1, text.len());
        }
    }

    #[test]
    fn body_lengths() {
        let body =
            |h: &str| parse(&format!("HTTP/1.1 200 OK\r\n{h}\r\n\r\n")).map(|r| r.unwrap().0.body);
        assert_eq!(body("Content-Length: 388"), Ok(BodyFraming::Length(388)));
        assert_eq!(body("Transfer-Encoding: Chunked"), Ok(BodyFraming::Chunked));
        assert_eq!(
            body("Content-Length: 5\r\nTransfer-Encoding: chunked"),
            Ok(BodyFraming::Chunked)
        );
        assert_eq!(
            body("Transfer-Encoding: identity"),
            Ok(BodyFraming::UntilClose)
        );
        for te in [
            "gzip",
            "gzip, chunked",
            "chunked\r\nTransfer-Encoding: chunked",
        ] {
            assert_eq!(
                body(&format!("Transfer-Encoding: {te}")),
                Err(ResponseError::UnsupportedTransferEncoding)
            );
        }
        // Sloppy servers: no length then, not no stream.
        for cl in [
            "-1",
            "",
            "x",
            "99999999999999999999999",
            "5\r\nContent-Length: 6",
        ] {
            assert_eq!(
                body(&format!("Content-Length: {cl}")),
                Ok(BodyFraming::UntilClose),
                "{cl}"
            );
        }
    }

    #[test]
    fn bad_lines_are_skipped_and_a_bad_metaint_is_not() {
        let h =
            head("HTTP/1.0 200 OK\r\nno colon here\r\nicy-name :A\r\nicy-genre:caf\u{e9}\r\n\r\n");
        assert_eq!(h.header_str("icy-name"), Some("A"));
        assert_eq!(h.header_str("icy-genre"), Some("caf\u{e9}"));
        let metaint = |v: &str| head(&format!("ICY 200 OK\r\nicy-metaint:{v}\r\n\r\n")).metaint();
        assert_eq!(metaint("0"), Ok(None));
        for v in ["", "-1", "+5", "16k", "99999999999999999999999"] {
            assert_eq!(metaint(v), Err(ResponseError::Metaint), "{v}");
        }
    }

    #[test]
    fn what_is_not_a_response_is_refused_and_heads_are_bounded() {
        for text in [
            "\u{0}\u{1}\u{2}\u{3}",
            "GET / HTTP/1.1\r\n\r\n",
            "HTTP/2 200\r\n\r\n",
            "ICY OK\r\n\r\n",
            "OggS",
        ] {
            assert_eq!(parse(text), Err(ResponseError::Malformed), "{text:?}");
        }
        let limits = HeadLimits {
            max_bytes: 100,
            max_headers: 3,
        };
        let endless = format!("ICY 200 OK\r\na: {}", "x".repeat(5000));
        for n in [101, 5000] {
            assert_eq!(
                parse_head(&endless.as_bytes()[..n], &limits),
                Err(ResponseError::TooLarge(100))
            );
        }
        assert_eq!(parse_head(&endless.as_bytes()[..100], &limits), Ok(None));
        assert_eq!(
            parse_head(b"ICY 200 OK\r\na:1\r\nb:1\r\nc:1\r\nd:1\r\n\r\n", &limits),
            Err(ResponseError::TooManyHeaders(3))
        );
    }

    #[test]
    fn debug_hides_cookies_and_tokens() {
        let h = head(
            "HTTP/1.1 302 Found\r\nSet-Cookie: id=hunter2\r\nLocation: http://h/x?token=hunter2&a=b\r\n\r\n",
        );
        let shown = format!("{h:?}");
        assert!(
            !shown.contains("hunter2") && shown.contains("a=b"),
            "{shown}"
        );
    }
}
