//! HTTP/1.x request heads for the streaming port (decision 2026-11-18: hand-written front end
//! on `httparse`, spec "Technology stack").
//!
//! Sans-I/O: [`parse_head`] takes the bytes received so far and either returns a complete
//! [`RequestHead`] plus how many bytes it used, asks for more, or rejects the request with a
//! status code. Bytes after the head (a source's first audio often arrives in the same
//! packet) are left for the caller.
//!
//! Icecast-specific shapes handled here, from public protocol descriptions and observation
//! (`tests/fixtures/observed/icecast-2.4.4/source-handshakes.txt`):
//! - the legacy `SOURCE /mount HTTP/1.0` method, whose body runs until the connection closes;
//! - `PUT` with neither `Content-Length` nor chunking, also until close (observed from the
//!   ESP32 mic streamer and ffmpeg).

use std::fmt;

use thiserror::Error;

/// Size limits for a request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadLimits {
    /// Largest request line plus headers, in bytes.
    pub max_bytes: usize,
    /// Most header lines.
    pub max_headers: usize,
}

impl Default for HeadLimits {
    fn default() -> Self {
        Self {
            max_bytes: 16 * 1024,
            max_headers: 64,
        }
    }
}

/// Request methods the streaming port understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Head,
    Put,
    /// Legacy Icecast source method.
    Source,
    Post,
    Options,
    Delete,
    Patch,
}

impl Method {
    fn parse(token: &str) -> Option<Self> {
        Some(match token {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "PUT" => Self::Put,
            "SOURCE" => Self::Source,
            "POST" => Self::Post,
            "OPTIONS" => Self::Options,
            "DELETE" => Self::Delete,
            "PATCH" => Self::Patch,
            _ => return None,
        })
    }

    /// The method token as sent on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Put => "PUT",
            Self::Source => "SOURCE",
            Self::Post => "POST",
            Self::Options => "OPTIONS",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// HTTP version of a request; responses answer in the same version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

impl Version {
    /// `HTTP/1.0` or `HTTP/1.1`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }
}

/// How the request body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body.
    None,
    /// Exactly this many bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Until the client closes the connection (legacy `SOURCE`, raw `PUT`).
    UntilClose,
}

/// A parsed request line and headers.
///
/// `Debug` hides secrets, so a head can go into a log line: `Authorization`,
/// `Proxy-Authorization` and `Cookie` values and sensitive query values (`pass`, `token`, …,
/// see [`crate::query::SENSITIVE_KEYS`]) print as `<redacted>`.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: Method,
    pub version: Version,
    /// Path part of the target, e.g. `/live`. Not yet checked: see
    /// `cmx_core::path::check_path`.
    pub path: String,
    /// Query string without the `?`, if any.
    pub query: Option<String>,
    /// Header names lowercased, values as sent (not necessarily UTF-8), in order.
    pub headers: Vec<(String, Vec<u8>)>,
    /// How the body is delimited.
    pub body: BodyFraming,
}

/// Headers whose values are credentials.
const SECRET_HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie"];

impl std::fmt::Debug for RequestHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let headers: Vec<(&str, std::borrow::Cow<'_, str>)> = self
            .headers
            .iter()
            .map(|(n, v)| {
                let value = if SECRET_HEADERS.contains(&n.as_str()) {
                    std::borrow::Cow::Borrowed("<redacted>")
                } else {
                    String::from_utf8_lossy(v)
                };
                (n.as_str(), value)
            })
            .collect();
        f.debug_struct("RequestHead")
            .field("method", &self.method)
            .field("version", &self.version)
            .field("path", &self.path)
            .field("query", &self.query.as_deref().map(crate::query::redacted))
            .field("headers", &headers)
            .field("body", &self.body)
            .finish()
    }
}

/// The first value of header `name` (lowercase).
pub(crate) fn find_header<'a>(headers: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_slice())
}

impl RequestHead {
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
}

/// Why a request head was rejected. [`HeadError::status`] gives the response code.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HeadError {
    #[error("request head larger than {0} bytes")]
    TooLarge(usize),
    #[error("more than {0} header lines")]
    TooManyHeaders(usize),
    #[error("malformed request: {0}")]
    Malformed(&'static str),
    #[error("unsupported HTTP version")]
    UnsupportedVersion,
    #[error("method not implemented")]
    UnsupportedMethod,
    #[error("ambiguous body length: {0}")]
    AmbiguousLength(&'static str),
    #[error("unsupported transfer encoding")]
    UnsupportedTransferEncoding,
}

impl HeadError {
    /// HTTP status code and reason phrase to answer with.
    pub fn status(&self) -> (u16, &'static str) {
        match self {
            Self::TooLarge(_) | Self::TooManyHeaders(_) => (431, "Request Header Fields Too Large"),
            Self::Malformed(_) | Self::AmbiguousLength(_) => (400, "Bad Request"),
            Self::UnsupportedVersion => (505, "HTTP Version Not Supported"),
            Self::UnsupportedMethod | Self::UnsupportedTransferEncoding => (501, "Not Implemented"),
        }
    }
}

/// Parses a request head from the start of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed, `Ok(Some((head, used)))` when complete,
/// where `buf[used..]` is the start of the body.
pub fn parse_head(
    buf: &[u8],
    limits: &HeadLimits,
) -> Result<Option<(RequestHead, usize)>, HeadError> {
    let mut slots = vec![httparse::EMPTY_HEADER; limits.max_headers];
    let mut req = httparse::Request::new(&mut slots);
    let used = match req.parse(buf) {
        Ok(httparse::Status::Complete(used)) => used,
        Ok(httparse::Status::Partial) => {
            return if buf.len() > limits.max_bytes {
                Err(HeadError::TooLarge(limits.max_bytes))
            } else {
                Ok(None)
            };
        }
        Err(httparse::Error::TooManyHeaders) => {
            return Err(HeadError::TooManyHeaders(limits.max_headers));
        }
        Err(httparse::Error::Version) => return Err(HeadError::UnsupportedVersion),
        Err(_) => return Err(HeadError::Malformed("invalid request line or header")),
    };
    if used > limits.max_bytes {
        return Err(HeadError::TooLarge(limits.max_bytes));
    }

    let method = req
        .method
        .and_then(Method::parse)
        .ok_or(HeadError::UnsupportedMethod)?;
    let version = match req.version {
        Some(0) => Version::Http10,
        Some(1) => Version::Http11,
        _ => return Err(HeadError::UnsupportedVersion),
    };
    let target = req.path.ok_or(HeadError::Malformed("missing target"))?;
    if !target.starts_with('/') {
        // Absolute-form (`http://host/x`) and `*` are not used by stream clients.
        return Err(HeadError::Malformed("target must start with '/'"));
    }
    if target.contains('#') {
        return Err(HeadError::Malformed("fragment in target"));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (target.to_owned(), None),
    };

    let headers: Vec<(String, Vec<u8>)> = req
        .headers
        .iter()
        .map(|h| (h.name.to_ascii_lowercase(), h.value.to_vec()))
        .collect();
    let body = body_framing(method, &headers)?;

    Ok(Some((
        RequestHead {
            method,
            version,
            path,
            query,
            headers,
            body,
        },
        used,
    )))
}

/// Works out how the body is delimited, rejecting the combinations used for request
/// smuggling (RFC 9112 §6.3): `Content-Length` together with `Transfer-Encoding`, several
/// different `Content-Length` values, or a non-numeric length.
fn body_framing(method: Method, headers: &[(String, Vec<u8>)]) -> Result<BodyFraming, HeadError> {
    let values = |name: &'static str| -> Vec<&[u8]> {
        headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
            .collect()
    };
    let te = values("transfer-encoding");
    let cl = values("content-length");

    if !te.is_empty() {
        if !cl.is_empty() {
            return Err(HeadError::AmbiguousLength(
                "both Content-Length and Transfer-Encoding",
            ));
        }
        let only_chunked = te.len() == 1 && te[0].trim_ascii().eq_ignore_ascii_case(b"chunked");
        return if only_chunked {
            Ok(BodyFraming::Chunked)
        } else {
            Err(HeadError::UnsupportedTransferEncoding)
        };
    }

    let mut length: Option<u64> = None;
    for raw in cl {
        let text = raw.trim_ascii();
        if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
            return Err(HeadError::AmbiguousLength("Content-Length is not a number"));
        }
        let n = std::str::from_utf8(text)
            .ok()
            .and_then(|t| t.parse::<u64>().ok())
            .ok_or(HeadError::AmbiguousLength("Content-Length too large"))?;
        if length.is_some_and(|prev| prev != n) {
            return Err(HeadError::AmbiguousLength(
                "conflicting Content-Length values",
            ));
        }
        length = Some(n);
    }

    Ok(match (length, method) {
        (Some(0), _) => BodyFraming::None,
        (Some(n), _) => BodyFraming::Length(n),
        (None, Method::Put | Method::Source) => BodyFraming::UntilClose,
        (None, _) => BodyFraming::None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_credentials() {
        let raw = b"GET /admin/metadata?mode=updinfo&pass=query-secret-1&song=x HTTP/1.1\r\n\
            Authorization: Basic c291cmNlOmJhc2ljLXNlY3JldA==\r\nCookie: session=cookie-secret\r\n\
            Proxy-Authorization: Bearer proxy-secret\r\nUser-Agent: BUTT 1.0\r\n\r\n";
        let (head, _) = parse_head(raw, &HeadLimits::default()).unwrap().unwrap();
        let text = format!("{head:?}");
        for secret in [
            "query-secret-1",
            "c291cmNl",
            "cookie-secret",
            "proxy-secret",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(
            text.contains("pass=<redacted>") && text.contains("BUTT 1.0"),
            "{text}"
        );
        assert!(text.contains("\"authorization\", \"<redacted>\""), "{text}");
    }

    fn parse(text: &[u8]) -> Result<Option<(RequestHead, usize)>, HeadError> {
        parse_head(text, &HeadLimits::default())
    }

    fn complete(text: &[u8]) -> RequestHead {
        parse(text).unwrap().expect("complete head").0
    }

    #[test]
    fn parses_listener_get() {
        let h = complete(b"GET /live?x=1 HTTP/1.1\r\nHost: a\r\nIcy-MetaData: 1\r\n\r\n");
        assert_eq!(h.method, Method::Get);
        assert_eq!(h.version, Version::Http11);
        assert_eq!(h.path, "/live");
        assert_eq!(h.query.as_deref(), Some("x=1"));
        assert_eq!(h.header_str("icy-metadata"), Some("1"));
        assert_eq!(h.body, BodyFraming::None);
    }

    #[test]
    fn leaves_body_bytes_for_the_caller() {
        let text = b"PUT /live HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\n\r\n\xff\xfbAUDIO";
        let (h, used) = parse(text).unwrap().unwrap();
        assert_eq!(&text[used..], b"\xff\xfbAUDIO");
        assert_eq!(h.body, BodyFraming::UntilClose, "raw PUT runs until close");
        assert_eq!(h.header_str("expect"), Some("100-continue"));
    }

    #[test]
    fn legacy_source_is_http10_until_close() {
        let h = complete(b"SOURCE /legacy.mp3 HTTP/1.0\r\nAuthorization: Basic eDp5\r\n\r\n");
        assert_eq!(h.method, Method::Source);
        assert_eq!(h.version, Version::Http10);
        assert_eq!(h.body, BodyFraming::UntilClose);
    }

    #[test]
    fn body_framing_variants() {
        let f = |extra: &str| complete(format!("PUT /a HTTP/1.1\r\n{extra}\r\n").as_bytes()).body;
        assert_eq!(f("Transfer-Encoding: chunked\r\n"), BodyFraming::Chunked);
        assert_eq!(f("Transfer-Encoding: Chunked \r\n"), BodyFraming::Chunked);
        assert_eq!(f("Content-Length: 10\r\n"), BodyFraming::Length(10));
        assert_eq!(f("Content-Length: 0\r\n"), BodyFraming::None);
        assert_eq!(
            f("Content-Length: 10\r\nContent-Length: 10\r\n"),
            BodyFraming::Length(10),
            "identical duplicates are tolerated"
        );
    }

    #[test]
    fn rejects_smuggling_shapes() {
        for extra in [
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: 5 5\r\n",
            "Content-Length: +5\r\n",
            "Content-Length: 99999999999999999999999\r\n",
            "Content-Length: \r\n",
        ] {
            let e = parse(format!("PUT /a HTTP/1.1\r\n{extra}\r\n").as_bytes()).unwrap_err();
            assert_eq!(e.status().0, 400, "{extra:?}: {e}");
        }
        for extra in [
            "Transfer-Encoding: gzip, chunked\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: identity\r\n",
        ] {
            let e = parse(format!("PUT /a HTTP/1.1\r\n{extra}\r\n").as_bytes()).unwrap_err();
            assert_eq!(e.status().0, 501, "{extra:?}: {e}");
        }
    }

    #[test]
    fn partial_heads_ask_for_more() {
        let full = b"GET /live HTTP/1.1\r\nHost: a\r\n\r\n";
        for cut in 0..full.len() {
            assert_eq!(parse(&full[..cut]), Ok(None), "cut at {cut}");
        }
    }

    #[test]
    fn rejects_oversized_heads() {
        let limits = HeadLimits {
            max_bytes: 100,
            max_headers: 64,
        };
        let mut big = b"GET / HTTP/1.1\r\nX: ".to_vec();
        big.extend(std::iter::repeat_n(b'a', 200));
        assert_eq!(
            parse_head(&big, &limits).unwrap_err(),
            HeadError::TooLarge(100),
            "partial and too big"
        );
        big.extend_from_slice(b"\r\n\r\n");
        assert_eq!(
            parse_head(&big, &limits).unwrap_err(),
            HeadError::TooLarge(100)
        );
    }

    #[test]
    fn rejects_too_many_headers() {
        let limits = HeadLimits {
            max_bytes: 16 * 1024,
            max_headers: 3,
        };
        let text = b"GET / HTTP/1.1\r\na: 1\r\nb: 2\r\nc: 3\r\nd: 4\r\n\r\n";
        assert_eq!(parse_head(text, &limits).unwrap_err().status().0, 431);
    }

    #[test]
    fn status_codes_for_bad_requests() {
        let cases: [(&[u8], u16); 9] = [
            (b"HELLO\r\n\r\n", 400),
            (b"GET\r\n\r\n", 400),
            (b"BREW /pot HTTP/1.1\r\n\r\n", 501),
            (b"get / HTTP/1.1\r\n\r\n", 501),
            (b"GET / HTTP/2.0\r\n\r\n", 505),
            (b"GET / HTTP/1.2\r\n\r\n", 505),
            (b"GET http://evil/ HTTP/1.1\r\n\r\n", 400),
            (b"GET /a#frag HTTP/1.1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nBad Header: x\r\n\r\n", 400),
        ];
        for (text, status) in cases {
            let got = parse(text).map_err(|e| e.status().0);
            assert_eq!(got, Err(status), "{:?}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn non_utf8_header_values_are_kept_but_not_strings() {
        let h = complete(b"GET / HTTP/1.1\r\nIce-Name: caf\xe9\r\n\r\n");
        assert_eq!(h.header("ice-name"), Some(&b"caf\xe9"[..]));
        assert_eq!(h.header_str("ice-name"), None);
    }

    /// Seeded random input and mutations of valid requests: the parser must never panic and
    /// must never report using more bytes than it was given. (A `cargo-fuzz` target follows
    /// once fuzzing is set up in CI.)
    #[test]
    fn random_input_never_panics() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let seeds: [&[u8]; 3] = [
            b"GET /live HTTP/1.1\r\nHost: a\r\nIcy-MetaData: 1\r\n\r\n",
            b"PUT /live HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nbody",
            b"SOURCE /x HTTP/1.0\r\nAuthorization: Basic eDp5\r\n\r\n",
        ];
        let limits = HeadLimits {
            max_bytes: 512,
            max_headers: 8,
        };
        for i in 0..20_000u64 {
            let mut buf = if i % 2 == 0 {
                let seed = seeds[usize::try_from(next() % 3).unwrap()];
                let mut b = seed.to_vec();
                for _ in 0..(next() % 6) {
                    let pos = usize::try_from(next() % b.len() as u64).unwrap();
                    b[pos] = u8::try_from(next() & 0xff).unwrap();
                }
                b
            } else {
                let len = usize::try_from(next() % 600).unwrap();
                (0..len)
                    .map(|_| u8::try_from(next() & 0xff).unwrap())
                    .collect()
            };
            if i % 5 == 0 {
                buf.truncate(usize::try_from(next() % (buf.len() as u64 + 1)).unwrap());
            }
            if let Ok(Some((head, used))) = parse_head(&buf, &limits) {
                assert!(used <= buf.len());
                assert!(head.path.starts_with('/'));
            }
        }
    }
}
