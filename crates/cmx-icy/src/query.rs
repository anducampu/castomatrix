//! Query strings (`mode=updinfo&mount=%2Flive&song=A+-+B`) as sent by Icecast-style encoders.
//!
//! Values are percent-decoded (`+` is a space, as in HTML form encoding) to raw bytes: their
//! text encoding is the caller's decision (`updinfo` defaults to UTF-8 and honours `charset`).
//! Malformed escapes are kept literally rather than rejected, as browsers and servers do.

/// Decoded `key=value` pairs, in order. Keys are decoded as text (lossy UTF-8), values are
/// raw bytes.
pub fn parse(query: &str) -> Vec<(String, Vec<u8>)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (String::from_utf8_lossy(&decode(k)).into_owned(), decode(v))
        })
        .collect()
}

/// Query keys whose values are secrets (`updinfo`'s `pass`, listener tokens and signatures).
/// Compared case-insensitively.
pub const SENSITIVE_KEYS: &[&str] = &[
    "pass",
    "password",
    "token",
    "key",
    "secret",
    "auth",
    "signature",
    "sig",
];

fn sensitive(key: &str) -> bool {
    SENSITIVE_KEYS.iter().any(|k| k.eq_ignore_ascii_case(key))
}

/// `query` safe to log: values of [`SENSITIVE_KEYS`] become `<redacted>`, the rest is kept as
/// sent (still percent-encoded).
pub fn redacted(query: &str) -> String {
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if sensitive(&String::from_utf8_lossy(&decode(k))) => {
                format!("{k}=<redacted>")
            }
            _ => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// First value of `key`, raw bytes.
pub fn get<'a>(pairs: &'a [(String, Vec<u8>)], key: &str) -> Option<&'a [u8]> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_slice())
}

/// Percent-decoding with `+` as space.
pub fn decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    out
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Text in a named charset: UTF-8 by default; `ISO-8859-1`/`latin1` as Latin-1. Bytes that
/// aren't valid UTF-8 are read as Latin-1 too (older encoders send Latin-1 without saying so),
/// which turns them into the right characters instead of replacement marks.
pub fn text(bytes: &[u8], charset: Option<&str>) -> String {
    let latin1 = charset.is_some_and(|c| {
        matches!(
            c.trim().to_ascii_lowercase().as_str(),
            "iso-8859-1" | "iso8859-1" | "latin1" | "latin-1" | "l1" | "windows-1252" | "cp1252"
        )
    });
    if !latin1 && let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    bytes.iter().map(|&b| char::from(b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction() {
        assert_eq!(
            redacted("mode=updinfo&mount=%2Flive&pass=hunter2-long&song=A+-+B"),
            "mode=updinfo&mount=%2Flive&pass=<redacted>&song=A+-+B"
        );
        assert_eq!(
            redacted("TOKEN=abc&Key=x&sig=1&signature=2&%70ass=enc&auth=a&secret=s&password=p"),
            "TOKEN=<redacted>&Key=<redacted>&sig=<redacted>&signature=<redacted>&%70ass=<redacted>&auth=<redacted>&secret=<redacted>&password=<redacted>"
        );
        assert_eq!(
            redacted("keyboard=1&passive=2&pass"),
            "keyboard=1&passive=2&pass"
        );
        assert_eq!(redacted(""), "");
    }

    #[test]
    fn parses_an_updinfo_query() {
        let q = parse("mode=updinfo&mount=%2Flive&song=Caf%C3%A9+del+Mar%20-%20Title&empty=&flag");
        assert_eq!(get(&q, "mode"), Some(&b"updinfo"[..]));
        assert_eq!(get(&q, "mount"), Some(&b"/live"[..]));
        assert_eq!(
            text(get(&q, "song").unwrap(), None),
            "Caf\u{e9} del Mar - Title"
        );
        assert_eq!(get(&q, "empty"), Some(&b""[..]));
        assert_eq!(get(&q, "flag"), Some(&b""[..]));
        assert_eq!(get(&q, "missing"), None);
    }

    #[test]
    fn malformed_escapes_are_kept_literally() {
        assert_eq!(decode("100%"), b"100%");
        assert_eq!(decode("a%zzb"), b"a%zzb");
        assert_eq!(decode("%4"), b"%4");
        assert_eq!(decode("%41%42"), b"AB");
        assert_eq!(decode("%"), b"%");
    }

    #[test]
    fn charsets() {
        assert_eq!(text(b"caf\xc3\xa9", None), "caf\u{e9}");
        assert_eq!(text(b"caf\xe9", Some("ISO-8859-1")), "caf\u{e9}");
        assert_eq!(
            text(b"caf\xe9", None),
            "caf\u{e9}",
            "invalid UTF-8 read as Latin-1"
        );
        assert_eq!(
            text(b"caf\xc3\xa9", Some("latin1")),
            "caf\u{c3}\u{a9}",
            "an explicit charset wins"
        );
        assert_eq!(text(b"x", Some("UTF-8")), "x");
    }
}
