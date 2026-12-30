//! HTTP Basic credentials, as sent by Icecast sources (`source:<password>`) and `updinfo`
//! callers. Hand-written base64 (RFC 4648) to avoid a dependency for ~40 lines.

/// User name and password from an `Authorization: Basic …` header value.
///
/// Not `Debug`: the password must never end up in a log line by accident.
pub struct BasicCredentials {
    pub user: Vec<u8>,
    pub password: Vec<u8>,
}

/// Parses `Basic <base64(user:password)>`. Returns `None` for any other scheme or malformed
/// value. The scheme name is case-insensitive.
pub fn parse_basic(header: &[u8]) -> Option<BasicCredentials> {
    let header = header.trim_ascii();
    let (scheme, rest) = header.split_at(header.iter().position(|&b| b == b' ')?);
    if !scheme.eq_ignore_ascii_case(b"basic") {
        return None;
    }
    let decoded = decode_base64(rest.trim_ascii())?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    Some(BasicCredentials {
        user: decoded[..colon].to_vec(),
        password: decoded[colon + 1..].to_vec(),
    })
}

/// The value of an `Authorization` header with these credentials.
pub fn basic(user: &str, password: &str) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = "Basic ".to_owned();
    for group in format!("{user}:{password}").as_bytes().chunks(3) {
        let at = |i: usize| u32::from(group.get(i).copied().unwrap_or(0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            out.push(if i <= group.len() {
                char::from(LETTERS[(bits >> (18 - 6 * i) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

/// Decodes standard base64 with `=` padding (padding optional). `None` on bad input.
pub fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    }
    let trimmed = match text {
        [rest @ .., b'=', b'='] => rest,
        [rest @ .., b'='] => rest,
        other => other,
    };
    if trimmed.len() % 4 == 1 || (text.len() != trimmed.len() && !text.len().is_multiple_of(4)) {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    for group in trimmed.chunks(4) {
        let mut acc = 0u32;
        for &c in group {
            acc = (acc << 6) | value(c)?;
        }
        let bytes = acc.to_be_bytes();
        match group.len() {
            4 => out.extend_from_slice(&bytes[1..4]),
            3 => out.extend_from_slice(&(acc << 6).to_be_bytes()[1..3]),
            2 => out.push((acc >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

/// Compares two secrets without an early exit on the first differing byte, so the time taken
/// does not reveal how much of a guess was right. (It still depends on the longer length.)
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_encoded_reads_back() {
        assert_eq!(
            basic("Aladdin", "open sesame"),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        for (user, password) in [("u", "p"), ("u", "pw"), ("u", "pw1"), ("ș", "a:b?>~\u{ff}")] {
            let c = parse_basic(basic(user, password).as_bytes()).unwrap();
            assert_eq!((c.user, c.password), (user.into(), password.into()));
        }
    }

    fn creds(h: &str) -> Option<(String, String)> {
        parse_basic(h.as_bytes()).map(|c| {
            (
                String::from_utf8(c.user).unwrap(),
                String::from_utf8(c.password).unwrap(),
            )
        })
    }

    #[test]
    fn parses_basic_credentials() {
        // "source:hackme"
        assert_eq!(
            creds("Basic c291cmNlOmhhY2ttZQ=="),
            Some(("source".into(), "hackme".into()))
        );
        assert_eq!(
            creds("basic   c291cmNlOmhhY2ttZQ==  "),
            Some(("source".into(), "hackme".into()))
        );
        // Passwords may contain ':' — only the first one splits.
        // "u:p:q"
        assert_eq!(creds("Basic dTpwOnE="), Some(("u".into(), "p:q".into())));
        // ":" (empty user and password)
        assert_eq!(creds("Basic Og=="), Some((String::new(), String::new())));
        // Unpadded is accepted: "source:hackme" without "=="
        assert_eq!(
            creds("Basic c291cmNlOmhhY2ttZQ"),
            Some(("source".into(), "hackme".into()))
        );
    }

    #[test]
    fn rejects_other_schemes_and_bad_base64() {
        for h in [
            "",
            "Basic",
            "Bearer abc",
            "Basic !!!!",
            "Basic c291cmNl",            // "source" — no colon
            "Basic c291cmNlOmhhY2ttZQ=", // wrong padding length
            "Basic c",
            "Basic c291 cmNl",
        ] {
            assert!(creds(h).is_none(), "{h:?}");
        }
    }

    #[test]
    fn base64_round_trips_all_lengths() {
        // Known vectors from RFC 4648 §10.
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(
                decode_base64(enc.as_bytes()).unwrap(),
                plain.as_bytes(),
                "{enc}"
            );
        }
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }
}
