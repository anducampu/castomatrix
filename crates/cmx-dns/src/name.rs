//! Domain names.

use std::fmt;

use thiserror::Error;

/// Longest name, with the length bytes and the root (RFC 1035, 2.3.4).
const MAX: usize = 255;
const MAX_LABEL: usize = 63;

/// Why a text is no domain name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NameError {
    #[error("a part between the dots is empty or longer than 63 characters")]
    Label,
    #[error("it is longer than 253 characters")]
    Long,
    #[error("only letters, digits, '-', '_' and dots are allowed")]
    Character,
}

/// A domain name as it is sent: length and letters of each part, then a zero. In lower case, as names
/// are compared and signed that way.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Name(Vec<u8>);

impl Name {
    /// Reads `stream.example.com`, with or without a dot at the end.
    pub fn parse(text: &str) -> Result<Self, NameError> {
        let mut wire = Vec::with_capacity(text.len() + 2);
        for label in text.strip_suffix('.').unwrap_or(text).split('.') {
            let length = u8::try_from(label.len()).map_err(|_| NameError::Label)?;
            if length == 0 || label.len() > MAX_LABEL {
                return Err(NameError::Label);
            }
            let known = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
            if !label.bytes().all(known) {
                return Err(NameError::Character);
            }
            wire.push(length);
            wire.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
        }
        wire.push(0);
        if wire.len() > MAX {
            return Err(NameError::Long);
        }
        Ok(Self(wire))
    }

    /// As it is sent.
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// Without its first part: `example.com` of `stream.example.com`. `None`: there is only one part.
    pub fn parent(&self) -> Option<Self> {
        let first = usize::from(*self.0.first()?);
        let rest = self.0.get(first + 1..)?;
        (first > 0 && rest.len() > 1).then(|| Self(rest.to_vec()))
    }

    /// True for `zone` itself and everything under it.
    pub fn is_in(&self, zone: &Self) -> bool {
        let mut at = Some(self.clone());
        while let Some(name) = at {
            if name == *zone {
                return true;
            }
            at = name.parent();
        }
        false
    }

    /// Reads the name at `at`, which is moved behind it. Pointers to earlier parts of the message
    /// (RFC 1035, 4.1.4) are followed only backwards, so this ends.
    pub(crate) fn read(message: &[u8], at: &mut usize) -> Option<Self> {
        let mut wire = Vec::new();
        let (mut here, mut end) = (*at, None);
        // Where the part that is being read begins.
        let mut from = here;
        loop {
            let length = *message.get(here)?;
            match length >> 6 {
                0 => {
                    let next = here + 1 + usize::from(length);
                    wire.extend(message.get(here..next)?.iter().map(u8::to_ascii_lowercase));
                    if wire.len() > MAX {
                        return None;
                    }
                    here = next;
                    if length == 0 {
                        *at = end.unwrap_or(here);
                        return Some(Self(wire));
                    }
                }
                3 => {
                    let low = *message.get(here + 1)?;
                    let to = usize::from(length & 0x3f) << 8 | usize::from(low);
                    end.get_or_insert(here + 2);
                    if to >= from {
                        return None;
                    }
                    (here, from) = (to, to);
                }
                _ => return None,
            }
        }
    }
}

impl fmt::Display for Name {
    /// Letters that a name in a config file can't have are written as `\ddd`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rest = &self.0[..];
        let mut first = true;
        while let Some((&length, after)) = rest.split_first().filter(|(l, _)| **l > 0) {
            let (label, next) = after.split_at(usize::from(length).min(after.len()));
            if !first {
                f.write_str(".")?;
            }
            first = false;
            for &b in label {
                if b.is_ascii_graphic() && !matches!(b, b'.' | b'\\') {
                    write!(f, "{}", char::from(b))?;
                } else {
                    write!(f, "\\{b:03}")?;
                }
            }
            rest = next;
        }
        if first { f.write_str(".") } else { Ok(()) }
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_read_and_written() {
        let n = Name::parse("_acme-challenge.Stream.example.com.").unwrap();
        assert_eq!(n.to_string(), "_acme-challenge.stream.example.com");
        assert_eq!(
            n.as_wire(),
            b"\x0f_acme-challenge\x06stream\x07example\x03com\x00"
        );
        assert_eq!(n, Name::parse(&n.to_string()).unwrap());
        assert_eq!(n.parent().unwrap().to_string(), "stream.example.com");
        assert!(Name::parse("com").unwrap().parent().is_none());
        let zone = Name::parse("example.com").unwrap();
        assert!(n.is_in(&zone) && zone.is_in(&zone) && !zone.is_in(&n));
        assert!(!Name::parse("badexample.com").unwrap().is_in(&zone));
    }

    #[test]
    fn what_is_no_name() {
        let long = ["a"; 130].join(".");
        for (text, why) in [
            ("", NameError::Label),
            (".", NameError::Label),
            ("a..b", NameError::Label),
            (&*"x".repeat(64), NameError::Label),
            (&*"x".repeat(300), NameError::Label),
            ("*.example.com", NameError::Character),
            ("a b", NameError::Character),
            ("ș.ro", NameError::Character),
            (&*long, NameError::Long),
        ] {
            assert_eq!(Name::parse(text), Err(why), "{text}");
        }
        assert!(Name::parse(&"x".repeat(63)).is_ok());
    }

    #[test]
    fn pointers_are_followed_backwards_only() {
        //            0      3  4      7  8
        let m = b"\x02ab\x00\x02cd\xc0\x00\xc0\x04";
        let mut at = 4;
        assert_eq!(
            Name::read(m, &mut at).unwrap().to_string(),
            "ab.cd".split('.').rev().collect::<Vec<_>>().join(".")
        );
        assert_eq!(at, 9);
        assert_eq!(Name::read(m, &mut at).unwrap().to_string(), "cd.ab");
        assert_eq!(at, 11);
        for bad in [
            &b"\xc0\x00"[..], // to itself
            b"\x01a\xc0\x00", // to where it began
            b"\xc0\x02\x00",  // forwards
            b"\x05ab",        // cut off
            b"\x80\x00",      // no such kind
            b"\xc0",
            b"",
        ] {
            assert_eq!(Name::read(bad, &mut 0), None, "{bad:?}");
        }
        // Many small steps back: too long, not endless.
        let mut m = vec![0];
        for i in 0..200u16 {
            let back = if i == 0 { 0 } else { 1 + (i - 1) * 4 };
            m.extend([1, b'a']);
            m.extend((0xc000 | back).to_be_bytes());
        }
        assert_eq!(Name::read(&m, &mut (m.len() - 4)), None);
    }

    #[test]
    fn strange_letters_are_shown_safely() {
        let name = Name::read(b"\x04a.\n\\\x00", &mut 0).unwrap();
        assert_eq!(name.to_string(), "a\\046\\010\\092");
        assert_eq!(Name::read(b"\0", &mut 0).unwrap().to_string(), ".");
    }
}
