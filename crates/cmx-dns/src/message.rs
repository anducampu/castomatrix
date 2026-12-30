//! Questions, answers and changes.

use std::net::IpAddr;

use thiserror::Error;

use crate::name::Name;

/// The kinds of record that are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Ns = 2,
    Cname = 5,
    Soa = 6,
    Txt = 16,
    Aaaa = 28,
}

/// The internet; then what a deletion has instead (RFC 2136, 2.5.4), and what a signature has.
const IN: u16 = 1;
const NONE: u16 = 254;
pub(crate) const ANY: u16 = 255;
pub(crate) const TSIG: u16 = 250;
const OPCODE_UPDATE: u16 = 5;

/// What a record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Address(IpAddr),
    Ns(Name),
    Cname(Name),
    Soa,
    /// All its parts, one after the other.
    Txt(Vec<u8>),
    Other(u16),
}

/// A record of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub data: Data,
}

/// The signature of a message, not checked yet: [`crate::Key::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tsig {
    pub(crate) key: Name,
    pub(crate) algorithm: Name,
    pub(crate) time: u64,
    pub(crate) fudge: u16,
    pub(crate) mac: Vec<u8>,
    pub(crate) original_id: u16,
    pub(crate) error: u16,
    pub(crate) other: Vec<u8>,
    /// Where its record begins.
    pub(crate) at: usize,
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    /// It is an answer, not a question.
    pub is_response: bool,
    /// Cut off: to be asked again over TCP.
    pub truncated: bool,
    /// 0: it worked. See [`code_name`].
    pub code: u8,
    /// The first question: what is asked, and the kind of record.
    pub question: Option<(Name, u16)>,
    pub answers: Vec<Record>,
    /// Who is responsible for the name, if it isn't who was asked.
    pub authority: Vec<Record>,
    pub(crate) tsig: Option<Tsig>,
}

/// Why something is no DNS message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("not a valid DNS message")]
pub struct ParseError;

struct Reader<'a> {
    all: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let got = self.all.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(got)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)?.try_into().ok().map(u16::from_be_bytes)
    }

    fn name(&mut self) -> Option<Name> {
        Name::read(self.all, &mut self.at)
    }

    /// Name, type, class, and where the data ends, which is next.
    fn record_head(&mut self) -> Option<(Name, u16, u16, usize)> {
        let name = self.name()?;
        let (kind, class) = (self.u16()?, self.u16()?);
        self.take(4)?; // time to live
        let end = usize::from(self.u16()?).checked_add(self.at)?;
        (end <= self.all.len()).then_some((name, kind, class, end))
    }

    fn record(&mut self) -> Option<Record> {
        let (name, kind, class, end) = self.record_head()?;
        let mut data = Self {
            all: self.all.get(..end)?,
            at: self.at,
        };
        let data = match kind {
            _ if class != IN => Data::Other(kind),
            1 => Data::Address(
                <[u8; 4]>::try_from(self.all.get(self.at..end)?)
                    .ok()?
                    .into(),
            ),
            28 => Data::Address(
                <[u8; 16]>::try_from(self.all.get(self.at..end)?)
                    .ok()?
                    .into(),
            ),
            2 => Data::Ns(data.name()?),
            5 => Data::Cname(data.name()?),
            6 => Data::Soa,
            16 => {
                let mut text = Vec::new();
                while data.at < end {
                    let length = usize::from(data.take(1)?[0]);
                    text.extend_from_slice(data.take(length)?);
                }
                Data::Txt(text)
            }
            _ => Data::Other(kind),
        };
        self.at = end;
        Some(Record { name, data })
    }

    fn tsig(&mut self, at: usize) -> Option<Tsig> {
        let (key, _, class, end) = self.record_head()?;
        // Always these values. They are signed, not sent, so others would go unnoticed.
        let lifetime = self.all.get(self.at - 6..self.at - 2)?;
        if class != ANY || lifetime != [0; 4] {
            return None;
        }
        let algorithm = self.name()?;
        let high = u64::from(self.u16()?);
        let low = self.take(4)?.try_into().ok().map(u32::from_be_bytes)?;
        let fudge = self.u16()?;
        let length = usize::from(self.u16()?);
        let mac = self.take(length)?.to_vec();
        let (original_id, error) = (self.u16()?, self.u16()?);
        let length = usize::from(self.u16()?);
        let other = self.take(length)?.to_vec();
        (self.at == end).then_some(Tsig {
            key,
            algorithm,
            time: high << 32 | u64::from(low),
            fudge,
            mac,
            original_id,
            error,
            other,
            at,
        })
    }
}

impl Message {
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        Self::read(bytes).ok_or(ParseError)
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader { all: bytes, at: 0 };
        let (id, flags) = (r.u16()?, r.u16()?);
        let (questions, answers) = (r.u16()?, r.u16()?);
        let (authority, additional) = (r.u16()?, r.u16()?);
        let mut question = None;
        for _ in 0..questions {
            let name = r.name()?;
            let kind = r.u16()?;
            r.u16()?;
            question.get_or_insert((name, kind));
        }
        // The counts are only claims: nothing is reserved for them.
        let mut list = |n: u16| -> Option<Vec<Record>> { (0..n).map(|_| r.record()).collect() };
        let (answers, authority) = (list(answers)?, list(authority)?);
        let mut tsig = None;
        for i in 0..additional {
            let at = r.at;
            let (_, kind, _, end) = r.record_head()?;
            if kind == TSIG {
                // Only as the very last one (RFC 8945, 5.1).
                if i + 1 != additional {
                    return None;
                }
                r.at = at;
                tsig = Some(r.tsig(at)?);
            } else {
                r.at = end;
            }
        }
        // Nothing may follow, or it would be in no signature.
        (r.at == bytes.len()).then_some(Self {
            id,
            is_response: flags & 0x8000 != 0,
            truncated: flags & 0x0200 != 0,
            code: u8::try_from(flags & 0xf).unwrap_or(0),
            question,
            answers,
            authority,
            tsig,
        })
    }

    /// True if this is the answer to the question with `id` about `name`.
    pub fn answers(&self, id: u16, name: &Name, kind: RecordType) -> bool {
        self.is_response
            && self.id == id
            && self
                .question
                .as_ref()
                .is_some_and(|(n, k)| n == name && *k == kind as u16)
    }
}

/// What the code of an answer means.
pub fn code_name(code: u16) -> &'static str {
    match code {
        0 => "no error",
        1 => "the server didn't understand the request",
        2 => "the server failed",
        3 => "there is no such name",
        4 => "the server doesn't support this",
        5 => "refused",
        6..=8 => "the records are not as required",
        9 => "the server is not responsible for the zone, or doesn't accept the key",
        10 => "the name is not in the zone",
        16 => "the signature is wrong: another secret or algorithm",
        17 => "the server doesn't know a key with this name",
        18 => "the clocks of the two servers differ too much",
        22 => "the signature is too short",
        _ => "unknown error",
    }
}

fn head(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    for n in [id, flags].into_iter().chain(counts) {
        out.extend(n.to_be_bytes());
    }
    out
}

/// A question. `recursive`: for a resolver, which asks others; the servers of a zone are asked
/// without.
pub fn query(id: u16, name: &Name, kind: RecordType, recursive: bool) -> Vec<u8> {
    let mut out = head(id, u16::from(recursive) << 8, [1, 0, 0, 0]);
    out.extend_from_slice(name.as_wire());
    out.extend((kind as u16).to_be_bytes());
    out.extend(IN.to_be_bytes());
    out
}

/// A change of one `TXT` record (RFC 2136). It has to be signed: [`crate::Key::sign`].
#[derive(Debug, Clone, Copy)]
pub enum Update<'a> {
    /// Beside others of the same name. Changes nothing if it is there already.
    Add { text: &'a str, ttl: u32 },
    /// Only the one with exactly this text.
    Remove { text: &'a str },
}

impl Update<'_> {
    pub fn message(self, id: u16, zone: &Name, name: &Name) -> Vec<u8> {
        let (text, class, ttl) = match self {
            Self::Add { text, ttl } => (text, IN, ttl),
            Self::Remove { text } => (text, NONE, 0),
        };
        let mut out = head(id, OPCODE_UPDATE << 11, [1, 0, 1, 0]);
        out.extend_from_slice(zone.as_wire());
        out.extend((RecordType::Soa as u16).to_be_bytes());
        out.extend(IN.to_be_bytes());
        out.extend_from_slice(name.as_wire());
        out.extend((RecordType::Txt as u16).to_be_bytes());
        out.extend(class.to_be_bytes());
        out.extend(ttl.to_be_bytes());
        let mut data = Vec::with_capacity(text.len() + 1);
        for part in text.as_bytes().chunks(255) {
            data.push(u8::try_from(part.len()).unwrap_or(0));
            data.extend_from_slice(part);
        }
        // Ours have 43 characters.
        data.truncate(usize::from(u16::MAX));
        out.extend(u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&data);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: &str) -> Name {
        Name::parse(n).unwrap()
    }

    fn record(out: &mut Vec<u8>, name: &[u8], kind: u16, data: &[u8]) {
        out.extend_from_slice(name);
        out.extend(kind.to_be_bytes());
        out.extend(IN.to_be_bytes());
        out.extend(60u32.to_be_bytes());
        out.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
    }

    fn answer() -> Vec<u8> {
        let mut m = query(7, &name("a.example.com"), RecordType::Txt, true);
        m[2] |= 0x80;
        m[7] = 5; // answers
        m[9] = 1; // authority
        m[11] = 1; // additional
        record(&mut m, b"\xc0\x0c", 5, b"\x01b\xc0\x0e");
        record(&mut m, b"\x01b\xc0\x0e", 16, b"\x03one\x00\x04 two");
        record(&mut m, b"\x01b\xc0\x0e", 99, b"\x00\x01\x02");
        record(&mut m, b"\xc0\x0e", 1, &[192, 0, 2, 1]);
        record(&mut m, b"\xc0\x0e", 28, &[1; 16]);
        record(&mut m, b"\xc0\x0e", 2, b"\x02ns\xc0\x0e");
        record(&mut m, b"\x00", 41, b"");
        m
    }

    #[test]
    fn an_answer_is_read() {
        let m = Message::parse(&answer()).unwrap();
        assert!(m.answers(7, &name("A.example.com"), RecordType::Txt));
        assert!(!m.answers(8, &name("a.example.com"), RecordType::Txt));
        assert!(!m.answers(7, &name("b.example.com"), RecordType::Txt));
        assert!(!m.answers(7, &name("a.example.com"), RecordType::Ns));
        assert_eq!((m.code, m.truncated), (0, false));
        let b = name("b.example.com");
        assert_eq!(m.answers[0].data, Data::Cname(b.clone()));
        assert_eq!(m.answers[1].data, Data::Txt(b"one two".to_vec()));
        assert_eq!(m.answers[1].name, b);
        assert_eq!(m.answers[2].data, Data::Other(99));
        assert_eq!(m.answers[3].data, Data::Address([192, 0, 2, 1].into()));
        assert_eq!(m.answers[4].data, Data::Address([1u8; 16].into()));
        assert_eq!(m.authority[0].data, Data::Ns(name("ns.example.com")));
    }

    #[test]
    fn a_part_of_an_answer_is_none() {
        let whole = answer();
        for n in 0..whole.len() {
            assert_eq!(Message::parse(&whole[..n]), Err(ParseError), "{n}");
        }
        let mut more = whole.clone();
        more.push(0);
        assert_eq!(Message::parse(&more), Err(ParseError));
        // Claims to have 65,535 records.
        let mut lies = whole;
        lies[6..8].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(Message::parse(&lies), Err(ParseError));
    }

    #[test]
    fn data_ends_where_it_says() {
        for (kind, data) in [
            (16, &b"\x05ab"[..]),      // a text that is longer than the record
            (1, &b"\x01\x02\x03"[..]), // three quarters of an address
            (28, &b"\x01\x02\x03\x04"[..]),
            (2, &b"\x01a"[..]),     // a name without its end
            (5, &b"\x05abcde"[..]), // its end would be in the next record
        ] {
            let mut m = query(1, &name("a"), RecordType::Txt, false);
            m[7] = 2;
            record(&mut m, b"\0", kind, data);
            record(&mut m, b"\0", 99, b"");
            assert_eq!(Message::parse(&m), Err(ParseError), "{kind}");
        }
    }

    #[test]
    fn changes_have_the_form_of_rfc_2136() {
        let (zone, at) = (name("example.com"), name("_acme-challenge.example.com"));
        let add = Update::Add {
            text: "xyz",
            ttl: 60,
        }
        .message(9, &zone, &at);
        let mut expected = b"\x00\x09\x28\x00\x00\x01\x00\x00\x00\x01\x00\x00".to_vec();
        expected.extend(b"\x07example\x03com\x00\x00\x06\x00\x01");
        expected.extend(b"\x0f_acme-challenge\x07example\x03com\x00\x00\x10\x00\x01");
        expected.extend(b"\x00\x00\x00\x3c\x00\x04\x03xyz");
        assert_eq!(add, expected);
        let remove = Update::Remove { text: "xyz" }.message(9, &zone, &at);
        assert_eq!(
            &remove[remove.len() - 12..],
            b"\x00\xfe\x00\x00\x00\x00\x00\x04\x03xyz"
        );
        let long = "x".repeat(300);
        let add = Update::Add {
            text: &long,
            ttl: 60,
        }
        .message(9, &zone, &at);
        let m = Message::parse(&add).unwrap();
        assert_eq!(m.authority[0].data, Data::Txt(long.into_bytes()));
    }
}
