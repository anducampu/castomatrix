//! Signatures with a shared secret (TSIG, RFC 8945).

use std::fmt;

use aws_lc_rs::hmac;
use thiserror::Error;

use crate::message::{ANY, Message, TSIG, Tsig};
use crate::name::Name;

/// By how many seconds the two clocks may differ: what the RFC recommends.
const FUDGE: u16 = 300;

/// How a [`Key`] signs. MD5 and SHA-1 are left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn wire(self) -> &'static [u8] {
        match self {
            Self::Sha256 => b"\x0bhmac-sha256\x00",
            Self::Sha384 => b"\x0bhmac-sha384\x00",
            Self::Sha512 => b"\x0bhmac-sha512\x00",
        }
    }

    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha384 => hmac::HMAC_SHA384,
            Self::Sha512 => hmac::HMAC_SHA512,
        }
    }
}

/// Why an answer isn't believed, or what the server says about our signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SignatureError {
    #[error("the answer is not signed")]
    Missing,
    #[error("the signature of the answer is wrong")]
    Wrong,
    #[error("the answer was signed at another time: the clocks of the two servers differ too much")]
    Time,
    /// Not signed itself, so only a hint.
    #[error("the server didn't accept our signature: {}", crate::code_name(*.0))]
    Refused(u16),
}

/// A secret that this server shares with a name server.
pub struct Key {
    name: Name,
    algorithm: Algorithm,
    secret: hmac::Key,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({}, {:?}, …)", self.name, self.algorithm)
    }
}

/// What is signed besides the message.
struct Variables<'a> {
    key: &'a Name,
    algorithm: &'a [u8],
    time: u64,
    fudge: u16,
    error: u16,
    other: &'a [u8],
}

impl Variables<'_> {
    fn add_to(&self, context: &mut hmac::Context) {
        context.update(self.key.as_wire());
        context.update(&ANY.to_be_bytes());
        context.update(&0u32.to_be_bytes());
        context.update(self.algorithm);
        context.update(&self.time.to_be_bytes()[2..]);
        context.update(&self.fudge.to_be_bytes());
        context.update(&self.error.to_be_bytes());
        let length = u16::try_from(self.other.len()).unwrap_or(u16::MAX);
        context.update(&length.to_be_bytes());
        context.update(self.other);
    }
}

impl Key {
    pub fn new(name: Name, algorithm: Algorithm, secret: &[u8]) -> Self {
        Self {
            name,
            algorithm,
            secret: hmac::Key::new(algorithm.hmac(), secret),
        }
    }

    /// Signs one of our messages, `now` in seconds since 1970. Returns the signature, which that of
    /// the answer includes.
    pub fn sign(&self, message: &mut Vec<u8>, now: u64) -> Vec<u8> {
        let mut context = hmac::Context::with_key(&self.secret);
        context.update(message);
        Variables {
            key: &self.name,
            algorithm: self.algorithm.wire(),
            time: now,
            fudge: FUDGE,
            error: 0,
            other: &[],
        }
        .add_to(&mut context);
        let mac = context.sign().as_ref().to_vec();
        let id = [message[0], message[1]];
        message.extend_from_slice(self.name.as_wire());
        message.extend(TSIG.to_be_bytes());
        message.extend(ANY.to_be_bytes());
        message.extend(0u32.to_be_bytes());
        let length = u16::try_from(mac.len()).unwrap_or(0);
        let algorithm = self.algorithm.wire();
        let all = u16::try_from(algorithm.len()).unwrap_or(0) + 16 + length;
        message.extend(all.to_be_bytes());
        message.extend_from_slice(algorithm);
        message.extend_from_slice(&now.to_be_bytes()[2..]);
        message.extend(FUDGE.to_be_bytes());
        message.extend(length.to_be_bytes());
        message.extend_from_slice(&mac);
        message.extend_from_slice(&id);
        message.extend([0; 4]); // no error, nothing else
        // Our messages have no other additional record.
        message[11] = 1;
        mac
    }

    /// Checks that `answer` (parsed: `parsed`) comes from who has the secret, and is about the
    /// request that got the signature `request`.
    pub fn verify(
        &self,
        answer: &[u8],
        parsed: &Message,
        request: &[u8],
        now: u64,
    ) -> Result<(), SignatureError> {
        let t = parsed.tsig.as_ref().ok_or(SignatureError::Missing)?;
        // A server that doesn't accept our signature can't sign its answer (RFC 8945, 5.3.2).
        if t.mac.is_empty() && matches!(t.error, 16 | 17) {
            return Err(SignatureError::Refused(t.error));
        }
        if t.key != self.name || t.algorithm.as_wire() != self.algorithm.wire() {
            return Err(SignatureError::Wrong);
        }
        let context =
            Self::signed(&self.secret, answer, t, request).ok_or(SignatureError::Wrong)?;
        hmac_eq(context, &t.mac)?;
        if t.error != 0 {
            return Err(SignatureError::Refused(t.error));
        }
        if now.abs_diff(t.time) > u64::from(t.fudge.min(FUDGE)) {
            return Err(SignatureError::Time);
        }
        Ok(())
    }

    fn signed(secret: &hmac::Key, answer: &[u8], t: &Tsig, request: &[u8]) -> Option<hmac::Tag> {
        let mut context = hmac::Context::with_key(secret);
        context.update(&u16::try_from(request.len()).ok()?.to_be_bytes());
        context.update(request);
        // As it was before the signature was added.
        let mut head: [u8; 12] = answer.get(..12)?.try_into().ok()?;
        head[..2].copy_from_slice(&t.original_id.to_be_bytes());
        let additional = u16::from_be_bytes([head[10], head[11]]).checked_sub(1)?;
        head[10..].copy_from_slice(&additional.to_be_bytes());
        context.update(&head);
        context.update(answer.get(12..t.at)?);
        Variables {
            key: &t.key,
            algorithm: t.algorithm.as_wire(),
            time: t.time,
            fudge: t.fudge,
            error: t.error,
            other: &t.other,
        }
        .add_to(&mut context);
        Some(context.sign())
    }
}

/// In constant time. A shortened signature is not accepted.
fn hmac_eq(ours: hmac::Tag, theirs: &[u8]) -> Result<(), SignatureError> {
    aws_lc_rs::constant_time::verify_slices_are_equal(ours.as_ref(), theirs)
        .map_err(|_| SignatureError::Wrong)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{RecordType, Update};

    const NOW: u64 = 1_798_000_000;

    fn key(name: &str, algorithm: Algorithm, secret: &[u8]) -> Key {
        Key::new(Name::parse(name).unwrap(), algorithm, secret)
    }

    /// An answer signed by `key`, as a server does it.
    fn answer(key: &Key, request: &[u8], time: u64, error: u16) -> Vec<u8> {
        let name = Name::parse("example.com").unwrap();
        let mut m = crate::query(5, &name, RecordType::Soa, false);
        m[2] |= 0x80;
        let t = Tsig {
            key: key.name.clone(),
            algorithm: Name::read(key.algorithm.wire(), &mut 0).unwrap(),
            time,
            fudge: FUDGE,
            mac: Vec::new(),
            original_id: 5,
            error,
            other: Vec::new(),
            at: m.len(),
        };
        m[11] = 1;
        let mac = Key::signed(&key.secret, &m, &t, request).unwrap();
        m[11] = 0;
        // The record is written by the same code as ours, with this signature in it.
        let length = mac.as_ref().len();
        key.sign(&mut m, time);
        let end = m.len();
        m[end - 6 - length..end - 6].copy_from_slice(mac.as_ref());
        m[end - 4..end - 2].copy_from_slice(&error.to_be_bytes());
        m
    }

    fn verify(key: &Key, answer: &[u8], request: &[u8]) -> Result<(), SignatureError> {
        key.verify(answer, &Message::parse(answer).unwrap(), request, NOW)
    }

    #[test]
    fn a_signed_answer_is_believed_and_nothing_else() {
        for algorithm in [Algorithm::Sha256, Algorithm::Sha384, Algorithm::Sha512] {
            let k = key("cmx.example.com", algorithm, b"a secret");
            let zone = Name::parse("example.com").unwrap();
            let update = Update::Add { text: "x", ttl: 60 };
            let mut request = update.message(5, &zone, &zone);
            let mac = k.sign(&mut request, NOW);
            assert!(Message::parse(&request).unwrap().tsig.is_some());

            let good = answer(&k, &mac, NOW, 0);
            assert_eq!(verify(&k, &good, &mac), Ok(()));
            // Another ID on the way is allowed for: the original one is signed.
            let mut other_id = good.clone();
            other_id[1] = 9;
            assert_eq!(verify(&k, &other_id, &mac), Ok(()));
            // Any other changed bit is noticed.
            for at in 2..good.len() {
                let mut bad = good.clone();
                bad[at] ^= 1;
                if let Ok(m) = Message::parse(&bad) {
                    assert!(k.verify(&bad, &m, &mac, NOW).is_err(), "byte {at}");
                }
            }
            assert_eq!(verify(&k, &good, b"x"), Err(SignatureError::Wrong));
            for other in [
                key("cmx.example.com", algorithm, b"another"),
                key("other", algorithm, b"a secret"),
            ] {
                assert_eq!(verify(&other, &good, &mac), Err(SignatureError::Wrong));
            }
            for time in [NOW - 301, NOW + 301] {
                let late = answer(&k, &mac, time, 0);
                assert_eq!(verify(&k, &late, &mac), Err(SignatureError::Time));
            }
            let clock = answer(&k, &mac, NOW, 18);
            assert_eq!(verify(&k, &clock, &mac), Err(SignatureError::Refused(18)));
        }
    }

    #[test]
    fn answers_without_a_signature() {
        let k = key("cmx", Algorithm::Sha256, b"a secret");
        let name = Name::parse("example.com").unwrap();
        let mut plain = crate::query(5, &name, RecordType::Soa, false);
        assert_eq!(verify(&k, &plain, b"x"), Err(SignatureError::Missing));
        // "BADKEY", with an empty signature.
        plain[11] = 1;
        plain.extend(b"\x03cmx\x00\x00\xfa\x00\xff\x00\x00\x00\x00\x00\x1d\x0bhmac-sha256\x00");
        plain.extend(b"\x00\x00\x6b\x2b\x55\x80\x01\x2c\x00\x00\x00\x05\x00\x11\x00\x00");
        let e = verify(&k, &plain, b"x").unwrap_err();
        assert_eq!(e, SignatureError::Refused(17));
        assert!(e.to_string().contains("doesn't know a key"), "{e}");
    }

    #[test]
    fn the_secret_is_not_shown() {
        let k = key("cmx", Algorithm::Sha256, b"a secret");
        assert_eq!(format!("{k:?}"), "Key(cmx, Sha256, …)");
    }
}
