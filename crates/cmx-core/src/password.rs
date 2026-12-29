//! Passwords as Argon2id hashes, in the PHC string form
//! `$argon2id$v=19$m=…,t=…,p=…$salt$hash` that other tools write too.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use thiserror::Error;

/// How every hash we accept starts.
pub const PREFIX: &str = "$argon2id$";

/// Memory of one hash, KiB. Below: too cheap to guess against. Above: a login could take the
/// memory of a small server.
const MEMORY_KIB: std::ops::RangeInclusive<u32> = 4 * 1024..=64 * 1024;
const MAX_PASSES: u32 = 10;
const MAX_LANES: u32 = 8;
/// Shortest hash output, bytes.
const MIN_OUTPUT: usize = 16;

/// Minimum password length (spec "Security model" → "Already in v0.1").
pub const MIN_PASSWORD_LEN: usize = 12;

/// Well-known default or trivial passwords, compared case-insensitively.
const KNOWN_WEAK: &[&str] = &[
    "hackme",
    "changeme",
    "password",
    "admin",
    "source",
    "icecast",
    "letmein",
    "secret",
    "qwerty",
    "123456789012",
    "passwordpassword",
];

/// True for a password that everybody tries first, such as `hackme`.
pub fn is_well_known(value: &str) -> bool {
    KNOWN_WEAK.contains(&value.to_lowercase().as_str())
}

/// Why a password is weak, or `None` if it passes the checks.
pub fn weakness(value: &str) -> Option<&'static str> {
    if is_well_known(value) {
        Some("it is a well-known default")
    } else if value.chars().count() < MIN_PASSWORD_LEN {
        Some("shorter than 12 characters")
    } else {
        None
    }
}

/// Why a hash can't be used. Never quotes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HashError {
    #[error("not an Argon2id hash (castomatrix hash-password makes one)")]
    NotAHash,
    #[error("the Argon2id hash is damaged or cut off")]
    Damaged,
    #[error(
        "the Argon2id hash has cost settings outside m=4096 to 65536, t=1 to 10, p=1 to 8 (make it again with castomatrix hash-password)"
    )]
    Cost,
    #[error("the password could not be hashed")]
    Failed,
}

/// A password's Argon2id hash. Not printed by `Debug`.
pub struct Hashed(PasswordHash);

impl std::fmt::Debug for Hashed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hashed(<redacted>)")
    }
}

impl Hashed {
    /// Reads a PHC string and checks that its cost is one a login may take.
    pub fn parse(text: &str) -> Result<Self, HashError> {
        if !text.starts_with(PREFIX) {
            return Err(HashError::NotAHash);
        }
        let hash = PasswordHash::new(text).map_err(|_| HashError::Damaged)?;
        let output = hash.hash.as_ref().ok_or(HashError::Damaged)?;
        if hash.salt.is_none() || output.as_bytes().len() < MIN_OUTPUT {
            return Err(HashError::Damaged);
        }
        if hash.version != Some(Version::V0x13.into()) {
            return Err(HashError::Damaged);
        }
        let p = Params::try_from(&hash).map_err(|_| HashError::Cost)?;
        let fits = MEMORY_KIB.contains(&p.m_cost())
            && (1..=MAX_PASSES).contains(&p.t_cost())
            && (1..=MAX_LANES).contains(&p.p_cost());
        if fits {
            Ok(Self(hash))
        } else {
            Err(HashError::Cost)
        }
    }

    /// Whether `candidate` is the password. Takes tens of milliseconds of CPU and the hash's
    /// memory: never call it on a thread that streams.
    pub fn verify(&self, candidate: &[u8]) -> bool {
        // The algorithm, version and cost are those of the hash.
        Argon2::default()
            .verify_password(candidate, &self.0)
            .is_ok()
    }
}

/// Hashes `password` with a random salt: 19 MiB, two passes, one lane (OWASP's
/// recommendation for Argon2id).
pub fn hash(password: &str) -> Result<String, HashError> {
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default());
    argon2
        .hash_password(password.as_bytes())
        .map(|h: PasswordHash| h.to_string())
        .map_err(|_| HashError::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_matches_its_password_only_and_is_salted() {
        let a = hash("a-long-source-password").unwrap();
        assert!(a.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{a}");
        assert_ne!(a, hash("a-long-source-password").unwrap());
        let h = Hashed::parse(&a).unwrap();
        assert!(h.verify(b"a-long-source-password"));
        assert!(!h.verify(b"a-long-source-passwore"));
        assert!(!h.verify(b""));
        assert_eq!(format!("{h:?}"), "Hashed(<redacted>)");
    }

    /// Whatever a file holds: an error, never a panic, and never the text itself.
    #[test]
    fn damaged_and_extreme_hashes_are_refused() {
        let good = hash("a-long-source-password").unwrap();
        for n in 0..good.len() {
            let Some(cut) = good.get(..n) else { continue };
            // Cut inside the last part, it can still be a (shorter) hash.
            if let Ok(h) = Hashed::parse(cut) {
                assert!(!h.verify(b"a-long-source-password"), "{n}");
            }
        }
        let with = |from: &str, to: &str| {
            let text = good.replace(from, to);
            assert_ne!(text, good);
            Hashed::parse(&text).unwrap_err()
        };
        assert_eq!(with("argon2id", "argon2i"), HashError::NotAHash);
        assert_eq!(with("v=19", "v=16"), HashError::Damaged);
        assert_eq!(with("v=19$", ""), HashError::Damaged);
        for (from, to) in [
            ("m=19456", "m=4095"),
            ("m=19456", "m=65537"),
            ("m=19456", "m=4294967295"),
            ("t=2", "t=11"),
            ("t=2", "t=0"),
            ("p=1", "p=9"),
            ("p=1", "p=0"),
        ] {
            assert_eq!(with(from, to), HashError::Cost, "{to}");
        }
        for text in ["", "$", "hunter2-and-more", "$argon2id$", "$argon2id$$$$$"] {
            let e = Hashed::parse(text).unwrap_err().to_string();
            assert!(!e.contains("hunter2"), "{e}");
        }
    }
}
