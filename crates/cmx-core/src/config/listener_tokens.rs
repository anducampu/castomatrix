//! `[listener_tokens]`: what signed listener tokens are checked with (spec "Signed listener tokens"),
//! public keys and the mounts they can open. The check itself is in `cmx-auth`.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use super::Duration;
use crate::path::check_path;

/// Longest key ID, in bytes.
pub const MAX_KEY_ID: usize = 64;
/// Most keys.
pub const MAX_KEYS: usize = 100;
/// Longest audience, in bytes.
pub const MAX_AUDIENCE: usize = 255;
/// Longest `max_ttl`. For a link that has to work longer there are other ways to log in.
pub const MAX_TTL: Duration = Duration::from_secs(7 * 86_400);

/// `[listener_tokens]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerTokensConfig {
    /// The `aud` that tokens for this server have.
    pub audience: String,
    /// How far ahead a token's `exp` may be.
    #[serde(default = "default_ttl")]
    pub max_ttl: Duration,
    /// `[[listener_tokens.key]]`.
    #[serde(default, rename = "key")]
    pub keys: Vec<ListenerKey>,
}

fn default_ttl() -> Duration {
    Duration::from_secs(15 * 60)
}

/// `[[listener_tokens.key]]`: one that may sign tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerKey {
    /// The `kid` of its tokens.
    pub id: String,
    /// The `alg` of its tokens.
    pub algorithm: Algorithm,
    /// The public half.
    pub public_key: PublicKey,
    /// The most its tokens can open. Default: every mount that takes tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mounts: Option<Vec<MountPattern>>,
}

impl ListenerKey {
    /// Whether its tokens can open this mount, if they name it.
    pub fn may_open(&self, mount: &str) -> bool {
        self.mounts
            .as_ref()
            .is_none_or(|m| m.iter().any(|p| p.contains(mount)))
    }

    /// Whether it can still open all that `old` could.
    pub(super) fn covers(&self, old: &Self) -> bool {
        match (&self.mounts, &old.mounts) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(new), Some(old)) => old.iter().all(|o| new.iter().any(|n| n.covers(o))),
        }
    }
}

impl ListenerTokensConfig {
    /// What is wrong with it, if anything.
    pub(super) fn problem(&self) -> Option<String> {
        let wrong = |text: String| Some(format!("listener_tokens: {text}"));
        if self.audience.is_empty()
            || self.audience.len() > MAX_AUDIENCE
            || self.audience.chars().any(char::is_control)
        {
            return wrong(format!(
                "audience must have 1 to {MAX_AUDIENCE} bytes and no control characters"
            ));
        }
        if self.max_ttl < Duration::from_secs(1) || self.max_ttl > MAX_TTL {
            return wrong(format!("max_ttl must be between 1s and {MAX_TTL}"));
        }
        if self.keys.is_empty() || self.keys.len() > MAX_KEYS {
            return wrong(format!(
                "1 to {MAX_KEYS} [[listener_tokens.key]] blocks are needed (castomatrix keygen makes one)"
            ));
        }
        for (i, key) in self.keys.iter().enumerate() {
            if !is_key_id(&key.id) {
                return wrong(format!(
                    "key[{i}]: an id has 1 to {MAX_KEY_ID} letters, digits, '_', '-' and '.'"
                ));
            }
            let id = &key.id;
            if self.keys.iter().take(i).any(|k| k.id == *id) {
                return wrong(format!("the key id {id} is there twice"));
            }
            let is = key.public_key.algorithm();
            if is != key.algorithm {
                return wrong(format!(
                    "key {id}: algorithm is {}, but its public_key is for {}",
                    key.algorithm.as_str(),
                    is.as_str()
                ));
            }
            if key.mounts.as_ref().is_some_and(Vec::is_empty) {
                return wrong(format!(
                    "key {id}: with mounts = [] it opens nothing; leave mounts out for no limit"
                ));
            }
        }
        None
    }
}

/// How a key signs. Each key has one: a token can't choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    /// Ed25519.
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// ECDSA on P-256 with SHA-256, for platforms without Ed25519.
    #[serde(rename = "ES256")]
    Es256,
}

impl Algorithm {
    /// The name in the config and in a token's header.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es256 => "ES256",
        }
    }

    /// What comes before the key itself in a `SubjectPublicKeyInfo`: always the same bytes
    /// (RFC 8410 section 4; RFC 5480 section 2, with the point uncompressed).
    fn prefix(self) -> &'static [u8] {
        match self {
            Self::EdDsa => &[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ],
            Self::Es256 => &[
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
            ],
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::EdDsa => 32,
            Self::Es256 => 65,
        }
    }
}

/// Why a text is not a public key. Never quotes it: it may be the private one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The wrong half of the pair.
    #[error(
        "this is a private key: it belongs only where the tokens are signed (castomatrix keygen prints the public one)"
    )]
    Private,
    /// Anything else.
    #[error("not the public key of an Ed25519 or P-256 pair, in PEM or as its base64")]
    NotAKey,
}

/// The public half of a signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey {
    algorithm: Algorithm,
    /// Ed25519: 32 bytes. P-256: the point, uncompressed.
    bytes: Vec<u8>,
}

impl PublicKey {
    /// From the key alone, as a cryptography library gives it.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, KeyError> {
        let form = algorithm == Algorithm::EdDsa || bytes.first() == Some(&4);
        if bytes.len() != algorithm.key_len() || !form {
            return Err(KeyError::NotAKey);
        }
        Ok(Self {
            algorithm,
            bytes: bytes.to_vec(),
        })
    }

    /// The algorithm it is for.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The key alone.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// As a `SubjectPublicKeyInfo` (DER).
    pub fn to_der(&self) -> Vec<u8> {
        [self.algorithm.prefix(), &self.bytes].concat()
    }
}

impl FromStr for PublicKey {
    type Err = KeyError;

    /// PEM, or only what is between its first and last line.
    fn from_str(text: &str) -> Result<Self, KeyError> {
        if text.contains("PRIVATE") {
            return Err(KeyError::Private);
        }
        let text = text.trim();
        let inner = match text.strip_prefix("-----BEGIN PUBLIC KEY-----") {
            Some(rest) => rest
                .strip_suffix("-----END PUBLIC KEY-----")
                .ok_or(KeyError::NotAKey)?,
            None => text,
        };
        let inner: String = inner.split_ascii_whitespace().collect();
        let der = STANDARD.decode(inner).map_err(|_| KeyError::NotAKey)?;
        // PKCS#8 (RFC 5958) and SEC 1 private keys start with a version number.
        let content = match der.as_slice() {
            [0x30, 0x81, _, rest @ ..] => rest,
            [0x30, _, rest @ ..] => rest,
            _ => return Err(KeyError::NotAKey),
        };
        if content.starts_with(&[0x02, 0x01]) {
            return Err(KeyError::Private);
        }
        [Algorithm::EdDsa, Algorithm::Es256]
            .into_iter()
            .find_map(|a| Some((a, der.strip_prefix(a.prefix())?)))
            .ok_or(KeyError::NotAKey)
            .and_then(|(a, bytes)| Self::from_bytes(a, bytes))
    }
}

impl fmt::Display for PublicKey {
    /// The form for the config: one line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&STANDARD.encode(self.to_der()))
    }
}

/// Not a mount or a group of mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected a mount (/live) or everything below a path (/premium/*)")]
pub struct PatternError;

/// Mounts that a token or a key is for: one, or all below a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum MountPattern {
    /// `/live`.
    One(Box<str>),
    /// `/premium/*`, kept as `/premium/`: at any depth, but not `/premium` itself.
    Below(Box<str>),
}

impl MountPattern {
    /// Whether the mount `path` is one of them.
    pub fn contains(&self, path: &str) -> bool {
        match self {
            Self::One(p) => **p == *path,
            Self::Below(p) => path.starts_with(&**p),
        }
    }

    /// Whether all of `other` are among them.
    pub fn covers(&self, other: &Self) -> bool {
        match other {
            Self::One(p) => self.contains(p),
            Self::Below(q) => matches!(self, Self::Below(p) if q.starts_with(&**p)),
        }
    }
}

impl FromStr for MountPattern {
    type Err = PatternError;

    fn from_str(text: &str) -> Result<Self, PatternError> {
        let (path, below) = match text.strip_suffix("/*") {
            Some(path) => (path, true),
            None => (text, false),
        };
        let all = below && path.is_empty();
        if !all && (path == "/" || check_path(path).is_err()) {
            return Err(PatternError);
        }
        Ok(if below {
            Self::Below(format!("{path}/").into())
        } else {
            Self::One(path.into())
        })
    }
}

impl fmt::Display for MountPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::One(p) => f.write_str(p),
            Self::Below(p) => write!(f, "{p}*"),
        }
    }
}

impl TryFrom<String> for PublicKey {
    type Error = KeyError;
    fn try_from(text: String) -> Result<Self, KeyError> {
        text.parse()
    }
}

impl From<PublicKey> for String {
    fn from(key: PublicKey) -> Self {
        key.to_string()
    }
}

impl TryFrom<String> for MountPattern {
    type Error = PatternError;
    fn try_from(text: String) -> Result<Self, PatternError> {
        text.parse()
    }
}

impl From<MountPattern> for String {
    fn from(pattern: MountPattern) -> Self {
        pattern.to_string()
    }
}

/// Whether `id` can be a key's ID: it goes into logs, config and tokens as it is.
pub fn is_key_id(id: &str) -> bool {
    (1..=MAX_KEY_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8410 section 10.1 and 10.3.
    const ED: &str = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    const ED_PRIVATE: &str = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";

    #[test]
    fn public_keys_in_pem_or_without_its_lines() {
        let key: PublicKey = ED.parse().unwrap();
        assert_eq!(key.algorithm(), Algorithm::EdDsa);
        assert_eq!(key.to_string(), ED);
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{ED}\n-----END PUBLIC KEY-----\n");
        assert_eq!(pem.parse(), Ok(key.clone()));
        assert_eq!(
            PublicKey::from_bytes(Algorithm::EdDsa, key.as_bytes()),
            Ok(key)
        );

        let point = [&[4][..], &[7; 64]].concat();
        let key = PublicKey::from_bytes(Algorithm::Es256, &point).unwrap();
        assert_eq!(key.to_string().parse(), Ok(key));
        // Compressed, or for the other algorithm.
        assert!(PublicKey::from_bytes(Algorithm::Es256, &[2; 33]).is_err());
        assert!(PublicKey::from_bytes(Algorithm::EdDsa, &point).is_err());
    }

    #[test]
    fn a_private_key_is_named_and_not_shown() {
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{ED_PRIVATE}\n-----END PRIVATE KEY-----");
        for private in [ED_PRIVATE, &pem] {
            let e = private.parse::<PublicKey>().unwrap_err();
            assert_eq!(e, KeyError::Private);
            assert!(!e.to_string().contains("MC4C"));
        }
        for bad in [
            "",
            "MA==",
            "A",
            "not a key",
            &ED[..40],
            &format!("{ED}AAAA"),
        ] {
            assert_eq!(bad.parse::<PublicKey>(), Err(KeyError::NotAKey), "{bad}");
        }
    }

    #[test]
    fn patterns_end_at_a_slash() {
        let p = |t: &str| t.parse::<MountPattern>().unwrap();
        let below = p("/premium/*");
        for (path, is) in [
            ("/premium/live", true),
            ("/premium/a/b", true),
            ("/premium", false),
            ("/premiumx", false),
            ("/premiumx/live", false),
            ("/other", false),
        ] {
            assert_eq!(below.contains(path), is, "{path}");
        }
        assert!(p("/live").contains("/live") && !p("/live").contains("/live/hq"));
        assert!(p("/*").contains("/live") && p("/*").covers(&below));
        assert!(below.covers(&p("/premium/a/*")) && below.covers(&p("/premium/a")));
        assert!(!p("/premium/a/*").covers(&below) && !p("/premium/a").covers(&p("/premium/a/*")));
        for text in ["/live", "/premium/*", "/*"] {
            assert_eq!(p(text).to_string(), text);
        }
        for bad in [
            "", "*", "/", "live", "/a*", "/*/b", "/a/", "/a//*", "//*", "/../*", "/a b", "/a/**",
        ] {
            assert!(bad.parse::<MountPattern>().is_err(), "{bad}");
        }
    }
}
