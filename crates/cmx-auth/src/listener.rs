//! Signed listener tokens (docs/SPEC.md "Signed listener tokens"): JSON Web Tokens that a
//! platform's backend signs, and that open private mounts. No I/O and no clock: whoever asks says
//! what time it is.
//!
//! - The key decides about the algorithm, never the token.
//! - Nothing that a token says is looked at before its signature is right, but for the key's ID.
//! - A limit that can't be kept refuses the token.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair, ParsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cmx_core::config::listener_tokens::{Algorithm, MountPattern, PublicKey};
use cmx_core::config::{Cidr, ListenerTokensConfig, MAX_STREAMS, TierConfig};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::revoked::{Mark, Revoked, Signed};
use crate::tier::{Client, InTier, Tiers};

/// Longest token, in bytes.
pub const MAX_TOKEN: usize = 4096;
/// How far the clocks of the platform and of this server may differ, in seconds.
pub const LEEWAY: u64 = 60;
/// Mounts one token may name.
pub const MAX_MOUNTS: usize = 100;
/// Addresses and networks one token may name.
pub const MAX_NETWORKS: usize = 20;
/// Longest `sub` and `jti`, in bytes.
pub const MAX_ID: usize = 128;

/// A key whose tokens are good here.
pub struct Key {
    id: Box<str>,
    public: PublicKey,
    /// The most its tokens can open; `None`: every mount that takes tokens.
    mounts: Option<Vec<MountPattern>>,
    decoding: DecodingKey,
    /// How many [`Grant`]s there are, one for each client. The same after a reload.
    clients: Arc<AtomicUsize>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key").field("id", &self.id).finish()
    }
}

/// Bytes of the right length that are no point on the curve: no signature could ever match.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("listener_tokens: the public key of {0} can't be used: it is damaged")]
pub struct DamagedKey(String);

impl Key {
    /// A key from the config.
    pub fn new(
        id: &str,
        public: PublicKey,
        mounts: Option<Vec<MountPattern>>,
    ) -> Result<Self, DamagedKey> {
        let bytes = public.as_bytes();
        let (parsed, decoding) = match public.algorithm() {
            Algorithm::EdDsa => (
                ParsedPublicKey::new(&ED25519, bytes),
                DecodingKey::from_ed_der(bytes),
            ),
            Algorithm::Es256 => (
                ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, bytes),
                DecodingKey::from_ec_der(bytes),
            ),
        };
        parsed.map_err(|_| DamagedKey(id.to_owned()))?;
        Ok(Self {
            id: id.into(),
            public,
            mounts,
            decoding,
            clients: Arc::default(),
        })
    }

    /// Its ID, a token's `kid`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether its tokens can open this mount, if they name it.
    pub fn may_open(&self, mount: &str) -> bool {
        self.mounts
            .as_ref()
            .is_none_or(|m| m.iter().any(|p| p.contains(mount)))
    }
}

/// What `[listener_tokens]` says: whose tokens are good here.
#[derive(Debug, Default)]
pub struct Keys {
    audience: Box<str>,
    max_ttl: u64,
    by_id: HashMap<Box<str>, Arc<Key>>,
    tiers: Tiers,
    /// The same after a reload.
    revoked: Arc<Revoked>,
}

impl Keys {
    /// From the config. A key of `old` that is still the same keeps its clients.
    pub fn load(
        config: Option<&ListenerTokensConfig>,
        tiers: &[TierConfig],
        old: Option<&Self>,
    ) -> Result<Self, DamagedKey> {
        let tiers = Tiers::load(tiers, old.map(|o| &o.tiers));
        let revoked = old.map(|o| Arc::clone(&o.revoked)).unwrap_or_default();
        let Some(config) = config else {
            return Ok(Self {
                tiers,
                revoked,
                ..Self::default()
            });
        };
        let mut by_id = HashMap::new();
        for k in &config.keys {
            let mut key = Key::new(&k.id, k.public_key.clone(), k.mounts.clone())?;
            if let Some(same) = old.and_then(|o| o.same(&key)) {
                key.clients = Arc::clone(&same.clients);
            }
            by_id.insert(k.id.as_str().into(), Arc::new(key));
        }
        Ok(Self {
            audience: config.audience.as_str().into(),
            max_ttl: config.max_ttl.as_std().as_secs(),
            by_id,
            tiers,
            revoked,
        })
    }

    /// The tiers of the same config.
    pub fn tiers(&self) -> &Tiers {
        &self.tiers
    }

    /// Users and tokens whose streams were ended.
    pub fn revoked(&self) -> &Arc<Revoked> {
        &self.revoked
    }

    fn is_revoked(&self, grant: &Grant, mount: &str, now: u64) -> bool {
        let signed = Signed {
            sub: grant.subject(),
            jti: grant.id(),
            issued: grant.issued,
            mark: grant.mark,
        };
        self.revoked.refuses(signed, mount, now, self.max_ttl)
    }

    fn same(&self, key: &Key) -> Option<&Arc<Key>> {
        self.by_id.get(&key.id).filter(|k| k.public == key.public)
    }

    /// Checks a token that a client at this address (`None`: it has none) sent for `mount`.
    pub fn admit(
        &self,
        token: &[u8],
        mount: &str,
        client: Option<IpAddr>,
        now: u64,
    ) -> Result<Grant, Refused> {
        let grant = self.check(token, client, now)?;
        if grant.key.may_open(mount) && self.names(&grant, mount) {
            return if self.is_revoked(&grant, mount, now) {
                Err(Refused::Revoked)
            } else {
                Ok(grant)
            };
        }
        let unknown = grant.tier.as_ref().is_some_and(|t| !t.is_known());
        Err(if unknown {
            Refused::Tier
        } else {
            Refused::Mount
        })
    }

    /// Checks a token, whatever mounts it is for. Not whether it was revoked: that is a matter of the mount.
    pub fn check(&self, token: &[u8], client: Option<IpAddr>, now: u64) -> Result<Grant, Refused> {
        let rules = Rules {
            audience: &self.audience,
            max_ttl: self.max_ttl,
            now,
        };
        let mark = self.revoked.mark();
        let mut grant = check(token, |id| self.by_id.get(id).cloned(), rules)?;
        grant.mark = mark;
        if let Some(tier) = &mut grant.tier {
            *tier = self.tiers.join(tier.name());
            if !tier.is_known() && grant.mounts.is_empty() {
                return Err(Refused::Tier);
            }
        }
        if grant.is_for(client) {
            Ok(grant)
        } else {
            Err(Refused::Address)
        }
    }

    /// Whether who came with this may have what `mount` sends, here or after a reload. Not whether it
    /// has expired: that counts when somebody connects. But whether it was revoked.
    pub fn still_opens(&self, grant: &Grant, mount: &str, now: u64) -> bool {
        self.same(&grant.key).is_some_and(|k| k.may_open(mount))
            && self.names(grant, mount)
            && !self.is_revoked(grant, mount, now)
    }

    /// Whether the token says that it is for this mount, itself or through its tier.
    fn names(&self, grant: &Grant, mount: &str) -> bool {
        let tier = grant.tier.as_ref();
        grant.names(mount) || tier.is_some_and(|t| self.tiers.opens(t.name(), mount))
    }

    /// How many clients are here with tokens of this key.
    pub fn clients(&self, id: &str) -> usize {
        self.by_id
            .get(id)
            .map_or(0, |k| k.clients.load(Ordering::Relaxed))
    }
}

/// What every token is held against.
#[derive(Debug, Clone, Copy)]
pub struct Rules<'a> {
    /// The `aud` it must have.
    pub audience: &'a str,
    /// How long it may still be good for, in seconds.
    pub max_ttl: u64,
    /// The time, in seconds since 1970.
    pub now: u64,
}

/// Why a token is not taken. For the log: the client gets one answer for all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Refused {
    /// Not a token at all.
    #[error("not a readable token")]
    Unreadable,
    /// Its `kid` is missing or not in the config.
    #[error("unknown key ID")]
    UnknownKey,
    /// Changed, signed with another key or another algorithm.
    #[error("wrong signature")]
    Signature,
    /// A claim is missing or can't be understood.
    #[error("claim {0}: missing or not valid")]
    Claim(&'static str),
    /// Its `tier` is not in the config.
    #[error("claim tier: there is no such [[tier]]")]
    Tier,
    /// For another service.
    #[error("for another audience")]
    Audience,
    /// Too late.
    #[error("expired")]
    Expired,
    /// Too early (`nbf`), or signed in the future (`iat`).
    #[error("not valid yet")]
    NotYet,
    /// `exp` is further ahead than `max_ttl` allows, now or when it was signed (`iat`).
    #[error("valid for longer than max_ttl")]
    TooLong,
    /// For another mount, or the key isn't for this one.
    #[error("not for this mount")]
    Mount,
    /// Bound to another address.
    #[error("not for this address")]
    Address,
    /// The streams of its user, or its own, were ended since.
    #[error("revoked")]
    Revoked,
}

impl Refused {
    /// Whether this may be somebody trying. The others were signed by the platform: a player with
    /// yesterday's link is no attacker.
    pub fn is_guess(self) -> bool {
        matches!(self, Self::Unreadable | Self::UnknownKey | Self::Signature)
    }

    /// A word for the audit log.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable_token",
            Self::UnknownKey => "unknown_key",
            Self::Signature => "wrong_signature",
            Self::Claim(_) => "bad_claim",
            Self::Tier => "unknown_tier",
            Self::Audience => "wrong_audience",
            Self::Expired => "expired_token",
            Self::NotYet => "not_valid_yet",
            Self::TooLong => "valid_too_long",
            Self::Mount => "wrong_mount",
            Self::Address => "wrong_address",
            Self::Revoked => "revoked_token",
        }
    }
}

/// What a token with a right signature gives.
#[derive(Debug)]
pub struct Grant {
    key: Arc<Key>,
    _client: Client,
    subject: Option<Box<str>>,
    id: Option<Box<str>>,
    mounts: Vec<MountPattern>,
    /// Empty: from anywhere.
    networks: Vec<Cidr>,
    expires: u64,
    /// `iat`.
    issued: Option<u64>,
    /// When its client came.
    mark: Mark,
    session_ttl: Option<Duration>,
    tier: Option<InTier>,
    max_streams: Option<u32>,
}

impl Grant {
    /// The key it was signed with.
    pub fn key(&self) -> &Arc<Key> {
        &self.key
    }

    /// The platform's ID of the user (`sub`).
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// The token's own ID (`jti`).
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// When it ends, in seconds since 1970.
    pub fn expires(&self) -> u64 {
        self.expires
    }

    /// How long until it can't be used to start any more, which is the minute by which clocks may differ
    /// after [`Self::expires`].
    pub fn time_left(&self, now: u64) -> Duration {
        Duration::from_secs(self.expires.saturating_add(LEEWAY).saturating_sub(now))
    }

    /// The longest that one connection may last.
    pub fn session_ttl(&self) -> Option<Duration> {
        self.session_ttl
    }

    /// The platform's plan for the user, a `[[tier]]` of the config.
    pub fn tier(&self) -> Option<&str> {
        self.tier.as_ref().map(InTier::name)
    }

    /// How many streams the user may play at once. Then there is a [`Self::subject`].
    pub fn max_streams(&self) -> Option<u32> {
        self.max_streams
    }

    /// Whether its list of mounts has this one. What its tier opens, only [`Keys`] know.
    pub fn opens(&self, mount: &str) -> bool {
        self.key.may_open(mount) && self.names(mount)
    }

    fn names(&self, mount: &str) -> bool {
        self.mounts.iter().any(|p| p.contains(mount))
    }

    /// Whether it is good from this address (`None`: a client without one).
    pub fn is_for(&self, client: Option<IpAddr>) -> bool {
        self.networks.is_empty()
            || client.is_some_and(|ip| self.networks.iter().any(|n| n.contains(ip)))
    }
}

/// A claim that is one thing or a list of them.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(one) => vec![one],
            Self::Many(many) => many,
        }
    }
}

/// The claims as they come. Any JSON is taken at first, so that the log can name the claim that
/// is wrong. One that is there twice is an error, and `null` is the same as missing.
#[derive(Debug, Deserialize)]
struct Claims {
    aud: Option<serde_json::Value>,
    exp: Option<serde_json::Value>,
    nbf: Option<serde_json::Value>,
    iat: Option<serde_json::Value>,
    sub: Option<serde_json::Value>,
    jti: Option<serde_json::Value>,
    mounts: Option<serde_json::Value>,
    ip: Option<serde_json::Value>,
    cidr: Option<serde_json::Value>,
    tier: Option<serde_json::Value>,
    max_streams: Option<serde_json::Value>,
    session_ttl: Option<serde_json::Value>,
}

/// A time (RFC 7519 "NumericDate"): seconds since 1970, maybe with a fraction, which is dropped.
fn time(claim: &serde_json::Value) -> Option<u64> {
    claim.as_u64().or_else(|| {
        let t = claim.as_f64()?;
        // Up to here every whole number has a value of its own.
        (0.0..9_007_199_254_740_992.0)
            .contains(&t)
            .then_some(t as u64)
    })
}

/// The longest time for one connection, from whole seconds. More than a year is a year.
pub fn session_time(seconds: &serde_json::Value) -> Option<Duration> {
    const YEAR: u64 = 365 * 24 * 3600;
    let seconds = seconds.as_u64().filter(|s| *s > 0)?;
    Some(Duration::from_secs(seconds.min(YEAR)))
}

/// The most streams at once for one user, from a whole number.
pub fn stream_limit(claim: &serde_json::Value) -> Option<u32> {
    let most = u32::try_from(claim.as_u64()?).ok()?;
    (1..=MAX_STREAMS).contains(&most).then_some(most)
}

fn texts(claim: serde_json::Value, most: usize) -> Option<Vec<String>> {
    let texts = serde_json::from_value::<OneOrMany<String>>(claim)
        .ok()?
        .into_vec();
    (1..=most).contains(&texts.len()).then_some(texts)
}

/// `sub`, `jti` and `tier` go into lists and logs.
fn id(claim: Option<serde_json::Value>, name: &'static str) -> Result<Option<Box<str>>, Refused> {
    match claim {
        None => Ok(None),
        Some(serde_json::Value::String(s))
            if (1..=MAX_ID).contains(&s.len()) && !s.chars().any(char::is_control) =>
        {
            Ok(Some(s.into()))
        }
        Some(_) => Err(Refused::Claim(name)),
    }
}

/// Checks a token, but for the mount and the address: see [`Grant::opens`] and [`Grant::is_for`].
pub fn check(
    token: &[u8],
    key: impl FnOnce(&str) -> Option<Arc<Key>>,
    rules: Rules<'_>,
) -> Result<Grant, Refused> {
    if token.len() > MAX_TOKEN {
        return Err(Refused::Unreadable);
    }
    let header = jsonwebtoken::decode_header(token).map_err(|_| Refused::Unreadable)?;
    let key = header
        .kid
        .as_deref()
        .and_then(key)
        .ok_or(Refused::UnknownKey)?;
    let claims = claims(token, &key)?;

    let tier = id(claims.tier, "tier")?;
    let max_streams = match &claims.max_streams {
        None => None,
        // Else nobody could say whose streams to count.
        Some(_) if claims.sub.is_none() => return Err(Refused::Claim("sub")),
        Some(v) => Some(stream_limit(v).ok_or(Refused::Claim("max_streams"))?),
    };
    let session_ttl = match &claims.session_ttl {
        None => None,
        Some(v) => Some(session_time(v).ok_or(Refused::Claim("session_ttl"))?),
    };
    let audiences = claims
        .aud
        .and_then(|a| texts(a, MAX_MOUNTS))
        .ok_or(Refused::Claim("aud"))?;
    if !audiences.iter().any(|a| a == rules.audience) {
        return Err(Refused::Audience);
    }
    let expires = claims
        .exp
        .as_ref()
        .and_then(time)
        .ok_or(Refused::Claim("exp"))?;
    if expires.saturating_add(LEEWAY) <= rules.now {
        return Err(Refused::Expired);
    }
    if expires.saturating_sub(rules.now) > rules.max_ttl.saturating_add(LEEWAY) {
        return Err(Refused::TooLong);
    }
    if let Some(from) = &claims.nbf {
        let from = time(from).ok_or(Refused::Claim("nbf"))?;
        if from > rules.now.saturating_add(LEEWAY) {
            return Err(Refused::NotYet);
        }
    }
    let issued = match &claims.iat {
        None => None,
        Some(at) => Some(time(at).ok_or(Refused::Claim("iat"))?),
    };
    if let Some(at) = issued {
        // It would look newer than any revocation.
        if at > rules.now.saturating_add(LEEWAY) {
            return Err(Refused::NotYet);
        }
        // It would be good again long after a revocation is forgotten.
        if expires.saturating_sub(at) > rules.max_ttl.saturating_add(LEEWAY) {
            return Err(Refused::TooLong);
        }
    }
    let mounts = match claims.mounts {
        None if tier.is_some() => Vec::new(),
        mounts => mounts
            .and_then(|m| texts(m, MAX_MOUNTS))
            .and_then(|m| m.iter().map(|p| p.parse().ok()).collect())
            .ok_or(Refused::Claim("mounts"))?,
    };
    let mut networks = Vec::new();
    for (claim, name) in [(claims.ip, "ip"), (claims.cidr, "cidr")] {
        let Some(claim) = claim else { continue };
        let all = texts(claim, MAX_NETWORKS).ok_or(Refused::Claim(name))?;
        for text in &all {
            // An `ip` with a mask is a mistake in one of the two.
            let network: Option<Cidr> = (name == "cidr" || !text.contains('/'))
                .then(|| text.parse().ok())
                .flatten();
            networks.push(network.ok_or(Refused::Claim(name))?);
        }
    }
    Ok(Grant {
        subject: id(claims.sub, "sub")?,
        id: id(claims.jti, "jti")?,
        _client: Client::new(&key.clients),
        key,
        mounts,
        networks,
        expires,
        issued,
        mark: Mark::default(),
        session_ttl,
        tier: tier.map(|name| Tiers::default().join(&name)),
        max_streams,
    })
}

/// The claims of a token that was signed with `key`.
fn claims(token: &[u8], key: &Key) -> Result<Claims, Refused> {
    // Only the signature: times and audience are checked above, with the caller's clock.
    let mut only = Validation::new(match key.public.algorithm() {
        Algorithm::EdDsa => jsonwebtoken::Algorithm::EdDSA,
        Algorithm::Es256 => jsonwebtoken::Algorithm::ES256,
    });
    only.required_spec_claims.clear();
    only.validate_exp = false;
    only.validate_nbf = false;
    only.validate_aud = false;
    match jsonwebtoken::decode::<Claims>(token, &key.decoding, &only) {
        Ok(data) => Ok(data.claims),
        Err(e) => Err(match e.kind() {
            ErrorKind::InvalidSignature | ErrorKind::InvalidAlgorithm => Refused::Signature,
            // The header was readable, and the payload is read after the signature.
            ErrorKind::Json(_) => Refused::Claim("set"),
            _ => Refused::Unreadable,
        }),
    }
}

/// Why a private key can't be read. Never quotes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PrivateKeyError {
    /// Another form of private key.
    #[error(
        "not a private key as castomatrix keygen writes it (PEM, \"BEGIN PRIVATE KEY\"); openssl pkcs8 -topk8 -nocrypt converts others"
    )]
    Form,
    /// RSA, another curve, or damaged.
    #[error("not an Ed25519 or P-256 private key")]
    Kind,
    /// The system gave no random numbers, or a signature failed.
    #[error("the cryptography library failed")]
    Library,
}

/// The private half. Only for `castomatrix keygen` and `token issue`: the server never has one.
pub struct PrivateKey {
    /// PKCS#8.
    der: Vec<u8>,
    public: PublicKey,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const END: &str = "-----END PRIVATE KEY-----";

impl PrivateKey {
    /// A new pair.
    pub fn generate(algorithm: Algorithm) -> Result<Self, PrivateKeyError> {
        let random = SystemRandom::new();
        let der = match algorithm {
            // Version 1, without the public key: OpenSSL, and with it PHP and Node, read no other.
            Algorithm::EdDsa => Ed25519KeyPair::generate_pkcs8v1(&random),
            Algorithm::Es256 => {
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            }
        };
        Self::from_der(der.map_err(|_| PrivateKeyError::Library)?.as_ref())
    }

    fn from_der(der: &[u8]) -> Result<Self, PrivateKeyError> {
        let public = if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            PublicKey::from_bytes(Algorithm::EdDsa, pair.public_key().as_ref())
        } else {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
                .map_err(|_| PrivateKeyError::Kind)?;
            PublicKey::from_bytes(Algorithm::Es256, pair.public_key().as_ref())
        };
        Ok(Self {
            der: der.to_vec(),
            public: public.map_err(|_| PrivateKeyError::Kind)?,
        })
    }

    /// Reads what [`Self::to_pem`] writes.
    pub fn from_pem(text: &str) -> Result<Self, PrivateKeyError> {
        let inner = text
            .trim()
            .strip_prefix(BEGIN)
            .and_then(|t| t.strip_suffix(END))
            .ok_or(PrivateKeyError::Form)?;
        let inner: String = inner.split_ascii_whitespace().collect();
        let der = STANDARD.decode(inner).map_err(|_| PrivateKeyError::Form)?;
        Self::from_der(&der)
    }

    /// As PEM, for a file that nobody else can read.
    pub fn to_pem(&self) -> String {
        let text = STANDARD.encode(&self.der);
        let mut pem = format!("{BEGIN}\n");
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let (line, more) = rest.split_at(rest.len().min(64));
            pem.push_str(line);
            pem.push('\n');
            rest = more;
        }
        pem + END + "\n"
    }

    /// The half for the server.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The ID it has unless somebody gives it another: the same each time, from the public key.
    pub fn default_id(&self) -> String {
        let hash = digest(&SHA256, &self.public.to_der());
        let hex = hash.as_ref().iter().take(4).map(|b| format!("{b:02x}"));
        format!("k_{}", hex.collect::<String>())
    }

    /// Signs `claims`, as a platform's backend does.
    pub fn sign(&self, key_id: &str, claims: &impl Serialize) -> Result<String, PrivateKeyError> {
        let (algorithm, key) = match self.public.algorithm() {
            Algorithm::EdDsa => (
                jsonwebtoken::Algorithm::EdDSA,
                EncodingKey::from_ed_der(&self.der),
            ),
            Algorithm::Es256 => (
                jsonwebtoken::Algorithm::ES256,
                EncodingKey::from_ec_der(&self.der),
            ),
        };
        let mut header = Header::new(algorithm);
        header.kid = Some(key_id.to_owned());
        jsonwebtoken::encode(&header, claims, &key).map_err(|_| PrivateKeyError::Library)
    }
}

/// A `jti` that no other token has.
pub fn new_id() -> Result<String, PrivateKeyError> {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| PrivateKeyError::Library)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revoked::Whom;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    const NOW: u64 = 1_800_000_000;
    const ALL: [Algorithm; 2] = [Algorithm::EdDsa, Algorithm::Es256];

    fn rules() -> Rules<'static> {
        Rules {
            audience: "radio.example",
            max_ttl: 900,
            now: NOW,
        }
    }

    fn good() -> Value {
        json!({"aud": "radio.example", "exp": NOW + 600, "sub": "u123", "jti": "t1", "mounts": ["/premium/live"]})
    }

    fn with(name: &str, value: Value) -> Value {
        let mut claims = good();
        claims[name] = value;
        claims
    }

    fn known(pair: &PrivateKey) -> Arc<Key> {
        Arc::new(Key::new("k1", pair.public().clone(), None).unwrap())
    }

    fn checked(token: &str, key: &Arc<Key>) -> Result<Grant, Refused> {
        let find = |id: &str| (id == key.id()).then(|| Arc::clone(key));
        check(token.as_bytes(), find, rules())
    }

    /// Any header and payload, really signed.
    fn signed(pair: &PrivateKey, header: &str, payload: &str) -> String {
        let text = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let signature = match pair.public().algorithm() {
            Algorithm::EdDsa => Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pair.der)
                .unwrap()
                .sign(text.as_bytes()),
            Algorithm::Es256 => {
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pair.der)
                    .unwrap()
                    .sign(&SystemRandom::new(), text.as_bytes())
                    .unwrap()
            }
        };
        format!("{text}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    #[test]
    fn a_good_token_opens_its_mounts() {
        for algorithm in ALL {
            let pair = PrivateKey::generate(algorithm).unwrap();
            let key = known(&pair);
            let grant = checked(&pair.sign("k1", &good()).unwrap(), &key).unwrap();
            assert_eq!((grant.subject(), grant.id()), (Some("u123"), Some("t1")));
            assert_eq!(grant.expires(), NOW + 600);
            assert!(Arc::ptr_eq(grant.key(), &key));
            assert!(grant.opens("/premium/live") && !grant.opens("/premium"));
            assert!(grant.is_for(None));

            let below = with("mounts", json!("/premium/*"));
            let token = pair.sign("k1", &below).unwrap();
            assert!(checked(&token, &key).unwrap().opens("/premium/b/c"));
            // The key may be for less than the token says.
            let less = Some(vec!["/premium/b/*".parse().unwrap()]);
            let key = Arc::new(Key::new("k1", pair.public().clone(), less).unwrap());
            let grant = checked(&token, &key).unwrap();
            assert!(grant.opens("/premium/b/c") && !grant.opens("/premium/live"));
        }
    }

    #[test]
    fn a_revoked_user_needs_a_new_token() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let config = ListenerTokensConfig {
            audience: "radio.example".into(),
            max_ttl: cmx_core::config::Duration::from_secs(900),
            keys: vec![cmx_core::config::ListenerKey {
                id: "k1".into(),
                algorithm: pair.public().algorithm(),
                public_key: pair.public().clone(),
                mounts: None,
            }],
        };
        let keys = Keys::load(Some(&config), &[], None).unwrap();
        let token = |iat: Value, jti: &str| {
            let mut claims = with("iat", iat);
            claims["jti"] = json!(jti);
            pair.sign("k1", &claims).unwrap()
        };
        let at = |t: &str, now| {
            let got = keys.admit(t.as_bytes(), "/premium/live", None, now);
            got.map(|_| ()).err()
        };
        let (old, unsaid) = (token(json!(NOW - 9), "t1"), token(Value::Null, "t1"));
        // Its platform's clock is ahead: it looks newer than the revocation.
        let ahead = token(json!(NOW + 30), "t1");
        let here: Vec<_> = [&old, &unsaid, &ahead]
            .iter()
            .map(|t| {
                keys.admit(t.as_bytes(), "/premium/live", None, NOW)
                    .unwrap()
            })
            .collect();
        let add = |whom| keys.revoked().add(whom, None, NOW).unwrap();
        add(Whom::Sub("u123".into()));
        // After a reload too.
        let next = Keys::load(Some(&config), &[], Some(&keys)).unwrap();
        for g in &here {
            assert!(!next.still_opens(g, "/premium/live", NOW), "{g:?}");
        }
        for t in [&old, &unsaid, &token(json!(NOW), "t1")] {
            assert_eq!(at(t, NOW), Some(Refused::Revoked));
        }
        assert!(!Refused::Revoked.is_guess());
        // Without a mount nothing can be said yet.
        assert!(keys.check(old.as_bytes(), None, NOW).is_ok());

        let new = token(json!(NOW + 1), "t2");
        let grant = keys.admit(new.as_bytes(), "/premium/live", None, NOW + 1);
        assert!(next.still_opens(&grant.unwrap(), "/premium/live", NOW + 1));
        add(Whom::Token("t2".into()));
        assert_eq!(at(&new, NOW + 1), Some(Refused::Revoked));
        assert_eq!(at(&token(json!(NOW + 1), "t3"), NOW + 1), None);
    }

    #[test]
    fn each_claim_is_checked() {
        use Refused::{Audience, Claim, Expired, NotYet, TooLong};
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let key = known(&pair);
        let long = "x".repeat(MAX_ID + 1);
        let refused = [
            ("aud", Value::Null, Claim("aud")),
            ("aud", json!(7), Claim("aud")),
            ("aud", json!([]), Claim("aud")),
            ("aud", json!("radio.example.org"), Audience),
            ("aud", json!(["a", "Radio.Example"]), Audience),
            ("exp", Value::Null, Claim("exp")),
            ("exp", json!("1800000600"), Claim("exp")),
            ("exp", json!(-1), Claim("exp")),
            ("exp", json!(1e300), Claim("exp")),
            ("exp", json!(0), Expired),
            ("exp", json!(NOW - LEEWAY), Expired),
            ("exp", json!(NOW + 900 + LEEWAY + 1), TooLong),
            ("exp", json!(u64::MAX), TooLong),
            ("nbf", json!(NOW + LEEWAY + 1), NotYet),
            ("nbf", json!("soon"), Claim("nbf")),
            ("iat", json!("now"), Claim("iat")),
            ("iat", json!(-1), Claim("iat")),
            ("iat", json!(NOW + LEEWAY + 1), NotYet),
            ("iat", json!(NOW - 300 - LEEWAY - 1), TooLong),
            ("iat", json!(0), TooLong),
            ("mounts", Value::Null, Claim("mounts")),
            ("mounts", json!([]), Claim("mounts")),
            ("mounts", json!(["/a", "*"]), Claim("mounts")),
            ("mounts", json!(["/a", 1]), Claim("mounts")),
            ("mounts", json!(vec!["/a"; MAX_MOUNTS + 1]), Claim("mounts")),
            ("sub", json!(123), Claim("sub")),
            ("sub", json!(""), Claim("sub")),
            ("sub", json!("a\nb"), Claim("sub")),
            ("sub", json!(long), Claim("sub")),
            ("jti", json!(["a"]), Claim("jti")),
            ("ip", json!("10.0.0.0/8"), Claim("ip")),
            ("ip", json!([]), Claim("ip")),
            ("cidr", json!("10.0.0.1/8"), Claim("cidr")),
            ("cidr", json!("home"), Claim("cidr")),
            ("tier", json!(""), Claim("tier")),
            ("tier", json!(["gold"]), Claim("tier")),
            ("tier", json!("a\nb"), Claim("tier")),
            ("max_streams", json!(0), Claim("max_streams")),
            ("max_streams", json!(-1), Claim("max_streams")),
            ("max_streams", json!(1.5), Claim("max_streams")),
            ("max_streams", json!("2"), Claim("max_streams")),
            ("max_streams", json!(MAX_STREAMS + 1), Claim("max_streams")),
            ("max_streams", json!(u64::MAX), Claim("max_streams")),
            ("session_ttl", json!("60"), Claim("session_ttl")),
            ("session_ttl", json!(0), Claim("session_ttl")),
            ("session_ttl", json!(1.5), Claim("session_ttl")),
        ];
        for (name, value, why) in refused {
            let token = pair.sign("k1", &with(name, value.clone())).unwrap();
            let got = checked(&token, &key).unwrap_err();
            assert_eq!(got, why, "{name}: {value}");
            assert!(!got.is_guess(), "the platform signed it");
        }
        let taken = [
            ("aud", json!(["other", "radio.example"])),
            ("exp", json!(NOW - LEEWAY + 1)),
            ("exp", json!(NOW + 900 + LEEWAY)),
            ("exp", json!(NOW as f64 + 0.5)),
            ("nbf", json!(NOW + LEEWAY)),
            ("iat", json!(NOW + LEEWAY)),
            ("iat", json!(NOW - 300 - LEEWAY)),
            ("iat", Value::Null),
            ("sub", Value::Null),
            ("tier", Value::Null),
            ("email", json!("nobody reads this")),
        ];
        for (name, value) in taken {
            let token = pair.sign("k1", &with(name, value.clone())).unwrap();
            assert!(checked(&token, &key).is_ok(), "{name}: {value}");
        }
    }

    #[test]
    fn a_token_can_be_for_an_address() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let key = known(&pair);
        let mut claims = with("ip", json!("192.0.2.7"));
        claims["cidr"] = json!(["2001:db8::/32"]);
        let grant = checked(&pair.sign("k1", &claims).unwrap(), &key).unwrap();
        for (ip, is) in [
            ("192.0.2.7", true),
            ("::ffff:192.0.2.7", true),
            ("2001:db8::1", true),
            ("192.0.2.8", false),
            ("2001:db9::1", false),
        ] {
            assert_eq!(grant.is_for(Some(ip.parse().unwrap())), is, "{ip}");
        }
        assert!(!grant.is_for(None));
    }

    #[test]
    fn forgeries_are_refused() {
        let b64 = |t: &str| URL_SAFE_NO_PAD.encode(t);
        let claims = good().to_string();
        for algorithm in ALL {
            let pair = PrivateKey::generate(algorithm).unwrap();
            let other = PrivateKey::generate(algorithm).unwrap();
            let (key, name) = (known(&pair), algorithm.as_str());
            let token = pair.sign("k1", &good()).unwrap();
            let parts: Vec<&str> = token.split('.').collect();
            let refused = |token: &str, why| {
                let got = checked(token, &key).unwrap_err();
                assert_eq!(got, why, "{token}");
                assert!(got.is_guess());
            };
            // Another key under the same ID, and the ID of no key.
            refused(&other.sign("k1", &good()).unwrap(), Refused::Signature);
            refused(&pair.sign("k2", &good()).unwrap(), Refused::UnknownKey);
            let header = format!(r#"{{"alg":"{name}"}}"#);
            refused(&signed(&pair, &header, &claims), Refused::UnknownKey);
            // Other claims under the old signature.
            let more = b64(&with("mounts", json!("/*")).to_string());
            refused(
                &format!("{}.{more}.{}", parts[0], parts[2]),
                Refused::Signature,
            );
            // No signature, whatever it says.
            refused(&format!("{}.{}.", parts[0], parts[1]), Refused::Signature);
            for none in ["none", "None", "NONE"] {
                let header = b64(&format!(r#"{{"alg":"{none}","kid":"k1"}}"#));
                let token = format!("{header}.{}.", parts[1]);
                refused(&token, Refused::Unreadable);
            }
            // The public key as the secret of an HMAC, as text and as bytes.
            for secret in [
                pair.public().as_bytes(),
                &pair.public().to_der(),
                pair.public().to_string().as_bytes(),
            ] {
                let mut header = Header::new(jsonwebtoken::Algorithm::HS256);
                header.kid = Some("k1".into());
                let secret = EncodingKey::from_secret(secret).unwrap();
                let token = jsonwebtoken::encode(&header, &good(), &secret).unwrap();
                refused(&token, Refused::Signature);
            }
            // The other algorithm, really signed with this key.
            let wrong = ALL.iter().find(|a| **a != algorithm).unwrap().as_str();
            let header = format!(r#"{{"alg":"{wrong}","kid":"k1"}}"#);
            refused(&signed(&pair, &header, &claims), Refused::Signature);
            // A key that comes with the token is not used.
            let x = URL_SAFE_NO_PAD.encode(&other.public().as_bytes()[..32]);
            let header = format!(
                r#"{{"alg":"{name}","kid":"k1","jku":"https://evil.example/k","jwk":{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}}}"#
            );
            refused(&signed(&other, &header, &claims), Refused::Signature);
        }
    }

    #[test]
    fn unreadable_ones_too() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let key = known(&pair);
        let token = pair.sign("k1", &good()).unwrap();
        for bad in [
            "",
            ".",
            "..",
            "...",
            "a.b.c",
            "cmxt_7KQ2M9XA_00000000000000000000000000000000",
            &format!("{token}.x"),
            &format!(" {token}"),
            &format!("{token}="),
        ] {
            assert!(checked(bad, &key).unwrap_err().is_guess(), "{bad}");
        }
        let long = pair
            .sign("k1", &with("note", json!("x".repeat(MAX_TOKEN))))
            .unwrap();
        assert_eq!(checked(&long, &key).unwrap_err(), Refused::Unreadable);

        // Signed, but not what it should be.
        let header = r#"{"alg":"EdDSA","kid":"k1"}"#;
        let twice = good().to_string().replacen('{', r#"{"mounts":"/*","#, 1);
        for payload in [&twice, "[]", "7", "{", ""] {
            assert!(
                checked(&signed(&pair, header, payload), &key).is_err(),
                "{payload}"
            );
        }
        // Something that has to be understood, and isn't.
        let crit = r#"{"alg":"EdDSA","kid":"k1","crit":["x"],"x":1}"#;
        assert!(checked(&signed(&pair, crit, &good().to_string()), &key).is_err());
        // The same without it is fine.
        assert!(checked(&signed(&pair, header, &good().to_string()), &key).is_ok());
    }

    #[test]
    fn keys_are_written_and_read_again() {
        for algorithm in ALL {
            let pair = PrivateKey::generate(algorithm).unwrap();
            let pem = pair.to_pem();
            assert!(pem.lines().all(|l| l.len() <= 64));
            let again = PrivateKey::from_pem(&pem).unwrap();
            assert_eq!(again.public(), pair.public());
            assert_eq!(again.default_id(), pair.default_id());
            assert!(cmx_core::config::listener_tokens::is_key_id(
                &pair.default_id()
            ));
            // The two are not taken for each other.
            assert!(pem.parse::<PublicKey>().is_err());
            assert!(PrivateKey::from_pem(&pair.public().to_string()).is_err());
            assert!(!format!("{pair:?}").contains(&pem[30..60]));
        }
        assert!(PrivateKey::from_pem(&format!("{BEGIN}\nMAA=\n{END}")).is_err());
        // No point on the curve.
        let off = [&[4][..], &[7; 64]].concat();
        let off = PublicKey::from_bytes(Algorithm::Es256, &off).unwrap();
        assert!(Key::new("k", off, None).is_err());
        assert_ne!(new_id().unwrap(), new_id().unwrap());
    }

    #[test]
    fn a_reload_keeps_what_a_key_may_still_open() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let other = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let keys = |pair: &PrivateKey, mounts: Option<&[&str]>, old: Option<&Keys>| {
            let config = ListenerTokensConfig {
                audience: "radio.example".into(),
                max_ttl: cmx_core::config::Duration::from_secs(900),
                keys: vec![cmx_core::config::ListenerKey {
                    id: "k1".into(),
                    algorithm: Algorithm::EdDsa,
                    public_key: pair.public().clone(),
                    mounts: mounts.map(|m| m.iter().map(|p| p.parse().unwrap()).collect()),
                }],
            };
            Keys::load(Some(&config), &[], old).unwrap()
        };
        let first = keys(&pair, None, None);
        let token = pair
            .sign("k1", &with("mounts", json!(["/a", "/b"])))
            .unwrap();
        let admit = |keys: &Keys, mount| keys.admit(token.as_bytes(), mount, None, NOW);
        let grant = admit(&first, "/a").unwrap();
        assert_eq!(admit(&first, "/c").unwrap_err(), Refused::Mount);
        assert_eq!(first.clients("k1"), 1);
        assert!(first.still_opens(&grant, "/b", NOW) && !first.still_opens(&grant, "/c", NOW));

        // Less than before: counted on, and only /a is left.
        let less = keys(&pair, Some(&["/a"]), Some(&first));
        assert_eq!((less.clients("k1"), first.clients("k1")), (1, 1));
        assert!(less.still_opens(&grant, "/a", NOW) && !less.still_opens(&grant, "/b", NOW));
        let second = admit(&less, "/a").unwrap();
        assert_eq!(admit(&less, "/b").unwrap_err(), Refused::Mount);
        // No limit again, as if nothing had happened.
        let more = keys(&pair, None, Some(&less));
        assert!(more.still_opens(&grant, "/b", NOW));
        assert_eq!(more.clients("k1"), 2);
        drop((grant, second));
        assert_eq!(more.clients("k1"), 0);

        // Another key under the same ID.
        let grant = admit(&more, "/a").unwrap();
        let next = keys(&other, None, Some(&more));
        assert!(!next.still_opens(&grant, "/a", NOW));
        assert_eq!((next.clients("k1"), more.clients("k1")), (0, 1));
        assert!(
            !Keys::load(None, &[], Some(&more))
                .unwrap()
                .still_opens(&grant, "/a", NOW)
        );

        let bound = pair.sign("k1", &with("ip", json!("192.0.2.7"))).unwrap();
        let from = |ip: &str| {
            let ip = ip.parse().ok();
            more.admit(bound.as_bytes(), "/premium/live", ip, NOW)
        };
        assert!(from("192.0.2.7").is_ok());
        assert_eq!(from("192.0.2.8").unwrap_err(), Refused::Address);
    }

    #[test]
    fn a_tier_opens_what_the_config_says() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let keys = |mounts: Option<&str>, tier: &[&str], old: Option<&Keys>| {
            let config = ListenerTokensConfig {
                audience: "radio.example".into(),
                max_ttl: cmx_core::config::Duration::from_secs(900),
                keys: vec![cmx_core::config::ListenerKey {
                    id: "k1".into(),
                    algorithm: Algorithm::EdDsa,
                    public_key: pair.public().clone(),
                    mounts: mounts.map(|m| vec![m.parse().unwrap()]),
                }],
            };
            let gold = TierConfig {
                name: "gold".into(),
                mounts: tier.iter().map(|m| m.parse().unwrap()).collect(),
            };
            Keys::load(Some(&config), &[gold], old).unwrap()
        };
        let signed = |change: &[(&str, Value)]| {
            let mut claims = good();
            for (name, value) in change {
                claims[*name] = value.clone();
            }
            pair.sign("k1", &claims).unwrap()
        };
        let gold = signed(&[("tier", json!("gold")), ("mounts", Value::Null)]);
        let both = signed(&[("tier", json!("gold"))]);
        let all = keys(None, &["/hq/*", "/flac"], None);
        let admit = |k: &Keys, t: &str, m| k.admit(t.as_bytes(), m, None, NOW).map(|_| ());
        for (token, mount, got) in [
            (&gold, "/hq/a", Ok(())),
            (&gold, "/premium/live", Err(Refused::Mount)),
            (&both, "/flac", Ok(())),
            (&both, "/premium/live", Ok(())),
            (&both, "/other", Err(Refused::Mount)),
        ] {
            assert_eq!(admit(&all, token, mount), got, "{mount}");
        }
        // The key's own limit holds for tiers too.
        let less = keys(Some("/flac"), &["/hq/*", "/flac"], None);
        assert_eq!(admit(&less, &gold, "/hq/a"), Err(Refused::Mount));
        assert!(admit(&less, &gold, "/flac").is_ok());

        let silver = signed(&[("tier", json!("silver")), ("mounts", Value::Null)]);
        assert_eq!(admit(&all, &silver, "/hq/a"), Err(Refused::Tier));
        let check = |t: &str| all.check(t.as_bytes(), None, NOW).map(|_| ());
        assert_eq!(check(&silver), Err(Refused::Tier));
        // What it names itself is still there.
        let silver = signed(&[("tier", json!("silver"))]);
        assert!(check(&silver).is_ok() && admit(&all, &silver, "/premium/live").is_ok());
        assert_eq!(admit(&all, &silver, "/hq/a"), Err(Refused::Tier));

        let here = all.admit(gold.as_bytes(), "/flac", None, NOW).unwrap();
        assert_eq!(here.tier(), Some("gold"));
        let next = keys(None, &["/hq/*"], Some(&all));
        assert_eq!(next.tiers().clients("gold"), 1);
        assert!(next.still_opens(&here, "/hq/a", NOW) && !next.still_opens(&here, "/flac", NOW));
        drop(here);
        assert_eq!(next.tiers().clients("gold"), 0);
    }

    #[test]
    fn a_limit_of_streams_needs_a_user() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let key = known(&pair);
        let mut claims = with("max_streams", json!(2));
        let sign = |c: &Value| pair.sign("k1", c).unwrap();
        assert_eq!(
            checked(&sign(&claims), &key).unwrap().max_streams(),
            Some(2)
        );
        claims["sub"] = Value::Null;
        let got = checked(&sign(&claims), &key).unwrap_err();
        assert_eq!(got, Refused::Claim("sub"));
    }

    /// Programs read them.
    #[test]
    fn the_reasons_are_in_the_schema_of_the_audit_log() {
        let schema: Value =
            serde_json::from_str(include_str!("../../../docs/schema/audit-v1.json")).unwrap();
        let known = schema["properties"]["reason"]["examples"]
            .as_array()
            .unwrap();
        for why in [
            Refused::Unreadable,
            Refused::UnknownKey,
            Refused::Signature,
            Refused::Claim("aud"),
            Refused::Tier,
            Refused::Audience,
            Refused::Expired,
            Refused::NotYet,
            Refused::TooLong,
            Refused::Mount,
            Refused::Address,
        ] {
            assert!(known.contains(&json!(why.reason())), "{why:?}");
        }
    }
}
