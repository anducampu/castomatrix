//! What a token looks like, `cmxt_7KQ2M9XA_…`, and what it may do.
//!
//! The first part is the ID: public, shown in lists and logs. The second is 160 random bits, of
//! which only the SHA-256 is kept. Nobody can guess those, so they need no slow hash.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use cmx_core::config::listener_tokens::MountPattern;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// How every token starts. Secret scanners can look for it.
pub const PREFIX: &str = "cmxt_";
/// Characters of the ID (40 bits).
pub const ID_LEN: usize = 8;
/// Characters of the secret part (160 bits).
pub const SECRET_LEN: usize = 32;
/// Mounts one token may name.
pub const MAX_MOUNTS: usize = 100;
/// Longest name, in characters.
pub const MAX_NAME: usize = 100;
/// What a source's priority may be.
pub const PRIORITIES: std::ops::RangeInclusive<u8> = 1..=100;
/// The priority of a token made without one, and of a source that logs in with a password.
pub const DEFAULT_PRIORITY: u8 = 50;

/// 5 bits each. Without I, L, O and U: they are read as 1, 1, 0 and V.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// What a token's holder may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Everything.
    Admin,
    /// Titles, and control of mounts and listeners; no publishing.
    Operator,
    /// Publish to the named mounts, and set their titles.
    Source,
    /// Set the titles of the named mounts, nothing else.
    Metadata,
    /// Read the statistics.
    Viewer,
    /// Make, list, change and revoke the listen keys of the named mounts, nothing else. For a
    /// website that gives them to its users.
    Keys,
}

impl Role {
    /// Every role, for messages and help.
    pub const ALL: [Self; 6] = [
        Self::Admin,
        Self::Operator,
        Self::Source,
        Self::Metadata,
        Self::Viewer,
        Self::Keys,
    ];

    /// The name used in commands, in the API and in the state file.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Source => "source",
            Self::Metadata => "metadata",
            Self::Viewer => "viewer",
            Self::Keys => "keys",
        }
    }

    /// True if it may publish somewhere, so that a priority means something.
    pub fn publishes(self) -> bool {
        matches!(self, Self::Admin | Self::Source)
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Role {
    type Err = TokenError;

    fn from_str(s: &str) -> Result<Self, TokenError> {
        Self::ALL
            .into_iter()
            .find(|r| r.as_str() == s)
            .ok_or(TokenError::Role)
    }
}

/// What a request needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission<'a> {
    /// Send audio to this mount.
    Publish(&'a str),
    /// Set this mount's titles.
    SetMetadata(&'a str),
    /// Change mounts, sources or listeners of this mount.
    Operate(&'a str),
    /// Read statistics.
    View,
    /// Manage listen keys: which ones, [`Token::may_manage`] says.
    ManageKeys,
    /// Tokens and everything else about the server itself.
    Administer,
}

/// Why a token can't be made.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenError {
    #[error("the role must be admin, operator, source, metadata, viewer or keys")]
    Role,
    #[error("a token needs a name of 1 to {MAX_NAME} characters, without control characters")]
    Name,
    #[error("a token with the role {0} must name its mounts")]
    MountsNeeded(Role),
    #[error("a token with the role {0} is not limited to mounts")]
    MountsRefused(Role),
    #[error("a token can name {MAX_MOUNTS} mounts at most")]
    TooManyMounts,
    /// The text is not quoted: it could be a password in the wrong place.
    #[error("mount number {0} is not a mount path such as /live")]
    Mount(usize),
    #[error("the priority must be from {} to {}", PRIORITIES.start(), PRIORITIES.end())]
    Priority,
    #[error("a token with the role {0} doesn't publish, so it has no priority")]
    PriorityRefused(Role),
    #[error("the expiry is in the past")]
    Expired,
    #[error("no random numbers from the system")]
    Random,
}

/// What the maker of a token chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewToken {
    /// Whose token it is; shown in lists and logs.
    pub name: String,
    pub role: Role,
    /// Empty: every mount. `source`, `metadata` and `keys` must name theirs; those of `keys` can
    /// also be `/premium/*`.
    pub mounts: Vec<String>,
    /// Unix time from which it is refused.
    pub expires: Option<u64>,
    /// Which sources it may replace: one of [`PRIORITIES`]. `None`: [`DEFAULT_PRIORITY`].
    pub priority: Option<u8>,
}

/// Whether all of `mounts` are among `own`.
pub(crate) fn within(own: &[MountPattern], mounts: &[MountPattern]) -> bool {
    own == mounts || mounts.iter().all(|m| own.iter().any(|o| o.covers(m)))
}

/// Whether a token with this role has to name mounts, and does. Without any, it would be for all.
fn check_named(role: Role, mounts: &[String]) -> Result<(), TokenError> {
    match (role, mounts.is_empty()) {
        (Role::Source | Role::Metadata | Role::Keys, true) => Err(TokenError::MountsNeeded(role)),
        (Role::Admin | Role::Viewer, false) => Err(TokenError::MountsRefused(role)),
        _ => Ok(()),
    }
}

/// Whether a token with this role can have this priority.
pub(crate) fn check_priority(role: Role, priority: u8) -> Result<(), TokenError> {
    if !role.publishes() {
        return Err(TokenError::PriorityRefused(role));
    }
    if !PRIORITIES.contains(&priority) {
        return Err(TokenError::Priority);
    }
    Ok(())
}

impl NewToken {
    fn check(&self, now: u64) -> Result<(), TokenError> {
        if !is_name(&self.name) {
            return Err(TokenError::Name);
        }
        check_named(self.role, &self.mounts)?;
        if self.mounts.len() > MAX_MOUNTS {
            return Err(TokenError::TooManyMounts);
        }
        // The mount needn't exist yet.
        let bad = |m: &String| match m.parse() {
            Ok(MountPattern::One(_)) => false,
            Ok(MountPattern::Below(_)) => self.role != Role::Keys,
            Err(_) => true,
        };
        if let Some(i) = self.mounts.iter().position(bad) {
            return Err(TokenError::Mount(i + 1));
        }
        if self.expires.is_some_and(|at| at <= now) {
            return Err(TokenError::Expired);
        }
        self.priority
            .map_or(Ok(()), |p| check_priority(self.role, p))
    }
}

/// A new token's text: shown once, never stored. Not printed by `Debug`.
pub struct Secret(String);

impl Secret {
    /// The text to give to the token's holder.
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// A token as the server keeps it. `Debug` leaves the hash out.
pub struct Token {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub mounts: Vec<String>,
    pub created: u64,
    pub expires: Option<u64>,
    /// Can change while a source is on air with it.
    priority: AtomicU8,
    hash: [u8; 32],
    /// 0: never.
    last_used: AtomicU64,
    /// The last use that is in the state file.
    saved_use: AtomicU64,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("role", &self.role)
            .field("mounts", &self.mounts)
            .field("expires", &self.expires)
            .field("priority", &self.priority())
            .finish_non_exhaustive()
    }
}

impl Token {
    /// Makes a token with random parts.
    pub fn create(new: NewToken, now: u64) -> Result<(Self, Secret), TokenError> {
        new.check(now)?;
        let (id, secret, hash) = random(PREFIX)?;
        let NewToken {
            name,
            role,
            mut mounts,
            expires,
            priority,
        } = new;
        mounts.sort();
        mounts.dedup();
        let token = Self {
            id,
            name,
            role,
            mounts,
            created: now,
            expires,
            priority: AtomicU8::new(priority.unwrap_or(DEFAULT_PRIORITY)),
            hash,
            last_used: AtomicU64::new(0),
            saved_use: AtomicU64::new(0),
        };
        Ok((token, secret))
    }

    /// Whether `presented` is this token. Constant-time.
    pub fn matches(&self, presented: &Presented<'_>) -> bool {
        has_hash(presented, &self.hash)
    }

    /// True from the expiry on.
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires.is_some_and(|at| now >= at)
    }

    /// Whether the role and the mounts allow this.
    pub fn allows(&self, permission: Permission<'_>) -> bool {
        use Permission::{Administer, ManageKeys, Operate, Publish, SetMetadata, View};
        let mount = match permission {
            Publish(m) | SetMetadata(m) | Operate(m) => {
                self.mounts.is_empty() || self.mounts.iter().any(|own| own == m)
            }
            View | ManageKeys | Administer => true,
        };
        mount && self.role_allows(permission)
    }

    /// Whether the role allows this, on whatever mount.
    pub fn role_allows(&self, permission: Permission<'_>) -> bool {
        use Permission::{Administer, ManageKeys, Operate, Publish, SetMetadata, View};
        match permission {
            Publish(_) => matches!(self.role, Role::Admin | Role::Source),
            SetMetadata(_) => matches!(
                self.role,
                Role::Admin | Role::Operator | Role::Source | Role::Metadata
            ),
            Operate(_) => matches!(self.role, Role::Admin | Role::Operator),
            View => matches!(self.role, Role::Admin | Role::Operator | Role::Viewer),
            ManageKeys => matches!(self.role, Role::Admin | Role::Keys),
            Administer => self.role == Role::Admin,
        }
    }

    /// Whether it may see, make, change and revoke a listen key for `mounts`: all of them must be
    /// its own.
    pub fn may_manage(&self, mounts: &[MountPattern]) -> bool {
        match self.role {
            Role::Admin => true,
            Role::Keys => within(&self.own_mounts(), mounts),
            _ => false,
        }
    }

    /// Its mounts, as a `keys` token names them.
    pub(crate) fn own_mounts(&self) -> Vec<MountPattern> {
        self.mounts.iter().filter_map(|m| m.parse().ok()).collect()
    }

    /// Which sources one with this token may replace.
    pub fn priority(&self) -> u8 {
        self.priority.load(Ordering::Relaxed)
    }

    /// Sets the priority; returns the one before.
    pub(crate) fn set_priority(&self, priority: u8) -> u8 {
        self.priority.swap(priority, Ordering::Relaxed)
    }

    /// Unix time of the last use.
    pub fn last_used(&self) -> Option<u64> {
        Some(self.last_used.load(Ordering::Relaxed)).filter(|t| *t != 0)
    }

    pub(crate) fn set_used(&self, now: u64) {
        self.last_used.fetch_max(now, Ordering::Relaxed);
    }

    /// The last use, if the state file doesn't have it yet.
    pub(crate) fn unsaved_use(&self) -> Option<u64> {
        self.last_used()
            .filter(|t| *t != self.saved_use.load(Ordering::Relaxed))
    }

    pub(crate) fn set_saved(&self, at: u64) {
        self.saved_use.store(at, Ordering::Relaxed);
    }

    /// The bytes for the state file.
    pub(crate) fn to_record(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&Record {
            v: RECORD_VERSION,
            name: self.name.clone(),
            role: self.role,
            mounts: self.mounts.clone(),
            created: self.created,
            expires: self.expires,
            last_used: self.last_used(),
            priority: self.priority(),
            sha256: self.hash,
        })
    }

    /// Reads [`Self::to_record`]'s bytes. The error doesn't quote them.
    pub(crate) fn from_record(id: &str, bytes: &[u8]) -> Result<Self, &'static str> {
        if !is_id(id) {
            return Err("the ID is damaged");
        }
        let r: Record = serde_json::from_slice(bytes).map_err(|_| "the entry is damaged")?;
        if r.v != RECORD_VERSION {
            return Err("the entry's version is unknown");
        }
        if !PRIORITIES.contains(&r.priority) {
            return Err("the priority is damaged");
        }
        check_named(r.role, &r.mounts).map_err(|_| "the mounts are damaged")?;
        Ok(Self {
            id: id.to_owned(),
            name: r.name,
            role: r.role,
            mounts: r.mounts,
            created: r.created,
            expires: r.expires,
            priority: AtomicU8::new(r.priority),
            hash: r.sha256,
            last_used: AtomicU64::new(r.last_used.unwrap_or(0)),
            saved_use: AtomicU64::new(r.last_used.unwrap_or(0)),
        })
    }
}

const RECORD_VERSION: u32 = 2;

/// A token in the state file (JSON). A field that is missing or unknown makes it unreadable: a
/// limit must not get lost.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u32,
    name: String,
    role: Role,
    mounts: Vec<String>,
    created: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    expires: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_used: Option<u64>,
    priority: u8,
    sha256: [u8; 32],
}

/// [`Record`] as it was in schema version 1. Never change it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record1 {
    v: u32,
    name: String,
    role: Role,
    mounts: Vec<String>,
    created: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    expires: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_used: Option<u64>,
    sha256: [u8; 32],
}

/// Turns an entry of schema version 1 into one of version 2, which added the priority. The error
/// doesn't quote it.
pub(crate) fn record_1_to_2(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    let r: Record1 = serde_json::from_slice(bytes).map_err(|_| "the entry is damaged")?;
    if r.v != 1 {
        return Err("the entry's version is unknown");
    }
    serde_json::to_vec(&Record {
        v: 2,
        name: r.name,
        role: r.role,
        mounts: r.mounts,
        created: r.created,
        expires: r.expires,
        last_used: r.last_used,
        // Not the constant: what version 1 turns into must stay the same.
        priority: 50,
        sha256: r.sha256,
    })
    .map_err(|_| "the entry can't be written")
}

/// Something in the form of a token that a client sent.
#[derive(Clone, Copy)]
pub struct Presented<'a> {
    id: &'a str,
    text: &'a [u8],
}

impl std::fmt::Debug for Presented<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Presented({})", self.id)
    }
}

impl<'a> Presented<'a> {
    /// Reads a token's text; `None` if it hasn't exactly that form.
    pub fn parse(candidate: &'a [u8]) -> Option<Self> {
        Self::parse_with(PREFIX, candidate)
    }

    /// The same for what starts with `prefix`.
    pub(crate) fn parse_with(prefix: &str, candidate: &'a [u8]) -> Option<Self> {
        let rest = candidate.strip_prefix(prefix.as_bytes())?;
        let (id, rest) = rest.split_at_checked(ID_LEN)?;
        let secret = rest.strip_prefix(b"_")?;
        if !is_text(id, ID_LEN) || !is_text(secret, SECRET_LEN) {
            return None;
        }
        Some(Self {
            id: std::str::from_utf8(id).ok()?,
            text: candidate,
        })
    }

    /// The ID it claims.
    pub fn id(&self) -> &'a str {
        self.id
    }
}

/// Whether the SHA-256 of `presented` is this one. Constant-time.
pub(crate) fn has_hash(presented: &Presented<'_>, hash: &[u8; 32]) -> bool {
    verify_slices_are_equal(hash, &sha256(presented.text)).is_ok()
}

/// Whether it can be the name of something in lists and logs.
pub(crate) fn is_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.chars().count())
        && !name.chars().any(cmx_meta::is_unwanted)
        && name.trim() == name
}

/// A random ID, the text that starts with `prefix` and has it, and that text's hash.
pub(crate) fn random(prefix: &str) -> Result<(String, Secret, [u8; 32]), TokenError> {
    let id = random_text::<ID_LEN>()?;
    let text = format!("{prefix}{id}_{}", random_text::<SECRET_LEN>()?);
    let hash = sha256(text.as_bytes());
    Ok((id, Secret(text), hash))
}

pub(crate) fn is_id(id: &str) -> bool {
    is_text(id.as_bytes(), ID_LEN)
}

fn is_text(bytes: &[u8], length: usize) -> bool {
    bytes.len() == length && bytes.iter().all(|b| ALPHABET.contains(b))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

fn random_text<const N: usize>() -> Result<String, TokenError> {
    let mut bytes = [0u8; N];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| TokenError::Random)?;
    // 256 is a multiple of 32, so every character is equally likely.
    Ok(bytes
        .iter()
        .filter_map(|b| ALPHABET.get(usize::from(b % 32)))
        .map(|b| char::from(*b))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(role: Role, mounts: &[&str]) -> NewToken {
        NewToken {
            name: "Ana, Friday show".into(),
            role,
            mounts: mounts.iter().map(|m| (*m).to_owned()).collect(),
            expires: None,
            priority: None,
        }
    }

    #[test]
    fn a_new_token_is_known_by_its_text_only() {
        let (t, secret) = Token::create(new(Role::Source, &["/live"]), 5).unwrap();
        let text = secret.reveal();
        assert_eq!(text.len(), 46);
        assert!(text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        let shown = Presented::parse(text.as_bytes()).unwrap();
        assert_eq!(shown.id(), t.id);
        assert!(t.matches(&shown));

        let (other, _) = Token::create(new(Role::Source, &["/live"]), 5).unwrap();
        assert_ne!(other.id, t.id);
        assert!(!other.matches(&shown));

        let hidden = text.rsplit('_').next().unwrap();
        for printed in [
            format!("{t:?}"),
            format!("{secret:?}"),
            format!("{shown:?}"),
        ] {
            assert!(!printed.contains(hidden), "{printed}");
            assert!(!printed.contains("hash"), "{printed}");
        }
        let record = String::from_utf8(t.to_record().unwrap()).unwrap();
        assert!(!record.contains(hidden));
    }

    #[test]
    fn only_the_exact_form_is_a_token() {
        let good = b"cmxt_7KQ2M9XA_0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        assert!(Presented::parse(good).is_some());
        for cut in 0..good.len() {
            assert!(Presented::parse(&good[..cut]).is_none(), "{cut}");
        }
        for at in 0..good.len() {
            for b in [b'I', b'a', b' ', 0, 0xC3] {
                let mut bad = good.to_vec();
                bad[at] = b;
                // `_`, `c` and so on are never one of these.
                assert!(Presented::parse(&bad).is_none(), "{at} {b}");
            }
        }
        let mut long = good.to_vec();
        long.push(b'0');
        assert!(Presented::parse(&long).is_none());
    }

    #[test]
    fn roles_and_mounts_limit_what_it_may_do() {
        use Permission::{Administer, ManageKeys, Operate, Publish, SetMetadata, View};
        let all = [
            Publish("/live"),
            SetMetadata("/live"),
            Operate("/live"),
            View,
            ManageKeys,
            Administer,
        ];
        let may = |role, mounts: &[&str]| {
            let (t, _) = Token::create(new(role, mounts), 0).unwrap();
            all.map(|p| t.allows(p))
        };
        assert_eq!(may(Role::Admin, &[]), [true; 6]);
        assert_eq!(
            may(Role::Operator, &[]),
            [false, true, true, true, false, false]
        );
        assert_eq!(
            may(Role::Operator, &["/b"]),
            [false, false, false, true, false, false]
        );
        assert_eq!(
            may(Role::Source, &["/a", "/live"]),
            [true, true, false, false, false, false]
        );
        assert_eq!(may(Role::Source, &["/live2", "/liv"]), [false; 6]);
        assert_eq!(
            may(Role::Metadata, &["/live"]),
            [false, true, false, false, false, false]
        );
        assert_eq!(
            may(Role::Viewer, &[]),
            [false, false, false, true, false, false]
        );
        assert_eq!(
            may(Role::Keys, &["/live", "/*"]),
            [false, false, false, false, true, false]
        );
    }

    #[test]
    fn a_website_manages_the_keys_of_its_own_mounts() {
        let may = |role, own: &[&str], mounts: &[&str]| {
            let (t, _) = Token::create(new(role, own), 0).unwrap();
            let mounts: Vec<_> = mounts.iter().map(|m| m.parse().unwrap()).collect();
            t.may_manage(&mounts)
        };
        let own = ["/a/*", "/b"];
        for mounts in [&["/a/x"][..], &["/a/*", "/b"], &["/a/x/*", "/a/y"]] {
            assert!(may(Role::Keys, &own, mounts), "{mounts:?}");
        }
        for mounts in [&["/c"][..], &["/b", "/c"], &["/b/*"], &["/*"], &["/a"]] {
            assert!(!may(Role::Keys, &own, mounts), "{mounts:?}");
            assert!(may(Role::Admin, &[], mounts), "{mounts:?}");
            assert!(!may(Role::Operator, &[], mounts), "{mounts:?}");
        }
    }

    #[test]
    fn a_token_without_clear_limits_is_not_made() {
        let refused = |n: NewToken| Token::create(n, 1000).unwrap_err();
        for role in [Role::Source, Role::Metadata, Role::Keys] {
            assert_eq!(refused(new(role, &[])), TokenError::MountsNeeded(role));
        }
        for role in [Role::Admin, Role::Viewer] {
            assert_eq!(refused(new(role, &["/a"])), TokenError::MountsRefused(role));
        }
        for (i, bad) in ["live", "/", "", "/a/../b", "/a b", "/a/", "/a/*"]
            .iter()
            .enumerate()
        {
            let e = refused(new(Role::Source, &["/ok", bad]));
            assert_eq!(e, TokenError::Mount(2), "{i}");
        }
        let many: Vec<String> = (0..=MAX_MOUNTS).map(|i| format!("/m{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(refused(new(Role::Source, &many)), TokenError::TooManyMounts);
        for name in ["", " a", "a\nb", "a\u{202E}b", &"x".repeat(MAX_NAME + 1)] {
            let n = NewToken {
                name: name.into(),
                ..new(Role::Admin, &[])
            };
            assert_eq!(refused(n), TokenError::Name, "{name:?}");
        }
        for at in [0, 999, 1000] {
            let n = NewToken {
                expires: Some(at),
                ..new(Role::Admin, &[])
            };
            assert_eq!(refused(n), TokenError::Expired);
        }
        for p in [0, 101, 255] {
            let n = NewToken {
                priority: Some(p),
                ..new(Role::Admin, &[])
            };
            assert_eq!(refused(n), TokenError::Priority);
        }
        for role in [Role::Operator, Role::Viewer] {
            let n = NewToken {
                priority: Some(50),
                ..new(role, &[])
            };
            assert_eq!(refused(n), TokenError::PriorityRefused(role));
        }
        assert_eq!("root".parse::<Role>(), Err(TokenError::Role));
        for r in Role::ALL {
            assert_eq!(r.as_str().parse(), Ok(r));
        }
    }

    #[test]
    fn a_record_is_read_back_whole_or_not_at_all() {
        let (t, secret) = Token::create(
            NewToken {
                expires: Some(2000),
                priority: Some(80),
                ..new(Role::Source, &["/b", "/a", "/b"])
            },
            1000,
        )
        .unwrap();
        t.set_used(1500);
        t.set_used(1400);
        let bytes = t.to_record().unwrap();
        let back = Token::from_record(&t.id, &bytes).unwrap();
        assert!(back.matches(&Presented::parse(secret.reveal().as_bytes()).unwrap()));
        assert_eq!(back.mounts, ["/a", "/b"]);
        assert_eq!((back.created, back.last_used()), (1000, Some(1500)));
        assert_eq!(back.priority(), 80);
        assert!(!back.is_expired(1999) && back.is_expired(2000));

        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for field in json.as_object().unwrap().keys() {
            let mut cut = json.clone();
            cut.as_object_mut().unwrap().remove(field);
            let cut = serde_json::to_vec(&cut).unwrap();
            assert!(Token::from_record(&t.id, &cut).is_err(), "without {field}");
        }
        let mut more = json.clone();
        more["ip_limit"] = "192.0.2.1".into();
        assert!(Token::from_record(&t.id, &serde_json::to_vec(&more).unwrap()).is_err());
        let mut newer = json;
        newer["v"] = 3.into();
        assert!(Token::from_record(&t.id, &serde_json::to_vec(&newer).unwrap()).is_err());
        assert!(Token::from_record("nope", &bytes).is_err());
        // An entry of version 1 is not read as one of today, and the other way round.
        assert!(record_1_to_2(&bytes).is_err());
    }

    /// Found while writing the fuzz target `state`: a source's entry that lost its mounts was for every mount.
    #[test]
    fn an_entry_without_its_mounts_is_damaged() {
        for (role, mounts, other) in [
            (Role::Source, &["/a"][..], serde_json::json!([])),
            (Role::Metadata, &["/a"], serde_json::json!([])),
            (Role::Keys, &["/a"], serde_json::json!([])),
            (Role::Admin, &[], serde_json::json!(["/a"])),
            (Role::Viewer, &[], serde_json::json!(["/a"])),
        ] {
            let (t, _) = Token::create(new(role, mounts), 1).unwrap();
            let bytes = t.to_record().unwrap();
            assert!(Token::from_record(&t.id, &bytes).is_ok());
            let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            json["mounts"] = other;
            let bytes = serde_json::to_vec(&json).unwrap();
            assert!(Token::from_record(&t.id, &bytes).is_err(), "{role}");
        }
    }
}
