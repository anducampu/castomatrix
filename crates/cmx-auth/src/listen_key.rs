//! Listen keys, `cmxk_7KQ2M9XA_…`: a permanent login for one person's one device, for radios and
//! apps that keep the same address for years (spec "Credential methods").
//!
//! The form is that of an access token ([`crate::token`]): a public ID, and 160 random bits of
//! which only the SHA-256 is kept.

use std::sync::atomic::{AtomicU64, Ordering};

use cmx_core::config::listener_tokens::MountPattern;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::token::{MAX_NAME, Presented, Secret, has_hash, is_id, is_name, random};

/// How every listen key starts. Secret scanners can look for it.
pub const PREFIX: &str = "cmxk_";
/// Keys one server keeps.
pub const MAX_KEYS: usize = 100_000;
/// Mounts one key may name.
pub const MAX_MOUNTS: usize = 100;
/// Most streams at once that a limit can allow.
pub const MAX_STREAMS: u32 = 1000;
/// Longest `sub`, in bytes: as in signed tokens.
pub const MAX_SUB: usize = crate::listener::MAX_ID;

/// Reads a key's text; `None` if it hasn't exactly that form.
pub fn parse(candidate: &[u8]) -> Option<Presented<'_>> {
    Presented::parse_with(PREFIX, candidate)
}

/// Why a key can't be made or changed like this.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ListenKeyError {
    #[error("a listen key needs a name of 1 to {MAX_NAME} characters, without control characters")]
    Name,
    #[error("sub must have 1 to {MAX_SUB} bytes and no control characters")]
    Sub,
    #[error("a listen key must name 1 to {MAX_MOUNTS} mounts")]
    Mounts,
    /// The text is not quoted: it could be a secret in the wrong place.
    #[error("mount number {0} is neither a mount path such as /live nor all below one, /premium/*")]
    Mount(usize),
    #[error("these mounts are not all yours to give out")]
    NotYours,
    #[error("max_streams must be 1 to {MAX_STREAMS}")]
    Streams,
    #[error("the expiry is in the past")]
    Expired,
    #[error("no random numbers from the system")]
    Random,
}

/// What the maker of a key chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewListenKey {
    /// Which device it is for; shown in lists.
    pub name: String,
    /// Whose it is: the platform's own ID of the user, the same as in signed tokens.
    pub sub: Option<String>,
    /// Paths, or `/premium/*`.
    pub mounts: Vec<String>,
    /// Unix time from which it is refused.
    pub expires: Option<u64>,
    /// How many may listen with it at once.
    pub max_streams: Option<u32>,
}

/// What is to change; `None` stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenKeyChange {
    pub name: Option<String>,
    pub mounts: Option<Vec<String>>,
    /// `Some(None)`: it never expires.
    pub expires: Option<Option<u64>>,
    /// `Some(None)`: as many as want to.
    pub max_streams: Option<Option<u32>>,
}

fn check_name(name: &str) -> Result<(), ListenKeyError> {
    is_name(name).then_some(()).ok_or(ListenKeyError::Name)
}

fn check_mounts(mounts: &[String]) -> Result<Vec<MountPattern>, ListenKeyError> {
    if !(1..=MAX_MOUNTS).contains(&mounts.len()) {
        return Err(ListenKeyError::Mounts);
    }
    let mut out = Vec::with_capacity(mounts.len());
    for (i, text) in mounts.iter().enumerate() {
        // The mount needn't exist yet.
        let mount = text.parse().map_err(|_| ListenKeyError::Mount(i + 1))?;
        if !out.contains(&mount) {
            out.push(mount);
        }
    }
    Ok(out)
}

fn check_streams(most: Option<u32>) -> Result<(), ListenKeyError> {
    match most {
        Some(n) if !(1..=MAX_STREAMS).contains(&n) => Err(ListenKeyError::Streams),
        _ => Ok(()),
    }
}

fn check_expires(expires: Option<u64>, now: u64) -> Result<(), ListenKeyError> {
    match expires {
        Some(at) if at <= now => Err(ListenKeyError::Expired),
        _ => Ok(()),
    }
}

/// A listen key as the server keeps it. `Debug` leaves the hash out.
pub struct ListenKey {
    pub id: String,
    pub name: String,
    pub sub: Option<String>,
    pub mounts: Vec<MountPattern>,
    pub created: u64,
    pub expires: Option<u64>,
    /// How many may listen with it at once.
    pub max_streams: Option<u32>,
    hash: [u8; 32],
    /// 0: never.
    last_used: AtomicU64,
    /// The last use that is in the state file.
    saved_use: AtomicU64,
}

impl std::fmt::Debug for ListenKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("sub", &self.sub)
            .field("mounts", &self.mounts)
            .field("expires", &self.expires)
            .field("max_streams", &self.max_streams)
            .finish_non_exhaustive()
    }
}

impl ListenKey {
    /// Makes a key with random parts.
    pub fn create(new: NewListenKey, now: u64) -> Result<(Self, Secret), ListenKeyError> {
        check_name(&new.name)?;
        let bad =
            |s: &String| !(1..=MAX_SUB).contains(&s.len()) || s.chars().any(cmx_meta::is_unwanted);
        if new.sub.as_ref().is_some_and(bad) {
            return Err(ListenKeyError::Sub);
        }
        let mounts = check_mounts(&new.mounts)?;
        check_expires(new.expires, now)?;
        check_streams(new.max_streams)?;
        let (id, secret, hash) = random(PREFIX).map_err(|_| ListenKeyError::Random)?;
        let key = Self {
            id,
            name: new.name,
            sub: new.sub,
            mounts,
            created: now,
            expires: new.expires,
            max_streams: new.max_streams,
            hash,
            last_used: AtomicU64::new(0),
            saved_use: AtomicU64::new(0),
        };
        Ok((key, secret))
    }

    /// The same key with this changed.
    pub(crate) fn changed(
        &self,
        change: ListenKeyChange,
        now: u64,
    ) -> Result<Self, ListenKeyError> {
        if let Some(name) = &change.name {
            check_name(name)?;
        }
        let mounts = match change.mounts {
            Some(mounts) => check_mounts(&mounts)?,
            None => self.mounts.clone(),
        };
        if let Some(expires) = change.expires {
            check_expires(expires, now)?;
        }
        check_streams(change.max_streams.flatten())?;
        let used = self.last_used.load(Ordering::Relaxed);
        Ok(Self {
            id: self.id.clone(),
            name: change.name.unwrap_or_else(|| self.name.clone()),
            sub: self.sub.clone(),
            mounts,
            created: self.created,
            expires: change.expires.unwrap_or(self.expires),
            max_streams: change.max_streams.unwrap_or(self.max_streams),
            hash: self.hash,
            last_used: AtomicU64::new(used),
            saved_use: AtomicU64::new(used),
        })
    }

    /// Whether `presented` is this key. Constant-time.
    pub fn matches(&self, presented: &Presented<'_>) -> bool {
        has_hash(presented, &self.hash)
    }

    /// Whether both are the same key, whatever was changed.
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        self.id == other.id && self.hash == other.hash
    }

    /// True from the expiry on.
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires.is_some_and(|at| now >= at)
    }

    /// Whether it is for this mount.
    pub fn opens(&self, mount: &str) -> bool {
        self.mounts.iter().any(|m| m.contains(mount))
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
            sub: self.sub.clone(),
            mounts: self.mounts.clone(),
            created: self.created,
            expires: self.expires,
            max_streams: self.max_streams,
            last_used: self.last_used(),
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
        Ok(Self {
            id: id.to_owned(),
            name: r.name,
            sub: r.sub,
            mounts: r.mounts,
            created: r.created,
            expires: r.expires,
            max_streams: r.max_streams,
            hash: r.sha256,
            last_used: AtomicU64::new(r.last_used.unwrap_or(0)),
            saved_use: AtomicU64::new(r.last_used.unwrap_or(0)),
        })
    }
}

const RECORD_VERSION: u32 = 2;

/// An entry as it was before keys had a limit of streams.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record1 {
    v: u32,
    name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    sub: Option<String>,
    mounts: Vec<MountPattern>,
    created: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    expires: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_used: Option<u64>,
    sha256: [u8; 32],
}

/// Turns an entry of version 1 into one of version 2, which added `max_streams`. The error doesn't quote
/// it.
pub(crate) fn record_1_to_2(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    const DAMAGED: &str = "the entry is damaged";
    let old: Record1 = serde_json::from_slice(bytes).map_err(|_| DAMAGED)?;
    if old.v != 1 {
        return Err("the entry's version is unknown");
    }
    // Not through `Record`: what version 1 turns into must stay the same.
    let mut new = serde_json::to_value(old).map_err(|_| DAMAGED)?;
    new["v"] = 2.into();
    new["max_streams"] = serde_json::Value::Null;
    serde_json::to_vec(&new).map_err(|_| "the entry can't be written")
}

/// A key in the state file (JSON). A field that is missing or unknown makes it unreadable: a limit
/// must not get lost.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u32,
    name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    sub: Option<String>,
    mounts: Vec<MountPattern>,
    created: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    expires: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    max_streams: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    last_used: Option<u64>,
    sha256: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new() -> NewListenKey {
        NewListenKey {
            name: "Kitchen radio".into(),
            sub: Some("u123".into()),
            mounts: vec!["/premium/*".into(), "/live".into(), "/live".into()],
            expires: Some(2000),
            max_streams: Some(1),
        }
    }

    #[test]
    fn a_key_is_known_by_its_text_only() {
        let (k, secret) = ListenKey::create(new(), 1000).unwrap();
        let text = secret.reveal();
        assert_eq!(text.len(), 46);
        let shown = parse(text.as_bytes()).unwrap();
        assert!(k.matches(&shown) && shown.id() == k.id);
        let (other, _) = ListenKey::create(new(), 1000).unwrap();
        assert!(!other.matches(&shown) && !other.is_same(&k));
        // One kind is never taken for the other.
        assert!(Presented::parse(text.as_bytes()).is_none());
        assert!(parse(text.replace("cmxk", "cmxt").as_bytes()).is_none());

        let hidden = text.rsplit('_').next().unwrap();
        let record = String::from_utf8(k.to_record().unwrap()).unwrap();
        for text in [format!("{k:?}"), format!("{shown:?}"), record] {
            assert!(!text.contains(hidden), "{text}");
        }
        assert!(!format!("{k:?}").contains("hash"));
        for (mount, opens) in [
            ("/live", true),
            ("/premium/a/b", true),
            ("/premium", false),
            ("/premiumx", false),
            ("/live2", false),
        ] {
            assert_eq!(k.opens(mount), opens, "{mount}");
        }
        assert!(!k.is_expired(1999) && k.is_expired(2000));
    }

    #[test]
    fn a_key_without_clear_limits_is_not_made() {
        let refused = |change: fn(&mut NewListenKey)| {
            let mut n = new();
            change(&mut n);
            ListenKey::create(n, 1000).unwrap_err()
        };
        assert_eq!(refused(|n| n.name = "a\nb".into()), ListenKeyError::Name);
        assert_eq!(refused(|n| n.name.clear()), ListenKeyError::Name);
        for sub in ["", "a\u{7}", "a\u{202E}b", &"x".repeat(MAX_SUB + 1)] {
            let n = NewListenKey {
                sub: Some(sub.into()),
                ..new()
            };
            let e = ListenKey::create(n, 1000).unwrap_err();
            assert_eq!(e, ListenKeyError::Sub, "{sub:?}");
        }
        assert_eq!(refused(|n| n.mounts.clear()), ListenKeyError::Mounts);
        assert_eq!(
            refused(|n| n.mounts = vec!["/a".into(); MAX_MOUNTS + 1]),
            ListenKeyError::Mounts
        );
        assert_eq!(
            refused(|n| n.mounts.push("/a*".into())),
            ListenKeyError::Mount(4)
        );
        assert_eq!(refused(|n| n.expires = Some(1000)), ListenKeyError::Expired);
        for most in [0, MAX_STREAMS + 1] {
            let n = NewListenKey {
                max_streams: Some(most),
                ..new()
            };
            let e = ListenKey::create(n, 1000).unwrap_err();
            assert_eq!(e, ListenKeyError::Streams, "{most}");
        }
    }

    #[test]
    fn a_changed_key_is_the_same_one() {
        let (k, secret) = ListenKey::create(new(), 1000).unwrap();
        k.set_used(1500);
        let same = k.changed(ListenKeyChange::default(), 5000).unwrap();
        assert_eq!(same.to_record().unwrap(), k.to_record().unwrap());
        let change = ListenKeyChange {
            name: Some("Car".into()),
            mounts: Some(vec!["/b".into()]),
            expires: Some(None),
            max_streams: Some(Some(3)),
        };
        let c = k.changed(change, 5000).unwrap();
        assert!(c.is_same(&k) && c.matches(&parse(secret.reveal().as_bytes()).unwrap()));
        assert!(c.opens("/b") && !c.opens("/live"));
        assert_eq!((&*c.name, c.expires), ("Car", None));
        assert_eq!((same.max_streams, c.max_streams), (Some(1), Some(3)));
        let none = ListenKeyChange {
            max_streams: Some(Some(0)),
            ..Default::default()
        };
        assert_eq!(k.changed(none, 5000).unwrap_err(), ListenKeyError::Streams);
        assert_eq!((c.created, c.last_used()), (1000, Some(1500)));
        let past = ListenKeyChange {
            expires: Some(Some(5000)),
            ..Default::default()
        };
        assert_eq!(k.changed(past, 5000).unwrap_err(), ListenKeyError::Expired);
    }

    #[test]
    fn a_record_is_read_back_whole_or_not_at_all() {
        let (k, _) = ListenKey::create(new(), 1000).unwrap();
        k.set_used(1500);
        let bytes = k.to_record().unwrap();
        let back = ListenKey::from_record(&k.id, &bytes).unwrap();
        assert!(back.is_same(&k));
        assert_eq!(back.to_record().unwrap(), bytes);
        assert_eq!(back.unsaved_use(), None);

        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let read = |json: &serde_json::Value| {
            ListenKey::from_record(&k.id, &serde_json::to_vec(json).unwrap())
        };
        for field in json.as_object().unwrap().keys() {
            let mut cut = json.clone();
            cut.as_object_mut().unwrap().remove(field);
            assert!(read(&cut).is_err(), "without {field}");
        }
        for (field, value) in [("max_devices", 1.into()), ("v", 3.into())] {
            let mut other = json.clone();
            other[field] = value;
            assert!(read(&other).is_err(), "{field}");
        }
        let mut bad = json;
        bad["mounts"][0] = "everything".into();
        assert!(read(&bad).is_err());
        assert!(ListenKey::from_record("nope", &bytes).is_err());
    }

    #[test]
    fn a_record_from_before_the_limits_gets_none() {
        let (k, _) = ListenKey::create(new(), 1000).unwrap();
        let mut old: serde_json::Value = serde_json::from_slice(&k.to_record().unwrap()).unwrap();
        old["v"] = 1.into();
        old.as_object_mut().unwrap().remove("max_streams");
        let bytes = |v: &serde_json::Value| serde_json::to_vec(v).unwrap();
        let new = record_1_to_2(&bytes(&old)).unwrap();
        let back = ListenKey::from_record(&k.id, &new).unwrap();
        assert!(back.is_same(&k) && back.max_streams.is_none() && back.expires == k.expires);
        for (field, value) in [
            ("v", 2.into()),
            ("max_streams", 1.into()),
            ("other", 1.into()),
            ("sub", 1.into()),
        ] {
            let mut bad = old.clone();
            bad[field] = value;
            assert!(record_1_to_2(&bytes(&bad)).is_err(), "{field}");
        }
        assert!(record_1_to_2(b"{").is_err());
    }
}
