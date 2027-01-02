//! Users and tokens whose streams were ended (docs/SPEC.md "Instant revocation"): whose signed tokens are
//! not good any more, and who has to go now. No clock: whoever asks says what time it is.
//!
//! - **By `sub`:** the user may come again with a token signed later, after paying, say. A token that doesn't say
//!   when it was signed (`iat`) is refused until an old one must have run out.
//! - **By `jti`:** that token, for good.
//! - **Who is here already** goes whatever their token says about its time, and also if they came another way
//!   (a listen key, the station's backend): everybody has a [`Mark`] from before the revocation.
//! - Only for the mounts of whoever asked for it. Two stations on one server can both have a user "17".

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use cmx_core::config::listener_tokens::{MAX_TTL, MountPattern};
use serde::{Deserialize, Serialize};

use crate::listener::{LEEWAY, MAX_ID};
use crate::token::within;

/// The most that are remembered.
pub const MAX_REVOKED: usize = 100_000;

/// How long one is remembered, in seconds: the longest that any token can still be good, whatever `max_ttl` a
/// reload may bring. The clocks' difference counts three times: a token may say that it was signed that much
/// later than now, be good for that much more than `max_ttl`, and be used that much after it expired.
pub fn keep() -> u64 {
    MAX_TTL.as_std().as_secs() + 3 * LEEWAY
}

/// Whose streams end.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Whom {
    /// A user, as the platform calls them (`sub`).
    Sub(Box<str>),
    /// One signed token, by its `jti`.
    Token(Box<str>),
}

impl Whom {
    fn id(&self) -> &str {
        match self {
            Self::Sub(id) | Self::Token(id) => id,
        }
    }

    /// Whether a token could have this ID.
    pub fn is_valid(&self) -> bool {
        (1..=MAX_ID).contains(&self.id().len()) && !self.id().chars().any(char::is_control)
    }
}

/// When somebody came: before or after which revocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark(u64);

/// One revocation.
#[derive(Debug)]
pub struct Revocation {
    whom: Whom,
    /// `None`: on every mount.
    mounts: Option<Vec<MountPattern>>,
    at: u64,
    /// Who has an older one was here before. Those from the file have none: after a restart everybody is new.
    mark: Mark,
    saved: AtomicBool,
}

/// As it is in the state file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sub: Option<Box<str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jti: Option<Box<str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mounts: Option<Vec<String>>,
    at: u64,
}

impl Revocation {
    /// Whose streams it ended.
    pub fn whom(&self) -> &Whom {
        &self.whom
    }

    /// The mounts it is about; `None`: all.
    pub fn mounts(&self) -> Option<&[MountPattern]> {
        self.mounts.as_deref()
    }

    /// Whether it is about this mount.
    pub fn is_for(&self, mount: &str) -> bool {
        self.mounts
            .as_ref()
            .is_none_or(|m| m.iter().any(|p| p.contains(mount)))
    }

    /// When it is forgotten, in seconds since 1970.
    pub fn until(&self) -> u64 {
        self.at.saturating_add(keep())
    }

    /// Whether `older` adds nothing to it.
    fn covers(&self, older: &Self) -> bool {
        let mounts = match (&self.mounts, &older.mounts) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(own), Some(old)) => within(own, old),
        };
        mounts && self.whom == older.whom
    }

    /// Its name in the state file: the same for the same user and mounts. None of the parts has a control
    /// character.
    pub(crate) fn key(&self) -> String {
        let (kind, id) = match &self.whom {
            Whom::Sub(id) => ("sub", id),
            Whom::Token(id) => ("jti", id),
        };
        let mounts = self.mounts.iter().flatten().map(ToString::to_string);
        let mounts = mounts.collect::<Vec<_>>().join("\n");
        format!("{kind}\0{id}\0{mounts}")
    }

    pub(crate) fn to_record(&self) -> Result<Vec<u8>, serde_json::Error> {
        let (sub, jti) = match &self.whom {
            Whom::Sub(id) => (Some(id.clone()), None),
            Whom::Token(id) => (None, Some(id.clone())),
        };
        let mounts = self.mounts.as_ref();
        serde_json::to_vec(&Record {
            v: 1,
            sub,
            jti,
            mounts: mounts.map(|m| m.iter().map(ToString::to_string).collect()),
            at: self.at,
        })
    }

    pub(crate) fn from_record(key: &str, record: &[u8]) -> Result<Self, &'static str> {
        let r: Record = serde_json::from_slice(record).map_err(|_| "not a readable record")?;
        if r.v != 1 {
            return Err("unknown record version");
        }
        let whom = match (r.sub, r.jti) {
            (Some(id), None) => Whom::Sub(id),
            (None, Some(id)) => Whom::Token(id),
            _ => return Err("it needs sub or jti"),
        };
        // It would have the name of one for every mount.
        if r.mounts.as_ref().is_some_and(Vec::is_empty) {
            return Err("it is for no mount");
        }
        let mounts = r.mounts.map(|m| m.iter().map(|m| m.parse()).collect());
        let new = Self {
            whom,
            mounts: mounts.transpose().map_err(|_| "a mount is not valid")?,
            at: r.at,
            mark: Mark::default(),
            saved: AtomicBool::new(true),
        };
        if !new.whom.is_valid() || new.key() != key {
            return Err("it is under another name");
        }
        Ok(new)
    }

    pub(crate) fn is_saved(&self) -> bool {
        self.saved.load(Ordering::Acquire)
    }

    pub(crate) fn set_saved(&self) {
        self.saved.store(true, Ordering::Release);
    }
}

/// There are [`MAX_REVOKED`] already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Full;

/// When a signed token was made, and with what in it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Signed<'a> {
    pub(crate) sub: Option<&'a str>,
    pub(crate) jti: Option<&'a str>,
    /// `iat`.
    pub(crate) issued: Option<u64>,
    /// Who came with it came then.
    pub(crate) mark: Mark,
}

type Each = HashMap<Whom, Vec<Arc<Revocation>>>;

/// All that are remembered. Nearly always there are none, and then asking costs nothing.
#[derive(Debug, Default)]
pub struct Revoked {
    each: RwLock<Each>,
    len: AtomicUsize,
    last: AtomicU64,
}

impl Revoked {
    fn read(&self) -> RwLockReadGuard<'_, Each> {
        self.each.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Each> {
        self.each.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many there are.
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    /// True if there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// For somebody who comes now. To be taken before anything about them is checked.
    pub fn mark(&self) -> Mark {
        Mark(self.last.load(Ordering::Acquire))
    }

    /// Whether the user `sub`, who came at `mark`, has to go from `mount`.
    pub fn ends(&self, sub: &str, mount: &str, mark: Mark) -> bool {
        // Nothing was revoked since.
        if self.mark() <= mark {
            return false;
        }
        self.any(Whom::Sub(sub.into()), mount, |r| r.mark > mark)
    }

    /// Whether a signed token is not good on `mount`, for somebody who comes or is here. `max_ttl`: the
    /// longest that one is good.
    pub(crate) fn refuses(&self, token: Signed<'_>, mount: &str, now: u64, max_ttl: u64) -> bool {
        if self.is_empty() {
            return false;
        }
        let of_user = |r: &Revocation| {
            let old = match token.issued {
                Some(issued) => issued <= r.at,
                // Good for that much more than `max_ttl`, and used that much after it expired.
                None => now < r.at.saturating_add(max_ttl).saturating_add(2 * LEEWAY),
            };
            old || r.mark > token.mark
        };
        let sub = |sub: &str| self.any(Whom::Sub(sub.into()), mount, of_user);
        let jti = |jti: &str| self.any(Whom::Token(jti.into()), mount, |_| true);
        token.jti.is_some_and(jti) || token.sub.is_some_and(sub)
    }

    fn any(&self, whom: Whom, mount: &str, is: impl Fn(&Revocation) -> bool) -> bool {
        let each = self.read();
        let found = each.get(&whom);
        found.is_some_and(|all| all.iter().any(|r| r.is_for(mount) && is(r)))
    }

    /// Whether one more, by the station with the mounts `own`, leaves no more than `most` of its own: those
    /// for exactly these mounts, since each has all the mounts of who made it. What another station makes on a
    /// mount that both have isn't among them. One that takes the place of another needs no room.
    pub(crate) fn has_room(
        &self,
        whom: &Whom,
        own: &[MountPattern],
        most: usize,
        now: u64,
    ) -> bool {
        // Looks at each only if it can matter. Whoever comes meanwhile reads too, and doesn't wait.
        if self.len() < most {
            return true;
        }
        let replaced = |r: &Arc<Revocation>| r.mounts().is_some_and(|m| within(own, m));
        let each = self.read();
        if each.get(whom).is_some_and(|all| all.iter().any(replaced)) {
            return true;
        }
        let same = |m: &[MountPattern]| {
            m == own || (m.iter().all(|m| own.contains(m)) && own.iter().all(|o| m.contains(o)))
        };
        let is_own = |r: &Revocation| r.mounts().is_some_and(same);
        let used = each.values().flatten();
        let used = used.filter(|r| r.until() > now && is_own(r));
        used.take(most).count() < most
    }

    /// What the state file has.
    pub(crate) fn load(&self, from: Vec<Revocation>) {
        let mut each = self.write();
        self.len.fetch_add(from.len(), Ordering::AcqRel);
        for r in from {
            each.entry(r.whom.clone()).or_default().push(Arc::new(r));
        }
    }

    /// Adds one, which holds from then on. Also those that it makes useless, or that are so old that they
    /// say nothing any more: they are forgotten.
    pub(crate) fn add(
        &self,
        whom: Whom,
        mounts: Option<Vec<MountPattern>>,
        now: u64,
    ) -> Result<(Arc<Revocation>, Vec<Arc<Revocation>>), Full> {
        let mut each = self.write();
        let mut gone = Vec::new();
        // Goes through all of them only if there may be something to gain.
        if self.len() >= MAX_REVOKED || self.len().is_power_of_two() {
            each.retain(|_, all| {
                gone.extend(all.extract_if(.., |r| r.until() <= now));
                !all.is_empty()
            });
            self.len.fetch_sub(gone.len(), Ordering::AcqRel);
        }
        let mark = Mark(self.last.load(Ordering::Acquire) + 1);
        let mut new = Revocation {
            whom: whom.clone(),
            mounts,
            at: now,
            mark,
            saved: AtomicBool::new(false),
        };
        let all = each.entry(whom).or_default();
        let old: Vec<_> = all.extract_if(.., |r| new.covers(r)).collect();
        // The clock may have been set back.
        new.at = old.iter().map(|r| r.at).fold(new.at, u64::max);
        if old.is_empty() && self.len() >= MAX_REVOKED {
            if all.is_empty() {
                let whom = new.whom;
                each.remove(&whom);
            }
            return Err(Full);
        }
        self.len.fetch_sub(old.len(), Ordering::AcqRel);
        gone.extend(old);
        let new = Arc::new(new);
        all.push(Arc::clone(&new));
        self.len.fetch_add(1, Ordering::AcqRel);
        self.last.store(mark.0, Ordering::Release);
        Ok((new, gone))
    }

    /// Those that the state file doesn't have.
    pub(crate) fn unsaved(&self) -> Vec<Arc<Revocation>> {
        if self.is_empty() {
            return Vec::new();
        }
        let each = self.read();
        let all = each.values().flatten();
        all.filter(|r| !r.is_saved()).cloned().collect()
    }
}

#[cfg(test)]
mod tests;
