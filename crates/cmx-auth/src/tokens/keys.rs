//! The listen keys among them. `by` is the access token that asks for a change or a list; `None` is
//! the machine itself. A website's token sees and changes only the keys whose mounts are all its
//! own; of the others it learns nothing, not even that they exist.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use cmx_core::config::listener_tokens::MountPattern;

use super::{ChangeError, Refused, Tokens};
use crate::listen_key::{
    ListenKey, ListenKeyChange, ListenKeyError, MAX_KEYS, NewListenKey, parse,
};
use crate::store::{Store, StoreError};
use crate::token::{Secret, Token, is_id, within};

#[derive(Debug)]
pub(super) struct Known {
    by_id: RwLock<HashMap<String, Arc<ListenKey>>>,
    /// Revoked, but the file couldn't be written.
    not_removed: Mutex<Vec<String>>,
}

impl Known {
    pub(super) fn load(store: &Store) -> Result<Self, StoreError> {
        let keys = store.listen_keys()?.into_iter();
        Ok(Self {
            by_id: RwLock::new(keys.map(|k| (k.id.clone(), Arc::new(k))).collect()),
            not_removed: Mutex::default(),
        })
    }

    fn get(&self, id: &str) -> Option<Arc<ListenKey>> {
        let known = self.by_id.read().unwrap_or_else(PoisonError::into_inner);
        known.get(id).cloned()
    }

    fn len(&self) -> usize {
        let known = self.by_id.read().unwrap_or_else(PoisonError::into_inner);
        known.len()
    }

    /// Those that `wanted` picks, in no order.
    fn all(&self, wanted: impl Fn(&ListenKey) -> bool) -> Vec<Arc<ListenKey>> {
        let known = self.by_id.read().unwrap_or_else(PoisonError::into_inner);
        known.values().filter(|k| wanted(k)).cloned().collect()
    }

    /// Whether fewer than `most` are for mounts of `own` only.
    fn has_room(&self, own: &[MountPattern], most: usize) -> bool {
        let known = self.by_id.read().unwrap_or_else(PoisonError::into_inner);
        // Looks at each only if it can matter.
        known.len() < most || {
            let used = known.values().filter(|k| within(own, &k.mounts));
            used.take(most).count() < most
        }
    }

    pub(super) fn put(&self, key: &Arc<ListenKey>) {
        let mut known = self.by_id.write().unwrap_or_else(PoisonError::into_inner);
        known.insert(key.id.clone(), Arc::clone(key));
    }

    /// True if the file still has a key that was revoked.
    pub(super) fn has_left(&self) -> bool {
        let left = self.not_removed.lock();
        !left.unwrap_or_else(PoisonError::into_inner).is_empty()
    }

    /// Removes what could not be removed, and writes when keys were last used.
    pub(super) fn save(&self, store: &Store) -> Result<(), StoreError> {
        let mut left = self
            .not_removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while let Some(id) = left.last() {
            store.remove_listen_key(id)?;
            left.pop();
        }
        drop(left);
        let used: Vec<_> = self
            .all(|k| k.unsaved_use().is_some())
            .into_iter()
            .filter_map(|k| k.unsaved_use().map(|at| (k, at)))
            .collect();
        if used.is_empty() {
            return Ok(());
        }
        store.refresh_listen_keys(used.iter().map(|(k, _)| &**k))?;
        for (key, at) in &used {
            key.set_saved(*at);
        }
        Ok(())
    }
}

/// A place in the list of keys: after this one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    created: u64,
    id: String,
}

impl From<&ListenKey> for Position {
    fn from(k: &ListenKey) -> Self {
        Self {
            created: k.created,
            id: k.id.clone(),
        }
    }
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.created, self.id)
    }
}

impl FromStr for Position {
    type Err = ();
    fn from_str(text: &str) -> Result<Self, ()> {
        let (created, id) = text.split_once('-').ok_or(())?;
        let created = created.parse().map_err(|_| ())?;
        let id = Some(id).filter(|id| is_id(id)).ok_or(())?.to_owned();
        Ok(Self { created, id })
    }
}

fn may(by: Option<&Token>, mounts: &[MountPattern]) -> bool {
    by.is_none_or(|t| t.may_manage(mounts))
}

impl Tokens {
    /// The listen key that a client sent, if it opens `mount` now. Quick: no disk, no slow hash.
    pub fn check_key(
        &self,
        candidate: &[u8],
        mount: &str,
        now: u64,
    ) -> Result<Arc<ListenKey>, Refused> {
        let presented = parse(candidate).ok_or(Refused::Unknown)?;
        let key = self.keys.get(presented.id()).ok_or(Refused::Unknown)?;
        // First of all: only its holder may learn anything about it, even in the log.
        if !key.matches(&presented) {
            return Err(Refused::Unknown);
        }
        if key.is_expired(now) {
            return Err(Refused::Expired);
        }
        if !key.opens(mount) {
            return Err(Refused::NotAllowed);
        }
        key.set_used(now);
        Ok(key)
    }

    /// Whether `key`, with which somebody came, is still one that opens `mount`. Not whether it
    /// expired ([`Self::key_expired`]): who listens goes on, unless the mount says otherwise.
    pub fn key_still_opens(&self, key: &ListenKey, mount: &str) -> bool {
        self.keys
            .get(&key.id)
            .is_some_and(|k| k.is_same(key) && k.opens(mount))
    }

    /// Whether the listen key with this ID is expired as it is now: it may have been renewed.
    pub fn key_expired(&self, id: &str, now: u64) -> bool {
        self.keys.get(id).is_some_and(|k| k.is_expired(now))
    }

    /// One listen key, expired or not.
    pub fn listen_key(&self, by: Option<&Token>, id: &str) -> Option<Arc<ListenKey>> {
        self.keys.get(id).filter(|k| may(by, &k.mounts))
    }

    /// At most `limit` keys after `after`, the oldest first, and whether there are more. `sub`:
    /// only this user's. Looks at all keys: some milliseconds if there are very many.
    pub fn listen_keys(
        &self,
        by: Option<&Token>,
        sub: Option<&str>,
        after: Option<&Position>,
        limit: usize,
    ) -> (Vec<Arc<ListenKey>>, bool) {
        let place = |k: &ListenKey| Position::from(k);
        let mut found = self.keys.all(|k| {
            sub.is_none_or(|s| k.sub.as_deref() == Some(s))
                && after.is_none_or(|a| (k.created, &k.id) > (a.created, &a.id))
                && may(by, &k.mounts)
        });
        let more = found.len() > limit;
        if more {
            found.select_nth_unstable_by_key(limit, |k| place(k));
            found.truncate(limit);
        }
        found.sort_by_key(|k| place(k));
        (found, more)
    }

    /// Makes a listen key. It is in the state file when this returns. Waits for the disk.
    pub fn create_key(
        &self,
        by: Option<&Token>,
        new: NewListenKey,
        now: u64,
    ) -> Result<(Arc<ListenKey>, Secret), ChangeError> {
        let _one = self.turn(by, now)?;
        if self.keys.len() >= MAX_KEYS {
            return Err(ChangeError::TooManyKeys);
        }
        if let Some(share) = self.share(by, now, MAX_KEYS)
            && !self.keys.has_room(&share.own, share.most)
        {
            return Err(ChangeError::KeyShare(share.most));
        }
        let (key, secret) = loop {
            let made = ListenKey::create(new.clone(), now)?;
            if self.keys.get(&made.0.id).is_none() {
                break made;
            }
        };
        if !may(by, &key.mounts) {
            return Err(ListenKeyError::NotYours.into());
        }
        self.store.put_listen_key(&key)?;
        let key = Arc::new(key);
        self.keys.put(&key);
        Ok((key, secret))
    }

    /// Changes a listen key. It is in the state file when this returns. Waits for the disk.
    pub fn change_key(
        &self,
        by: Option<&Token>,
        id: &str,
        change: ListenKeyChange,
        now: u64,
    ) -> Result<Arc<ListenKey>, ChangeError> {
        let _one = self.turn(by, now)?;
        let old = self.listen_key(by, id).ok_or(ChangeError::NoSuchKey)?;
        let new = old.changed(change, now)?;
        if !may(by, &new.mounts) {
            return Err(ListenKeyError::NotYours.into());
        }
        self.store.put_listen_key(&new)?;
        let new = Arc::new(new);
        self.keys.put(&new);
        Ok(new)
    }

    /// Revokes a listen key: refused from now on, whatever the disk says. Waits for the disk.
    /// `None`: it was revoked before, and is now gone from the file too.
    pub fn revoke_key(
        &self,
        by: Option<&Token>,
        id: &str,
        now: u64,
    ) -> Result<Option<Arc<ListenKey>>, ChangeError> {
        let _one = self.turn(by, now)?;
        let removed = {
            let known = self.keys.by_id.write();
            let mut known = known.unwrap_or_else(PoisonError::into_inner);
            match known.entry(id.to_owned()) {
                Entry::Occupied(e) if may(by, &e.get().mounts) => Some(e.remove()),
                _ => None,
            }
        };
        let left = self.keys.not_removed.lock();
        let mut left = left.unwrap_or_else(PoisonError::into_inner);
        // Whose it was is not known any more: a website gets the same answer as for no key.
        let again = by.is_none_or(|t| t.may_manage(&[])) && left.iter().any(|l| l == id);
        if removed.is_none() && !again {
            return Err(ChangeError::NoSuchKey);
        }
        match self.store.remove_listen_key(id) {
            Ok(()) => {
                left.retain(|l| l != id);
                Ok(removed)
            }
            Err(e) => {
                if removed.is_some() {
                    left.push(id.to_owned());
                }
                Err(ChangeError::RevokedInMemoryOnly(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::{Dir, full_store};
    use crate::token::{NewToken, Role};

    fn new(name: &str, sub: &str, mounts: &[&str]) -> NewListenKey {
        NewListenKey {
            name: name.into(),
            sub: Some(sub.into()),
            mounts: mounts.iter().map(|m| (*m).to_owned()).collect(),
            expires: Some(100),
            max_streams: None,
        }
    }

    fn open(dir: &Dir) -> Tokens {
        Tokens::load(Store::open(&dir.0).unwrap()).unwrap()
    }

    fn mounts(mounts: &[&str]) -> ListenKeyChange {
        ListenKeyChange {
            mounts: Some(mounts.iter().map(|m| (*m).to_owned()).collect()),
            ..Default::default()
        }
    }

    #[test]
    fn a_key_works_until_it_expires_or_is_revoked() {
        let dir = Dir::new("keys");
        let all = open(&dir);
        let (k, secret) = all.create_key(None, new("a", "u1", &["/a/*"]), 1).unwrap();
        let text = secret.reveal().to_owned();
        let check = |all: &Tokens, mount, now| {
            let found = all.check_key(text.as_bytes(), mount, now);
            found.map(|k| k.name.clone())
        };
        assert_eq!(check(&all, "/a/x", 99), Ok("a".into()));
        assert_eq!(check(&all, "/a/x", 100), Err(Refused::Expired));
        assert_eq!(check(&all, "/b", 5), Err(Refused::NotAllowed));
        let wrong = format!("cmxk_{}_{}", k.id, "0".repeat(32));
        for bad in [wrong.as_str(), "hackme", ""] {
            // Also when it is expired: nothing more is said.
            let e = all.check_key(bad.as_bytes(), "/b", 500).unwrap_err();
            assert_eq!(e, Refused::Unknown);
        }
        // Renewed: the same text works on.
        let longer = ListenKeyChange {
            expires: Some(Some(200)),
            ..Default::default()
        };
        all.change_key(None, &k.id, longer, 150).unwrap();
        assert_eq!(check(&all, "/a/x", 160), Ok("a".into()));
        all.save_use().unwrap();
        drop(all);

        let all = open(&dir);
        let read = all.listen_key(None, &k.id).unwrap();
        assert_eq!((read.expires, read.last_used()), (Some(200), Some(160)));
        assert!(all.key_still_opens(&k, "/a/x"));
        all.change_key(None, &k.id, mounts(&["/b"]), 1).unwrap();
        assert!(!all.key_still_opens(&k, "/a/x") && all.key_still_opens(&k, "/b"));
        assert_eq!(check(&all, "/b", 170), Ok("a".into()));
        let gone = all.revoke_key(None, &k.id, 1).unwrap().unwrap();
        assert!(gone.is_same(&k) && !all.key_still_opens(&k, "/b"));
        assert_eq!(check(&all, "/b", 5), Err(Refused::Unknown));
        let again = all.revoke_key(None, &k.id, 1);
        assert!(matches!(again, Err(ChangeError::NoSuchKey)));
        // The use just before must not bring it back.
        all.save_use().unwrap();
        drop(all);
        assert!(open(&dir).listen_key(None, &k.id).is_none());
    }

    #[test]
    fn a_website_sees_and_changes_only_its_own_keys() {
        let dir = Dir::new("keys-scope");
        let all = open(&dir);
        let token = |name: &str, role, mounts: &[&str]| {
            let new = NewToken {
                name: name.into(),
                role,
                mounts: mounts.iter().map(|m| (*m).to_owned()).collect(),
                expires: None,
                priority: None,
            };
            all.create(new, 1).unwrap().0
        };
        let site = token("site", Role::Keys, &["/a/*"]);
        let admin = token("admin", Role::Admin, &[]);
        let viewer = token("viewer", Role::Viewer, &[]);
        let (own, other) = (Some(&*site), Some(&*viewer));
        let not_yours = |r: Result<_, ChangeError>| {
            matches!(r, Err(ChangeError::Key(ListenKeyError::NotYours)))
        };
        let make = |by, mounts: &[&str]| all.create_key(by, new("k", "u1", mounts), 1);
        let (mine, _) = make(own, &["/a/x"]).unwrap();
        let (theirs, _) = make(None, &["/b"]).unwrap();
        let (both, _) = make(Some(&*admin), &["/a/x", "/b"]).unwrap();
        for wide in [&["/b"][..], &["/a/x", "/b"], &["/*"], &["/a"]] {
            assert!(not_yours(make(own, wide).map(|(k, _)| k)), "{wide:?}");
            let change = all.change_key(own, &mine.id, mounts(wide), 1);
            assert!(not_yours(change), "{wide:?}");
        }
        assert!(not_yours(make(other, &["/a/x"]).map(|(k, _)| k)));

        let seen = |by| {
            let (keys, _) = all.listen_keys(by, None, None, 10);
            keys.len()
        };
        assert_eq!((seen(own), seen(Some(&*admin))), (1, 3));
        assert_eq!((seen(None), seen(other)), (3, 0));
        for id in [&theirs.id, &both.id, "00000000"] {
            assert!(all.listen_key(own, id).is_none());
            // Narrowing one to its own mounts would make it theirs.
            let change = all.change_key(own, id, mounts(&["/a/x"]), 1);
            assert!(matches!(change, Err(ChangeError::NoSuchKey)));
            let revoke = all.revoke_key(own, id, 1);
            assert!(matches!(revoke, Err(ChangeError::NoSuchKey)));
        }
        assert_eq!(seen(None), 3);

        // The token is gone, and with it what it may do.
        all.revoke(&site.id).unwrap();
        for r in [
            make(own, &["/a/x"]).map(|(k, _)| Some(k)),
            all.change_key(own, &mine.id, mounts(&["/a/y"]), 1)
                .map(Some),
            all.revoke_key(own, &mine.id, 1),
        ] {
            assert!(matches!(r, Err(ChangeError::NoLongerAllowed)));
        }
        assert!(all.listen_key(None, &mine.id).is_some());
    }

    #[test]
    fn a_list_in_pages_has_every_key_once() {
        let dir = Dir::new("keys-pages");
        let all = open(&dir);
        for i in 0..23u64 {
            let sub = if i % 2 == 0 { "even" } else { "odd" };
            // Several in the same second, and not in order.
            let made = (i * 7) % 5 + 1;
            all.create_key(None, new("k", sub, &["/a"]), made).unwrap();
        }
        let pages = |sub: Option<&str>, limit| {
            let (mut out, mut after): (Vec<Position>, Option<Position>) = (vec![], None);
            loop {
                let (keys, more) = all.listen_keys(None, sub, after.as_ref(), limit);
                out.extend(keys.iter().map(|k| Position::from(&**k)));
                if !more {
                    return out;
                }
                assert_eq!(keys.len(), limit);
                // As it travels.
                after = out.last().map(|p| p.to_string().parse().unwrap());
            }
        };
        let whole = pages(None, 100);
        assert_eq!(whole.len(), 23);
        assert!(whole.is_sorted());
        for limit in [1, 5, 22, 23] {
            assert_eq!(pages(None, limit), whole, "{limit}");
        }
        assert_eq!(pages(Some("even"), 5).len(), 12);
        assert_eq!(pages(Some("nobody"), 5), []);
        for bad in [
            "",
            "1",
            "-7KQ2M9XA",
            "1-",
            "x-7KQ2M9XA",
            "1-7kq2m9xa",
            "-1-7KQ2M9XA",
        ] {
            assert!(bad.parse::<Position>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_full_disk_loses_nothing_and_a_revoked_key_stays_refused() {
        let dir = Dir::new("keys-full");
        let (store, full) = full_store(&dir.0);
        let all = Tokens::load(store).unwrap();
        let make = || all.create_key(None, new("k", "u", &["/a"]), 1);
        let (a, secret) = make().unwrap();
        let (b, _) = make().unwrap();
        full.set(true);
        assert!(matches!(make(), Err(ChangeError::Store(_))));
        let change = all.change_key(None, &b.id, mounts(&["/b"]), 1);
        assert!(matches!(change, Err(ChangeError::Store(_))));
        assert!(
            all.key_still_opens(&b, "/a"),
            "what was not saved does not count"
        );
        let e = all.revoke_key(None, &a.id, 1).unwrap_err();
        assert!(matches!(e, ChangeError::RevokedInMemoryOnly(_)), "{e}");
        assert!(all.check_key(secret.reveal().as_bytes(), "/a", 5).is_err());
        assert!(
            all.backup().is_err(),
            "the revoked key is still in the file"
        );

        full.set(false);
        let copy = all.backup().unwrap();
        drop(all);
        let left = |all: &Tokens| {
            let (keys, _) = all.listen_keys(None, None, None, 10);
            keys.iter().map(|k| k.id.clone()).collect::<Vec<_>>()
        };
        assert_eq!(left(&open(&dir)), std::slice::from_ref(&b.id));
        // And so has the copy.
        let other = Dir::new("keys-copy");
        let file = other.0.join(crate::store::FILE);
        std::fs::write(&file, copy).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        std::fs::set_permissions(&file, mode).unwrap();
        assert_eq!(left(&open(&other)), std::slice::from_ref(&b.id));
    }
}
