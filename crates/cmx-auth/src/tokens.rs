//! The tokens and listen keys the server knows. Logins look only here, never on the disk.

mod keys;
mod revoking;
mod share;
pub use revoking::revokes_on;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use thiserror::Error;

pub use keys::Position;

use crate::listen_key::{ListenKeyError, MAX_KEYS};
use crate::revoked::{MAX_REVOKED, Revoked};
use crate::store::{Store, StoreError};
use crate::token::{NewToken, Permission, Presented, Secret, Token, TokenError, check_priority};

/// Tokens one server keeps.
pub const MAX_TOKENS: usize = 10_000;

/// Why a token was refused. For the log only: the client gets the same answer for all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Refused {
    #[error("not a token this server knows")]
    Unknown,
    #[error("expired")]
    Expired,
    #[error("not allowed to do this")]
    NotAllowed,
}

/// Why tokens could not be changed.
#[derive(Debug, Error)]
pub enum ChangeError {
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("there are {MAX_TOKENS} tokens already: revoke those not needed")]
    TooMany,
    #[error("the token that asked for it is not valid any more")]
    NoLongerAllowed,
    #[error("no token has this ID")]
    NoSuchToken,
    #[error(transparent)]
    Key(#[from] ListenKeyError),
    #[error("there are {MAX_KEYS} listen keys already: revoke those not needed")]
    TooManyKeys,
    #[error(
        "your share of this server's {MAX_KEYS} listen keys is {0}, and it is used up: revoke those not needed"
    )]
    KeyShare(usize),
    /// Or it is for mounts that the one who asked may not manage.
    #[error("no listen key has this ID")]
    NoSuchKey,
    #[error("a sub or jti has 1 to 128 bytes and no control characters")]
    BadId,
    #[error("{MAX_REVOKED} revocations are remembered already, each for a week")]
    TooManyRevoked,
    #[error(
        "your share of the {MAX_REVOKED} revocations that this server remembers is {0}, and it is used up: each is remembered for a week"
    )]
    RevokedShare(usize),
    #[error("the state file: {0}")]
    Store(#[from] StoreError),
    /// It is refused from now on, but the file still has it.
    #[error(
        "revoked until the server restarts, but not in the state file: {0}. Revoke it again when that is solved"
    )]
    RevokedInMemoryOnly(StoreError),
    /// The change itself broke off; see the log.
    #[error("the change failed")]
    Failed,
}

/// All tokens and listen keys, in memory and in the state file.
#[derive(Debug)]
pub struct Tokens {
    store: Store,
    known: RwLock<HashMap<String, Arc<Token>>>,
    /// Revoked, but the file couldn't be written.
    not_removed: Mutex<Vec<String>>,
    keys: keys::Known,
    revoked: Arc<Revoked>,
    /// One change at a time, so that the file and the memory agree.
    changing: Mutex<()>,
}

impl Tokens {
    /// Reads everything from `store`.
    pub fn load(store: Store) -> Result<Self, StoreError> {
        Self::load_with(store, Arc::default())
    }

    /// [`Self::load`]; who was revoked goes into `revoked`, an empty list that others look at too.
    pub fn load_with(store: Store, revoked: Arc<Revoked>) -> Result<Self, StoreError> {
        let known = store
            .tokens()?
            .into_iter()
            .map(|t| (t.id.clone(), Arc::new(t)))
            .collect();
        let keys = keys::Known::load(&store)?;
        revoked.load(store.revocations()?);
        Ok(Self {
            keys,
            revoked,
            store,
            known: RwLock::new(known),
            not_removed: Mutex::default(),
            changing: Mutex::default(),
        })
    }

    /// Whether a client that sent `candidate` may do this now. Quick: no disk, no slow hash.
    pub fn check(
        &self,
        candidate: &[u8],
        permission: Permission<'_>,
        now: u64,
    ) -> Result<Arc<Token>, Refused> {
        let token = self.find(candidate, now)?;
        if !token.allows(permission) {
            return Err(Refused::NotAllowed);
        }
        token.set_used(now);
        Ok(token)
    }

    /// The token that a client sent, if it is valid now, whatever it allows.
    pub fn identify(&self, candidate: &[u8], now: u64) -> Result<Arc<Token>, Refused> {
        let token = self.find(candidate, now)?;
        token.set_used(now);
        Ok(token)
    }

    fn find(&self, candidate: &[u8], now: u64) -> Result<Arc<Token>, Refused> {
        let presented = Presented::parse(candidate).ok_or(Refused::Unknown)?;
        let token = self.get(presented.id()).ok_or(Refused::Unknown)?;
        // First of all: only its holder may learn anything about it, even in the log.
        if !token.matches(&presented) {
            return Err(Refused::Unknown);
        }
        if token.is_expired(now) {
            return Err(Refused::Expired);
        }
        Ok(token)
    }

    /// The token with this ID, expired or not. `None` once it is revoked.
    pub fn get(&self, id: &str) -> Option<Arc<Token>> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        known.get(id).cloned()
    }

    /// True if there are none.
    pub fn is_empty(&self) -> bool {
        self.list_len() == 0
    }

    /// All tokens, the oldest first.
    pub fn list(&self) -> Vec<Arc<Token>> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        let mut all: Vec<_> = known.values().cloned().collect();
        drop(known);
        all.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        all
    }

    /// A change's turn, if `by`, who asks for it, is still a token now: it may have been revoked
    /// since it logged in.
    fn turn(&self, by: Option<&Token>, now: u64) -> Result<MutexGuard<'_, ()>, ChangeError> {
        let one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        match by {
            Some(t) if t.is_expired(now) || self.get(&t.id).is_none() => {
                Err(ChangeError::NoLongerAllowed)
            }
            _ => Ok(one),
        }
    }

    /// Makes a token. It is in the state file when this returns. Waits for the disk.
    pub fn create(&self, new: NewToken, now: u64) -> Result<(Arc<Token>, Secret), ChangeError> {
        self.create_for(None, new, now)
    }

    /// [`Self::create`], asked for with the token `by`.
    pub fn create_for(
        &self,
        by: Option<&Token>,
        new: NewToken,
        now: u64,
    ) -> Result<(Arc<Token>, Secret), ChangeError> {
        let _one = self.turn(by, now)?;
        if self.list_len() >= MAX_TOKENS {
            return Err(ChangeError::TooMany);
        }
        let (token, secret) = loop {
            let made = Token::create(new.clone(), now)?;
            if self.get(&made.0.id).is_none() {
                break made;
            }
        };
        self.store.insert(&token)?;
        let token = Arc::new(token);
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        known.insert(token.id.clone(), Arc::clone(&token));
        Ok((token, secret))
    }

    /// Revokes a token: refused from now on, whatever the disk says. Waits for the disk.
    pub fn revoke(&self, id: &str) -> Result<Option<Arc<Token>>, ChangeError> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        let removed = {
            let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
            match known.entry(id.to_owned()) {
                Entry::Occupied(e) => Some(e.remove()),
                Entry::Vacant(_) => None,
            }
        };
        let mut left = self
            .not_removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if removed.is_none() && !left.iter().any(|l| l == id) {
            return Err(ChangeError::NoSuchToken);
        }
        match self.store.remove(id) {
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

    /// Changes a token's priority, also for a source that is on air with it. It is in the state
    /// file when this returns. Waits for the disk.
    pub fn set_priority(&self, id: &str, priority: u8) -> Result<Arc<Token>, ChangeError> {
        self.set_priority_for(None, id, priority, 0)
    }

    /// [`Self::set_priority`], asked for with the token `by`.
    pub fn set_priority_for(
        &self,
        by: Option<&Token>,
        id: &str,
        priority: u8,
        now: u64,
    ) -> Result<Arc<Token>, ChangeError> {
        let _one = self.turn(by, now)?;
        let token = self.get(id).ok_or(ChangeError::NoSuchToken)?;
        check_priority(token.role, priority)?;
        let before = token.set_priority(priority);
        if let Err(e) = self.store.refresh(std::iter::once(&*token)) {
            token.set_priority(before);
            return Err(e.into());
        }
        Ok(token)
    }

    /// The bytes of a state file with everything as it is now, also when each token was last used
    /// if the disk takes that. Waits for the disk.
    ///
    /// Fails if the file doesn't have all that was revoked: it would work again in the copy.
    pub fn backup(&self) -> Result<Vec<u8>, StoreError> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(e) = self.save_use_now() {
            let left = self.not_removed.lock();
            if !left.unwrap_or_else(PoisonError::into_inner).is_empty()
                || self.keys.has_left()
                || !self.revoked.unsaved().is_empty()
            {
                return Err(e);
            }
            tracing::warn!(error = %e, "backup: when tokens were last used may be missing");
        }
        self.store.copy()
    }

    /// Writes when tokens and keys were last used, if any was since the last call, and removes from the
    /// file what revoking could not. Waits for the disk.
    pub fn save_use(&self) -> Result<(), StoreError> {
        let _one = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        self.save_use_now()
    }

    /// [`Self::save_use`] for a caller that holds `changing`.
    fn save_use_now(&self) -> Result<(), StoreError> {
        let mut left = self
            .not_removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while let Some(id) = left.last() {
            self.store.remove(id)?;
            left.pop();
        }
        drop(left);
        self.save_revoked()?;
        self.keys.save(&self.store)?;
        let used: Vec<_> = self
            .list()
            .into_iter()
            .filter_map(|t| t.unsaved_use().map(|at| (t, at)))
            .collect();
        if used.is_empty() {
            return Ok(());
        }
        self.store.refresh(used.iter().map(|(t, _)| &**t))?;
        for (token, at) in &used {
            token.set_saved(*at);
        }
        Ok(())
    }

    fn list_len(&self) -> usize {
        self.known
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revoked::{Mark, Whom};
    use crate::store::tests::{Dir, full_store};
    use crate::token::Role;

    fn new(name: &str) -> NewToken {
        NewToken {
            name: name.into(),
            role: Role::Source,
            mounts: vec!["/live".into()],
            expires: Some(100),
            priority: None,
        }
    }

    const LIVE: Permission<'_> = Permission::Publish("/live");

    #[test]
    fn a_token_works_until_it_expires_or_is_revoked() {
        let dir = Dir::new("lifecycle");
        let tokens = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        let (a, secret) = tokens.create(new("a"), 1).unwrap();
        let (b, _) = tokens.create(new("b"), 0).unwrap();
        let text = secret.reveal().as_bytes();
        let check = |now| tokens.check(text, LIVE, now).map(|t| t.name.clone());
        assert_eq!(check(99), Ok("a".into()));
        assert_eq!(check(100), Err(Refused::Expired));
        let other = tokens.check(text, Permission::Publish("/other"), 5);
        assert_eq!(other.unwrap_err(), Refused::NotAllowed);
        assert_eq!(
            tokens.check(b"hackme", LIVE, 5).unwrap_err(),
            Refused::Unknown
        );
        // The right ID with another secret: nothing more is said.
        let wrong = format!("cmxt_{}_{}", a.id, "0".repeat(32));
        let wrong = tokens.check(wrong.as_bytes(), LIVE, 500);
        assert_eq!(wrong.unwrap_err(), Refused::Unknown);
        let ids: Vec<_> = tokens.list().iter().map(|t| t.id.clone()).collect();
        assert_eq!(ids, [b.id.clone(), a.id.clone()]);

        tokens.save_use().unwrap();
        drop(tokens);
        let tokens = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        assert_eq!(tokens.get(&a.id).unwrap().last_used(), Some(99));
        assert_eq!(tokens.get(&b.id).unwrap().last_used(), None);
        assert!(tokens.check(text, LIVE, 5).is_ok());
        assert_eq!(tokens.revoke(&a.id).unwrap().unwrap().id, a.id);
        assert_eq!(tokens.check(text, LIVE, 5).unwrap_err(), Refused::Unknown);
        assert!(matches!(
            tokens.revoke(&a.id),
            Err(ChangeError::NoSuchToken)
        ));
        // The use just before must not bring it back.
        tokens.save_use().unwrap();
        drop(tokens);
        let tokens = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        assert!(tokens.get(&a.id).is_none() && tokens.get(&b.id).is_some());
    }

    #[test]
    fn a_priority_can_be_changed_and_is_kept() {
        let dir = Dir::new("priority");
        let tokens = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        let (a, _) = tokens.create(new("a"), 1).unwrap();
        let titles = NewToken {
            role: Role::Metadata,
            ..new("t")
        };
        let (t, _) = tokens.create(titles, 1).unwrap();
        assert_eq!(a.priority(), 50);
        for bad in [0, 101] {
            assert!(tokens.set_priority(&a.id, bad).is_err());
        }
        assert!(tokens.set_priority(&t.id, 50).is_err());
        assert!(matches!(
            tokens.set_priority("00000000", 50),
            Err(ChangeError::NoSuchToken)
        ));
        tokens.set_priority(&a.id, 100).unwrap();
        // Whoever holds the token already sees it.
        assert_eq!(a.priority(), 100);
        tokens.save_use().unwrap();
        drop(tokens);
        let tokens = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        assert_eq!(tokens.get(&a.id).unwrap().priority(), 100);
    }

    #[test]
    fn a_full_disk_loses_nothing_and_a_revoked_token_stays_refused() {
        let dir = Dir::new("full");
        let (store, full) = full_store(&dir.0);
        let tokens = Tokens::load(store).unwrap();
        let (a, secret) = tokens.create(new("a"), 0).unwrap();
        let (b, _) = tokens.create(new("b"), 0).unwrap();

        full.set(true);
        assert!(matches!(
            tokens.create(new("c"), 0),
            Err(ChangeError::Store(_))
        ));
        assert_eq!(tokens.list().len(), 2, "what was not saved is not there");
        let e = tokens.revoke(&a.id).unwrap_err();
        assert!(matches!(e, ChangeError::RevokedInMemoryOnly(_)), "{e}");
        assert!(tokens.check(secret.reveal().as_bytes(), LIVE, 5).is_err());
        assert!(tokens.save_use().is_err());
        assert!(
            tokens.backup().is_err(),
            "the revoked token is still in the file"
        );
        assert!(matches!(
            tokens.set_priority(&b.id, 80),
            Err(ChangeError::Store(_))
        ));
        assert_eq!(b.priority(), 50, "what was not saved does not count");
        let user = |sub: &str| Whom::Sub(sub.into());
        let (_, saved) = tokens.revoke_signed(None, user("u1"), 5).unwrap();
        assert!(saved.is_err());
        assert!(tokens.revoked().ends("u1", "/live", Mark::default()));

        // Room again: no restart needed, and the revocation reaches the file by itself.
        full.set(false);
        tokens.backup().unwrap();
        let (c, _) = tokens.create(new("c"), 1).unwrap();
        drop(tokens);
        let left = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        assert_eq!(left.revoked().len(), 1);
        let left = left.list();
        let mut ids: Vec<_> = left.iter().map(|t| t.id.as_str()).collect();
        let mut expected = [b.id.as_str(), c.id.as_str()];
        ids.sort_unstable();
        expected.sort_unstable();
        assert_eq!(ids, expected);
    }
}
