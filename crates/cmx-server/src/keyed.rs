//! Listeners with a listen key (`cmxk_…`): checking one, and who is here with one.
//!
//! - A key that has the right form and is refused never counts towards the lockout. A radio with a
//!   revoked key tries again all day, and would lock out everybody behind its address; and there
//!   is nothing to guess.
//! - Over plain HTTP it is taken only where the mount says so (`require_tls = false`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cmx_auth::revoked::Mark;
use cmx_auth::{ListenKey, Refused, Tokens};
use cmx_core::config::{AuthMethod, MountConfig};

use crate::admission::{Admitted, Denied, User};
use crate::conn::{Ctx, Peer};
use crate::metrics::AuthKind;
use crate::mounts::MountRuntime;

/// How many clients of one mount came with a listen key.
#[derive(Debug, Default)]
pub(crate) struct Clients {
    all: AtomicUsize,
    plain: AtomicUsize,
    /// How many with which key, by its ID.
    by_key: Mutex<HashMap<Box<str>, Here>>,
}

#[derive(Debug, Default)]
struct Here {
    all: usize,
    /// Those who go when the key expires.
    ending: usize,
}

impl Clients {
    pub(crate) fn all(&self) -> usize {
        self.all.load(Ordering::Acquire)
    }

    /// Those over plain HTTP.
    pub(crate) fn plain(&self) -> usize {
        self.plain.load(Ordering::Acquire)
    }

    fn by_key(&self) -> MutexGuard<'_, HashMap<Box<str>, Here>> {
        self.by_key.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Those with this key.
    fn with(&self, id: &str) -> usize {
        self.by_key().get(id).map_or(0, |h| h.all)
    }

    /// Whether somebody has to go because their key is expired.
    fn any_to_end(&self, expired: impl Fn(&str) -> bool) -> bool {
        let by_key = self.by_key();
        by_key.iter().any(|(id, h)| h.ending > 0 && expired(id))
    }
}

/// A client with a listen key, counted for as long as it is there.
#[derive(Debug)]
pub(crate) struct Keyed {
    key: Arc<ListenKey>,
    keys: Arc<Tokens>,
    /// Somebody on the way could read it.
    plain: bool,
    /// `enforce_expiry` of the mount it asked for, when it came.
    ends: bool,
    /// When it came.
    mark: Mark,
    counted: Arc<Clients>,
}

impl Keyed {
    fn new(
        key: Arc<ListenKey>,
        keys: Arc<Tokens>,
        (plain, ends): (bool, bool),
        mark: Mark,
        clients: &Arc<Clients>,
    ) -> Self {
        let mut by_key = clients.by_key();
        let here = by_key.entry(key.id.as_str().into()).or_default();
        here.all += 1;
        here.ending += usize::from(ends);
        drop(by_key);
        clients.all.fetch_add(1, Ordering::AcqRel);
        if plain {
            clients.plain.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            key,
            keys,
            plain,
            ends,
            mark,
            counted: Arc::clone(clients),
        }
    }

    pub(crate) fn key(&self) -> &ListenKey {
        &self.key
    }

    /// Whether it may have what `mount` sends: now, or after something changed.
    pub(crate) fn may_hear(&self, mount: &str, config: &MountConfig) -> bool {
        config.takes(AuthMethod::Key)
            && !(self.plain && config.require_tls)
            && self.keys.key_still_opens(&self.key, mount)
            && !self.is_ended(mount)
            && !(self.ends && self.keys.key_expired(&self.key.id, cmx_auth::unix_now()))
    }

    /// Whether the streams of its user were ended since it came. It may come again.
    fn is_ended(&self, mount: &str) -> bool {
        let sub = self.key.sub.as_deref();
        sub.is_some_and(|sub| self.keys.revoked().ends(sub, mount, self.mark))
    }

    /// The same client on a mount with these `clients`; `None`: it is there already.
    pub(crate) fn on(&self, clients: &Arc<Clients>) -> Option<Self> {
        (!Arc::ptr_eq(&self.counted, clients)).then(|| {
            let (key, keys) = (Arc::clone(&self.key), Arc::clone(&self.keys));
            Self::new(key, keys, (self.plain, self.ends), self.mark, clients)
        })
    }
}

impl Drop for Keyed {
    fn drop(&mut self) {
        let mut by_key = self.counted.by_key();
        if let Some(here) = by_key.get_mut(self.key.id.as_str()) {
            here.all -= 1;
            here.ending -= usize::from(self.ends);
            if here.all == 0 {
                by_key.remove(self.key.id.as_str());
            }
        }
        drop(by_key);
        self.counted.all.fetch_sub(1, Ordering::AcqRel);
        if self.plain {
            self.counted.plain.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// How many came with the key `id`, sound and titles.
pub(crate) fn here(ctx: &Ctx, id: &str) -> usize {
    let private = |m: &Arc<MountRuntime>| m.config().is_private();
    let mounts = ctx.mounts.sorted();
    let with = mounts.iter().filter(|m| private(m));
    with.map(|m| m.keyed().with(id)).sum()
}

/// Disconnects whoever came with the key `id` to a mount that it doesn't open any more, sound and
/// titles. Returns how many that were. Call it after the change: a client that isn't counted yet looks
/// again once it is.
pub(crate) fn cut_off(ctx: &Ctx, id: &str, opens: impl Fn(&str) -> bool) -> usize {
    let mut all = 0;
    for mount in ctx.mounts.sorted() {
        let here = mount.keyed().with(id);
        if here > 0 && mount.config().is_private() && !opens(&mount.path) {
            mount.look_again();
            all += here;
        }
    }
    all
}

/// Disconnects those whose key has expired where the mount says so, sound and titles. Called every second: a
/// key can get another date while somebody listens with it.
pub(crate) fn end_expired(ctx: &Ctx, now: u64) {
    let Ok(keys) = ctx.access.tokens() else {
        return;
    };
    for mount in ctx.mounts.sorted() {
        let any = |m: &MountRuntime| m.keyed().any_to_end(|id| keys.key_expired(id, now));
        if mount.config().is_private() && any(&mount) {
            mount.look_again();
        }
    }
}

/// For the audit log.
fn reason(why: Refused) -> &'static str {
    match why {
        Refused::Unknown => "unknown_listen_key",
        Refused::Expired => "expired_listen_key",
        Refused::NotAllowed => "wrong_mount",
    }
}

/// Decides about a client that sent `text` as its key. Quick: no disk, no slow hash.
pub(crate) fn admit(
    ctx: &Ctx,
    mount: Arc<MountRuntime>,
    text: &[u8],
    peer: Peer,
    plain: bool,
) -> Result<Admitted, Denied> {
    // Nobody can say whether it is right: not let in, and told to come back.
    let keys = ctx.access.tokens().map_err(|_| {
        tracing::debug!(mount = %mount.path, %peer, "listen key not checked: there is no usable state file");
        Denied::Busy
    })?;
    let mark = keys.revoked().mark();
    match keys.check_key(text, &mount.path, cmx_auth::unix_now()) {
        Ok(key) => {
            tracing::debug!(
                mount = %mount.path, key = %key.id, user = key.sub.as_deref(), %peer, plain,
                "listener came with a listen key"
            );
            let ends = mount.config().enforce_expiry;
            let keyed = Keyed::new(key, keys, (plain, ends), mark, mount.keyed());
            Ok(Admitted::by_key(mount, User::Key(keyed)))
        }
        Err(why) => {
            let form = cmx_auth::listen_key::parse(text);
            // Only its holder may learn from the log that there is one with this ID.
            let id = form.filter(|_| why != Refused::Unknown).map(|f| f.id());
            tracing::debug!(mount = %mount.path, key = id, %peer, reason = %why, "listener refused: listen key");
            let key = id.and_then(|id| keys.listen_key(None, id));
            ctx.audit
                .refused_key(peer, &mount.path, reason(why), key.as_deref());
            if form.is_none() {
                ctx.listener_lockout.failed(peer);
            }
            ctx.metrics.auth_failed(AuthKind::Listener);
            Err(Denied::Login)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Programs read them.
    #[test]
    fn the_reasons_are_in_the_schema_of_the_audit_log() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/schema/audit-v1.json")).unwrap();
        let known = schema["properties"]["reason"]["examples"]
            .as_array()
            .unwrap();
        for why in [Refused::Unknown, Refused::Expired, Refused::NotAllowed] {
            assert!(known.contains(&reason(why).into()), "{why:?}");
        }
    }
}
