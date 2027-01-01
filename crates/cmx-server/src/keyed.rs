//! Listeners with a listen key (`cmxk_…`): checking one, and who is here with one.
//!
//! - A key that has the right form and is refused never counts towards the lockout. A radio with a
//!   revoked key tries again all day, and would lock out everybody behind its address; and there
//!   is nothing to guess.
//! - Over plain HTTP it is taken only where the mount says so (`require_tls = false`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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
}

impl Clients {
    pub(crate) fn all(&self) -> usize {
        self.all.load(Ordering::Acquire)
    }

    /// Those over plain HTTP.
    pub(crate) fn plain(&self) -> usize {
        self.plain.load(Ordering::Acquire)
    }
}

/// A client with a listen key, counted for as long as it is there.
#[derive(Debug)]
pub(crate) struct Keyed {
    key: Arc<ListenKey>,
    keys: Arc<Tokens>,
    /// Somebody on the way could read it.
    plain: bool,
    counted: Arc<Clients>,
}

impl Keyed {
    fn new(key: Arc<ListenKey>, keys: Arc<Tokens>, plain: bool, clients: &Arc<Clients>) -> Self {
        clients.all.fetch_add(1, Ordering::AcqRel);
        if plain {
            clients.plain.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            key,
            keys,
            plain,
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
    }

    /// The same client on a mount with these `clients`; `None`: it is there already.
    pub(crate) fn on(&self, clients: &Arc<Clients>) -> Option<Self> {
        (!Arc::ptr_eq(&self.counted, clients)).then(|| {
            let (key, keys) = (Arc::clone(&self.key), Arc::clone(&self.keys));
            Self::new(key, keys, self.plain, clients)
        })
    }
}

impl Drop for Keyed {
    fn drop(&mut self) {
        self.counted.all.fetch_sub(1, Ordering::AcqRel);
        if self.plain {
            self.counted.plain.fetch_sub(1, Ordering::AcqRel);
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
    match keys.check_key(text, &mount.path, cmx_auth::unix_now()) {
        Ok(key) => {
            tracing::debug!(
                mount = %mount.path, key = %key.id, user = key.sub.as_deref(), %peer, plain,
                "listener came with a listen key"
            );
            let keyed = Keyed::new(key, keys, plain, mount.keyed());
            Ok(Admitted::by_key(mount, User::Key(keyed)))
        }
        Err(why) => {
            let form = cmx_auth::listen_key::parse(text);
            // Only its holder may learn from the log that there is one with this ID.
            let id = form.filter(|_| why != Refused::Unknown).map(|f| f.id());
            tracing::debug!(mount = %mount.path, key = id, %peer, reason = %why, "listener refused: listen key");
            ctx.audit
                .refused(peer, Some(&mount.path), reason(why), None);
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
