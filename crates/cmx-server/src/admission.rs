//! Who may listen to a private mount (spec "Listener authentication and premium streams"): for the
//! stream, the metadata channels and the history alike.
//!
//! Everything that a listener can get from a mount is made from an [`Admitted`], and only this module
//! makes one. So an output added later can't forget to ask.
//!
//! - One refusal, whatever the reason: no login, an unknown user, a wrong password, another mount's
//!   user. Also while the mount is off air, and before a relay that runs on demand is started.
//! - An unknown user costs a hash too, so the time doesn't tell who exists.
//! - Wrong logins count towards a lockout of the listeners' own, and wait in a queue of their own: a
//!   radio that keeps trying an old password must not lock out, or hold up, the encoder next to it.
//! - It uses only what this server has in memory, so an edge can decide the same way.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use cmx_auth::Permission;
use cmx_core::config::{MountConfig, MountSettings};
use cmx_icy::auth::parse_basic;
use cmx_icy::request::{Method, RequestHead};

use crate::access::Identity;
use crate::conn::{Ctx, Peer};
use crate::cors::Cors;
use crate::logins::{Login, Secret};
use crate::metrics::AuthKind;
use crate::mounts::MountRuntime;
use crate::response;

/// A user of a private mount.
#[derive(Debug)]
pub(crate) struct User {
    name: Box<str>,
    secret: Arc<Secret>,
}

impl User {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    fn is_same(&self, other: &Self) -> bool {
        self.name == other.name && self.secret.is_same(&other.secret)
    }
}

/// The users of a mount, by name. Those whose secret is not set can't log in, and are left out.
#[derive(Debug, Default)]
pub(crate) struct Users(HashMap<Box<str>, Arc<User>>);

impl Users {
    /// A user of `old` who is still the same stays, and with them what is known about their
    /// password.
    pub(crate) fn load(
        m: &MountConfig,
        env: &dyn Fn(&str) -> Option<String>,
        old: Option<&Self>,
    ) -> Self {
        let user = |(name, var): (&str, &str)| {
            let new = User {
                name: name.into(),
                secret: Arc::new(Secret::load(Some(var), env)?),
            };
            let old = old
                .and_then(|o| o.0.get(name))
                .filter(|o| o.is_same(&new))
                .cloned();
            Some((name.into(), old.unwrap_or_else(|| Arc::new(new))))
        };
        Self(m.users().filter_map(user).collect())
    }

    pub(crate) fn get(&self, name: &str) -> Option<Arc<User>> {
        self.0.get(name).cloned()
    }

    /// Clients that are here as this user: each of them, and nothing else, keeps the user it logged in
    /// as.
    pub(crate) fn clients(&self, name: &str) -> usize {
        self.0.get(name).map_or(0, |u| Arc::strong_count(u) - 1)
    }

    /// The same user here, if there is one with the same secret.
    pub(crate) fn same(&self, user: &User) -> Option<Arc<User>> {
        let here = self.0.get(&user.name)?;
        here.is_same(user).then(|| Arc::clone(here))
    }
}

/// A mount, for a client that may have what it sends.
#[derive(Debug, Clone)]
pub(crate) struct Admitted {
    mount: Arc<MountRuntime>,
    user: Option<Arc<User>>,
}

impl Admitted {
    /// For a client on the control socket: root or the server's own user.
    pub(crate) fn local(mount: Arc<MountRuntime>) -> Self {
        Self { mount, user: None }
    }

    #[cfg(test)]
    pub(crate) fn for_test(mount: Arc<MountRuntime>) -> Self {
        Self { mount, user: None }
    }

    pub(crate) fn user(&self) -> Option<&Arc<User>> {
        self.user.as_ref()
    }

    pub(crate) fn into_parts(self) -> (Arc<MountRuntime>, Option<Arc<User>>) {
        (self.mount, self.user)
    }
}

impl Deref for Admitted {
    type Target = Arc<MountRuntime>;
    fn deref(&self) -> &Self::Target {
        &self.mount
    }
}

/// Why a client doesn't get in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Denied {
    Login,
    /// Too many logins are waiting.
    Busy,
    LockedOut(Duration),
}

/// Decides about a request for `mount`. `api_tokens`: one that may look at the mounts will do as well
/// (the history is part of the API).
pub(crate) async fn admit(
    ctx: &Ctx,
    mount: Arc<MountRuntime>,
    head: &RequestHead,
    peer: Peer,
    api_tokens: bool,
) -> Result<Admitted, Denied> {
    if !mount.config().is_private() {
        return Ok(Admitted { mount, user: None });
    }
    // Every browser starts without a login: that is no guess.
    let Some(sent) = head.header("authorization") else {
        return Err(Denied::Login);
    };
    let basic = parse_basic(sent);
    let bearer = crate::api::bearer(head).filter(|_| api_tokens);
    if basic.is_none() && bearer.is_none() {
        return Err(Denied::Login);
    }
    ctx.listener_lockout
        .check(peer)
        .map_err(Denied::LockedOut)?;
    if let Some(token) = bearer {
        return match crate::access::identify(ctx, token) {
            Identity::Known(t) if t.role_allows(Permission::View) => {
                Ok(Admitted { mount, user: None })
            }
            // Valid, so no guess.
            Identity::Known(_) => Err(Denied::Login),
            Identity::Unusable => Err(Denied::Busy),
            Identity::Refused(why, token) => {
                let reason = crate::access::reason(why);
                ctx.audit
                    .refused(peer, Some(&mount.path), reason, token.as_deref());
                ctx.listener_lockout.failed(peer);
                ctx.metrics.auth_failed(AuthKind::Listener);
                Err(Denied::Login)
            }
        };
    }
    let Some(sent) = basic else {
        return Err(Denied::Login);
    };
    let user = std::str::from_utf8(&sent.user)
        .ok()
        .and_then(|name| mount.user(name));
    let secret = user.as_ref().map(|u| &u.secret);
    let login = ctx
        .listener_logins
        .check_listener(&ctx.listener_lockout, peer, secret, &sent.password)
        .await;
    match login {
        // Who, if not somebody here: nobody else has a secret to match.
        Login::Ok if user.is_some() => {
            if let Some(u) = &user {
                tracing::debug!(mount = %mount.path, user = %u.name, %peer, "listener logged in");
            }
            Ok(Admitted { mount, user })
        }
        Login::Ok | Login::Wrong => {
            // Without the name that was sent: people type passwords there.
            tracing::debug!(mount = %mount.path, %peer, "listener refused: wrong login");
            ctx.audit
                .refused(peer, Some(&mount.path), "wrong_password", None);
            ctx.metrics.auth_failed(AuthKind::Listener);
            Err(Denied::Login)
        }
        Login::LockedOut(left) => Err(Denied::LockedOut(left)),
        Login::Busy => Err(Denied::Busy),
    }
}

impl Denied {
    /// The answer. `cors`: it is for a JSON channel, and pages of the mount's `cors_origins` may
    /// see it.
    pub(crate) fn answer(
        self,
        head: &RequestHead,
        settings: &MountSettings,
        cors: bool,
    ) -> Vec<u8> {
        let mut answer = match self {
            Self::Busy => crate::logins::busy(head.version),
            Self::LockedOut(left) => crate::lockout::too_many(head.version, left),
            Self::Login => response::simple(
                head.version,
                401,
                "Unauthorized",
                &[(
                    "WWW-Authenticate",
                    "Basic realm=\"Castomatrix\", charset=\"UTF-8\"",
                )],
                "a login is needed\n",
                false,
            ),
        };
        if cors {
            answer = Cors::of(head, settings).add_to(answer);
        }
        if head.method == Method::Head {
            response::head_of(answer)
        } else {
            answer
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmx_core::config::Config;

    fn users(text: &str, env: &[(&str, &str)], old: Option<&Users>) -> Users {
        let config = Config::parse(&format!(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/a\"\naccess = \"private\"\nauth = [\"basic\"]\n[mount.basic.users]\n{text}"
        ))
        .unwrap();
        let env = |var: &str| {
            let found = env.iter().find(|(n, _)| *n == var);
            found.map(|(_, v)| (*v).to_owned())
        };
        Users::load(&config.mounts[0], &env, old)
    }

    #[test]
    fn a_user_stays_the_same_until_the_secret_changes() {
        let text = "ana = \"A\"\nbo = \"B\"\nunset = \"U\"";
        let hash = cmx_core::password::hash("anas-password").unwrap();
        let first = users(text, &[("A", &hash), ("B", "bos-password")], None);
        assert_eq!(first.0.len(), 2, "without a secret nobody can log in");
        let (ana, bo) = (&first.0["ana"], &first.0["bo"]);

        let same = users(text, &[("A", &hash), ("B", "bos-password")], Some(&first));
        assert!(Arc::ptr_eq(&same.0["ana"], ana) && Arc::ptr_eq(&same.0["bo"], bo));
        // Even the same password: with another hash nobody can tell.
        let again = cmx_core::password::hash("anas-password").unwrap();
        let next = users(text, &[("A", &again), ("B", "another-one")], Some(&first));
        assert!(next.same(ana).is_none() && next.same(bo).is_none());
        // The name counts too.
        let swapped = users("ana = \"B\"", &[("B", "bos-password")], None);
        assert!(swapped.same(ana).is_none() && swapped.same(bo).is_none());
        // On another mount, or after a reload that kept nothing.
        let other = users("bo = \"X\"", &[("X", "bos-password")], None);
        assert!(other.same(bo).is_some());
    }
}
