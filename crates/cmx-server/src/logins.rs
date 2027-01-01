//! Checking passwords and access tokens ([`crate::access`]): the three ways to log in (a source, `updinfo`,
//! the metadata API) all come through [`Logins::check`].
//!
//! Tokens need no slow hash and are answered at once. The rest is about passwords.
//!
//! An Argon2id hash costs tens of milliseconds of CPU and 19 MiB, by design, so:
//! - it runs on a blocking thread, never on one that streams, and one at a time;
//! - a few logins wait their turn, the rest are told to come back;
//! - when its turn comes, a login's address is looked up in the lockout again, and a wrong
//!   password is counted before the next one gets its turn. So guesses sent in parallel get no
//!   further than guesses sent one by one;
//! - the last right password of each secret is remembered as a keyed fingerprint, and needs no
//!   hashing. Encoders log in again for every title, and one that reconnects gets in past a
//!   queue full of guesses;
//! - a miss of that quick check is charged to the address at once, with the lockout's limits. Over
//!   them it gets no quick answers, only the queue's, which are counted. That locks nobody out.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use aws_lc_rs::hmac;
use cmx_auth::{Permission, Token};
use cmx_core::config::Limits;
use cmx_core::password::{Hashed, PREFIX};
use cmx_icy::auth::constant_time_eq;
use cmx_icy::request::Version;
use tokio::sync::Semaphore;

use crate::access::{self, Answer};
use crate::conn::{Ctx, Peer};
use crate::lockout::Lockout;
use crate::metrics::AuthKind;
use crate::response;

/// Logins that may wait for a hash, the one being checked included.
const QUEUE: usize = 16;
/// The same for listeners, who all come back at once after a restart.
const LISTENER_QUEUE: usize = 64;

/// A configured password. Never printed.
pub(crate) enum Secret {
    /// From an environment variable.
    Plain(Vec<u8>),
    Hashed(Box<HashedSecret>),
}

pub(crate) struct HashedSecret {
    hash: Hashed,
    /// The hash as it was written.
    text: Box<str>,
    /// Random, for this secret in this process.
    key: hmac::Key,
    /// Of the last password that matched.
    known: RwLock<Option<hmac::Tag>>,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Secret {
    /// Looks up `var` through `env`; unset or empty means no secret. A hash that can't be used
    /// was refused when the config was loaded; if one gets here all the same, nobody can log in
    /// with it.
    pub(crate) fn load(var: Option<&str>, env: &dyn Fn(&str) -> Option<String>) -> Option<Self> {
        let value = var.and_then(env).filter(|v| !v.is_empty())?;
        if !value.starts_with(PREFIX) {
            return Some(Self::Plain(value.into_bytes()));
        }
        let hash = Hashed::parse(&value).ok()?;
        let mut key = [0u8; 32];
        aws_lc_rs::rand::fill(&mut key).ok()?;
        Some(Self::Hashed(Box::new(HashedSecret {
            hash,
            text: value.into(),
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            known: RwLock::new(None),
        })))
    }

    /// Whether the config gives both the same value.
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Plain(a), Self::Plain(b)) => constant_time_eq(a, b),
            (Self::Hashed(a), Self::Hashed(b)) => a.text == b.text,
            _ => false,
        }
    }

    /// Whether `candidate` is right, if that can be said without hashing. Constant-time.
    pub(crate) fn matches_fast(&self, candidate: &[u8]) -> bool {
        match self {
            Self::Plain(p) => constant_time_eq(p, candidate),
            Self::Hashed(h) => h
                .known
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|tag| hmac::verify(&h.key, candidate, tag.as_ref()).is_ok()),
        }
    }

    /// Hashes `candidate`, if this is a hash, and remembers it if it is right. Slow.
    fn matches_slow(&self, candidate: &[u8]) -> bool {
        let Self::Hashed(h) = self else {
            return false;
        };
        let ok = h.hash.verify(candidate);
        if ok {
            *h.known.write().unwrap_or_else(PoisonError::into_inner) =
                Some(hmac::sign(&h.key, candidate));
        }
        ok
    }
}

/// What came of a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Login {
    Ok,
    /// Already counted, for the lockout and `/metrics`.
    Wrong,
    /// The address was locked out while this login waited.
    LockedOut(Duration),
    /// Too many logins are waiting, or a token can't be checked now.
    Busy,
}

/// The queue for hashing.
#[derive(Debug)]
pub(crate) struct Logins {
    waiting: Arc<Semaphore>,
    turn: Arc<Semaphore>,
    /// Quick checks that missed, per address.
    misses: Lockout,
    /// Nobody's password, hashed when the first listener needs it.
    nobody: tokio::sync::OnceCell<Arc<Secret>>,
    /// Hashes computed and logins turned away, for `/metrics`.
    pub(crate) hashed: AtomicU64,
    pub(crate) busy: AtomicU64,
}

impl Logins {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self::with_queue(limits, QUEUE)
    }

    pub(crate) fn for_listeners(limits: &Limits) -> Self {
        Self::with_queue(limits, LISTENER_QUEUE)
    }

    fn with_queue(limits: &Limits, queue: usize) -> Self {
        Self {
            waiting: Arc::new(Semaphore::new(queue)),
            turn: Arc::new(Semaphore::new(1)),
            misses: Lockout::quiet(limits),
            nobody: tokio::sync::OnceCell::new(),
            hashed: AtomicU64::new(0),
            busy: AtomicU64::new(0),
        }
    }

    /// Applies new `limits.auth_*` (reload).
    pub(crate) fn set_limits(&self, limits: &Limits) {
        self.misses.set_limits(limits);
    }

    /// Checks `candidate`: an access token that allows `may`, or one of `secrets` (none: it is
    /// wrong). Returns the token too, if it was one. The caller has asked the lockout about `peer`
    /// already.
    pub(crate) async fn check(
        ctx: &Ctx,
        peer: Peer,
        kind: AuthKind,
        secrets: &[Arc<Secret>],
        candidate: &[u8],
        may: Permission<'_>,
    ) -> (Login, Option<Arc<Token>>) {
        let mount = match may {
            Permission::Publish(m) | Permission::SetMetadata(m) | Permission::Operate(m)
                if !m.is_empty() =>
            {
                Some(m)
            }
            _ => None,
        };
        match access::check(ctx, candidate, may) {
            Some(Answer::Ok(token)) => return (Login::Ok, Some(token)),
            Some(Answer::Unusable) => return (Login::Busy, None),
            Some(Answer::Refused(why, token)) => {
                ctx.audit
                    .refused(peer, mount, access::reason(why), token.as_deref());
                ctx.lockout.failed(peer);
                ctx.metrics.auth_failed(kind);
                return (Login::Wrong, None);
            }
            None => {}
        }
        let login = ctx.logins.run(&ctx.lockout, peer, secrets, candidate).await;
        if login == Login::Wrong {
            ctx.audit.refused(peer, mount, "wrong_password", None);
            ctx.metrics.auth_failed(kind);
        }
        (login, None)
    }

    /// Checks a listener's password against the user's secret; `None`: there is no such user. A wrong
    /// one costs one hash either way, also if the secret is not hashed.
    pub(crate) async fn check_listener(
        &self,
        lockout: &Lockout,
        peer: Peer,
        secret: Option<&Arc<Secret>>,
        candidate: &[u8],
    ) -> Login {
        let mut secrets: Vec<Arc<Secret>> = secret.into_iter().cloned().collect();
        if !matches!(secrets.first().map(|s| &**s), Some(Secret::Hashed(_))) {
            let Ok(nobody) = self.nobody.get_or_try_init(nobody).await else {
                return Login::Busy;
            };
            secrets.push(Arc::clone(nobody));
        }
        self.run(lockout, peer, &secrets, candidate).await
    }

    async fn run(
        &self,
        lockout: &Lockout,
        peer: Peer,
        secrets: &[Arc<Secret>],
        candidate: &[u8],
    ) -> Login {
        let wrong = || {
            lockout.failed(peer);
            Login::Wrong
        };
        let fast = || secrets.iter().any(|s| s.matches_fast(candidate));
        let slow: Vec<Arc<Secret>> = secrets
            .iter()
            .filter(|s| matches!(***s, Secret::Hashed(_)))
            .cloned()
            .collect();
        if slow.is_empty() {
            return if fast() { Login::Ok } else { wrong() };
        }
        // Without this count, an address could keep the queue full and tell a right password
        // (let in) from a wrong one (`Busy`, not in the lockout's count) as often as it likes.
        let charged = self.misses.check(peer).is_ok();
        if charged {
            if fast() {
                return Login::Ok;
            }
            self.misses.failed(peer);
        }
        // Only this login's own charge: otherwise one right password would buy guesses at another.
        let right = || {
            if charged {
                self.misses.forgive(peer);
            }
            Login::Ok
        };
        let Ok(place) = Arc::clone(&self.waiting).try_acquire_owned() else {
            self.busy.fetch_add(1, Ordering::Relaxed);
            return Login::Busy;
        };
        let Ok(turn) = Arc::clone(&self.turn).acquire_owned().await else {
            return Login::Busy;
        };
        if let Err(left) = lockout.check(peer) {
            return Login::LockedOut(left);
        }
        // The one before may have been the same encoder.
        if fast() {
            return right();
        }
        self.hashed.fetch_add(slow.len() as u64, Ordering::Relaxed);
        let candidate = candidate.to_vec();
        // The turn goes along: if this login is dropped meanwhile, the hash still runs.
        let checked = tokio::task::spawn_blocking(move || {
            let ok = slow.iter().any(|s| s.matches_slow(&candidate));
            (ok, turn, place)
        })
        .await;
        match checked {
            Ok((true, ..)) => right(),
            // Counted before the turn is given back.
            Ok((false, _turn, _place)) => wrong(),
            Err(e) => {
                tracing::error!(error = %e, "a password check failed");
                Login::Busy
            }
        }
    }
}

/// A hash that no password has.
async fn nobody() -> Result<Arc<Secret>, ()> {
    let make = || {
        let mut random = [0u8; 32];
        aws_lc_rs::rand::fill(&mut random).ok()?;
        let password: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let hash = cmx_core::password::hash(&password).ok()?;
        Secret::load(Some("nobody"), &|_| Some(hash.clone())).map(Arc::new)
    };
    let made = tokio::task::spawn_blocking(make).await;
    made.ok().flatten().ok_or(())
}

/// `503` for [`Login::Busy`].
pub(crate) fn busy(version: Version) -> Vec<u8> {
    response::simple(
        version,
        503,
        "Service Unavailable",
        &[("Retry-After", "2")],
        "Logins can't be checked right now; try again\n",
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hashed_secret_is_known_after_the_first_right_password() {
        let hash = cmx_core::password::hash("a-long-password").unwrap();
        let s = Secret::load(Some("X"), &|_| Some(hash.clone())).unwrap();
        assert!(!s.matches_fast(b"a-long-password"), "not hashed yet");
        assert!(!s.matches_slow(b"another-password"));
        assert!(!s.matches_fast(b"another-password"));
        assert!(s.matches_slow(b"a-long-password"));
        assert!(s.matches_fast(b"a-long-password"));
        assert!(!s.matches_fast(b"another-password"));
        // The hash itself is not a password.
        assert!(!s.matches_fast(hash.as_bytes()) && !s.matches_slow(hash.as_bytes()));
        assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
    }

    /// The time a wrong login takes must not tell which users there are.
    #[tokio::test]
    async fn every_wrong_listener_login_costs_one_hash() {
        let (lockout, logins) = limited(100);
        let plain =
            Arc::new(Secret::load(Some("X"), &|_| Some("a-plain-password".into())).unwrap());
        let [hashed] = hashed("a-hashed-password");
        for (secret, right) in [
            (None, None),
            (Some(&plain), Some("a-plain-password")),
            (Some(&hashed), Some("a-hashed-password")),
        ] {
            let before = logins.hashed.load(Ordering::Relaxed);
            let wrong = logins.check_listener(&lockout, peer(1), secret, b"a-wrong-password");
            assert_eq!(wrong.await, Login::Wrong);
            assert_eq!(logins.hashed.load(Ordering::Relaxed) - before, 1);
            if let Some(pw) = right {
                let login = logins.check_listener(&lockout, peer(1), secret, pw.as_bytes());
                assert_eq!(login.await, Login::Ok);
            }
        }
    }

    fn peer(last: u8) -> Peer {
        Peer::Tcp(std::net::SocketAddr::from(([192, 0, 2, last], 1)))
    }

    fn limited(max: u32) -> (Lockout, Logins) {
        let limits = Limits {
            auth_max_failures: max,
            ..Limits::default()
        };
        (Lockout::new(&limits), Logins::new(&limits))
    }

    fn hashed(pw: &str) -> [Arc<Secret>; 1] {
        let hash = cmx_core::password::hash(pw).unwrap();
        [Arc::new(
            Secret::load(Some("X"), &|_| Some(hash.clone())).unwrap(),
        )]
    }

    /// With the queue full, "busy" must not come to mean "wrong password".
    #[tokio::test]
    async fn a_full_queue_tells_an_address_nothing_after_a_few_guesses() {
        const RIGHT: &[u8] = b"a-long-password";
        let (lockout, logins) = limited(3);
        let secrets = hashed("a-long-password");
        let run = |p, pw| logins.run(&lockout, peer(p), &secrets, pw);
        assert_eq!(run(1, RIGHT).await, Login::Ok);

        let full = logins.waiting.acquire_many(QUEUE as u32).await.unwrap();
        for _ in 0..3 {
            assert_eq!(run(2, b"a-wrong-password").await, Login::Busy);
        }
        // Right or wrong, the same answer; others are not affected.
        assert_eq!(run(2, RIGHT).await, Login::Busy);
        assert_eq!(run(2, b"a-wrong-password").await, Login::Busy);
        assert_eq!(run(1, RIGHT).await, Login::Ok);
        drop(full);
        // Not locked out.
        assert_eq!(run(2, RIGHT).await, Login::Ok);
        for _ in 0..3 {
            assert_eq!(run(2, b"a-wrong-password").await, Login::Wrong);
        }
        assert!(lockout.check(peer(2)).is_err());
    }

    /// Someone with a password of their own must not get more guesses at another by using it.
    #[tokio::test]
    async fn a_right_password_buys_no_guesses_at_another() {
        const OWN: &[u8] = b"my-own-password";
        const OTHER: &[u8] = b"another-password";
        let (lockout, logins) = limited(3);
        let (own, other) = (hashed("my-own-password"), hashed("another-password"));
        assert_eq!(
            logins.run(&lockout, peer(1), &other, OTHER).await,
            Login::Ok
        );
        assert_eq!(logins.run(&lockout, peer(2), &own, OWN).await, Login::Ok);

        let fill = || logins.waiting.acquire_many(QUEUE as u32);
        let full = fill().await.unwrap();
        for _ in 0..3 {
            let login = logins.run(&lockout, peer(2), &other, b"wrong").await;
            assert_eq!(login, Login::Busy);
        }
        drop(full);
        for _ in 0..5 {
            assert_eq!(logins.run(&lockout, peer(2), &own, OWN).await, Login::Ok);
        }
        let _full = fill().await.unwrap();
        // Right, and still no quick answer.
        let login = logins.run(&lockout, peer(2), &other, OTHER).await;
        assert_eq!(login, Login::Busy);
    }

    /// A host with more mounts than allowed failures keeps its quick answers.
    #[tokio::test]
    async fn right_passwords_are_not_charged() {
        let (lockout, logins) = limited(2);
        let all: Vec<_> = (0..4).map(|i| format!("a-long-password-{i}")).collect();
        let secrets: Vec<_> = all.iter().map(|p| hashed(p)).collect();
        for (pw, s) in all.iter().zip(&secrets) {
            let login = logins.run(&lockout, peer(1), s, pw.as_bytes()).await;
            assert_eq!(login, Login::Ok);
        }
        let _full = logins.waiting.acquire_many(QUEUE as u32).await.unwrap();
        for (pw, s) in all.iter().zip(&secrets) {
            let login = logins.run(&lockout, peer(1), s, pw.as_bytes()).await;
            assert_eq!(login, Login::Ok);
        }
    }

    #[test]
    fn a_damaged_hash_never_becomes_a_plain_password() {
        assert!(Secret::load(Some("X"), &|_| Some("$argon2id$oops".into())).is_none());
        assert!(Secret::load(Some("X"), &|_| Some(String::new())).is_none());
        assert!(Secret::load(None, &|_| Some("x".into())).is_none());
    }
}
