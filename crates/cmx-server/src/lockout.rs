//! Per-IP lockout after repeated wrong logins on source and admin endpoints (spec "Security
//! model → Already in v0.1"). Guessing source passwords is a common attack on public Icecast
//! servers; this caps it at `limits.auth_max_failures` guesses per `limits.auth_lockout`.
//!
//! - Wrong credentials count; a request without credentials (the first leg of a `401`
//!   challenge) does not.
//! - A successful login does not reset the count, so a valid password for one mount can't be
//!   used to keep guessing another mount's password from the same address.
//! - While an address is locked out its credentials are never checked, so a right guess
//!   during the lockout gains nothing.
//! - IPv6 addresses count per `/64`, the block one user usually controls. Networks with many
//!   `/64`s are cheap too (a `/48` has 65,536), so once [`MAX_PER_NET`] of one `/48` have
//!   failures, the others of it count together.
//! - Unix-socket peers share one count: such a socket usually sits behind a reverse proxy, so
//!   exempting it would exempt every client of that proxy. Clients behind a TCP proxy
//!   without the PROXY protocol likewise share its address.
//! - The tables are bounded, one for IPv4 (and Unix sockets), one for IPv6, so a flood from one
//!   family doesn't reach the other. While one is full of live entries, new addresses are counted in one
//!   of [`OVERFLOW_BUCKETS`] shared entries (picked by a hash keyed per process) instead of
//!   pushing out known ones. A botnet can neither erase the record of a locked-out address nor
//!   guess without limit from addresses the table can't hold, and locking one bucket leaves
//!   the other newcomers in.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use cmx_core::config::Limits;
use cmx_icy::request::Version;

use crate::conn::Peer;
use crate::response;

/// Most addresses tracked at once per table (about 4 MiB at worst).
const MAX_ENTRIES: usize = 65_536;
/// Most `/64`s of one IPv6 `/48` tracked separately.
const MAX_PER_NET: u32 = 64;
/// Shared entries for addresses the full table can't hold.
const OVERFLOW_BUCKETS: usize = 64;
/// A full table is scanned for expired entries at most this often.
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// The unit a lockout applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    /// An IPv4 address or an IPv6 `/64`.
    Ip(IpAddr),
    /// An IPv6 `/48` whose further `/64`s count together.
    Net48(Ipv6Addr),
    /// Every Unix-socket peer.
    Unix,
}

/// The `/bits` network of `ip`.
fn network(ip: Ipv6Addr, bits: u32) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(ip) & !((1u128 << (128 - bits)) - 1))
}

impl Key {
    pub(crate) fn of(peer: Peer) -> Self {
        match peer {
            Peer::Tcp(addr) => Self::ip(addr.ip()),
            Peer::Forwarded { client, .. } => Self::ip(client),
            Peer::Unix => Self::Unix,
        }
    }

    pub(crate) fn ip(ip: IpAddr) -> Self {
        Self::Ip(match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(network(v6, 64)),
            },
        })
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V4(a)) => write!(f, "{a}"),
            Self::Ip(IpAddr::V6(a)) => write!(f, "{a}/64"),
            Self::Net48(a) => write!(f, "{a}/48"),
            Self::Unix => f.write_str("unix"),
        }
    }
}

#[derive(Debug)]
struct Entry {
    failures: u32,
    /// Start of the counting window.
    since: Instant,
    locked_until: Option<Instant>,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            since: now,
            locked_until: None,
        }
    }

    fn locked(&self, now: Instant) -> Option<Duration> {
        self.locked_until
            .and_then(|t| t.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }
}

/// Wrong-login counts per client address.
/// The lockout's settings (`limits.auth_*`).
#[derive(Debug, Clone, Copy)]
struct Params {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
}

impl Params {
    fn of(limits: &Limits) -> Self {
        Self {
            max_failures: limits.auth_max_failures,
            window: limits.auth_failure_window.as_std(),
            lockout: limits.auth_lockout.as_std(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Lockout {
    /// `limits.auth_*`; replaced on reload.
    params: std::sync::RwLock<Params>,
    /// Picks a key's overflow bucket; random per process, so buckets can't be aimed at.
    hasher: RandomState,
    state: Mutex<State>,
    /// Lockouts started, for `/metrics`.
    lockouts: std::sync::atomic::AtomicU64,
    /// Whether a lockout is worth a line in the log.
    logged: bool,
    /// Told of each lockout.
    audit: Option<std::sync::Arc<crate::audit::Audit>>,
}

#[derive(Debug)]
struct State {
    v4: Table,
    v6: Table,
}

impl State {
    fn table(&mut self, key: &Key) -> &mut Table {
        match key {
            Key::Ip(IpAddr::V6(_)) | Key::Net48(_) => &mut self.v6,
            Key::Ip(IpAddr::V4(_)) | Key::Unix => &mut self.v4,
        }
    }
}

#[derive(Debug)]
struct Table {
    entries: HashMap<Key, Entry>,
    /// `/64` entries per IPv6 `/48`.
    nets: HashMap<Ipv6Addr, u32>,
    /// Used only while `entries` is full; see [`OVERFLOW_BUCKETS`].
    overflow: Vec<Option<Entry>>,
    last_prune: Option<Instant>,
}

impl Table {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            nets: HashMap::new(),
            overflow: (0..OVERFLOW_BUCKETS).map(|_| None).collect(),
            last_prune: None,
        }
    }

    /// Drops expired entries, unless that was done a moment ago.
    fn prune(&mut self, window: Duration, now: Instant) {
        let due = self
            .last_prune
            .is_none_or(|t| now.saturating_duration_since(t) >= PRUNE_INTERVAL);
        if !due {
            return;
        }
        self.last_prune = Some(now);
        let nets = &mut self.nets;
        self.entries.retain(|k, e| {
            let keep = !Lockout::expired(e, window, now);
            if let (false, Key::Ip(IpAddr::V6(a))) = (keep, k) {
                let net = network(*a, 48);
                if let Some(n) = nets.get_mut(&net) {
                    *n -= 1;
                    if *n == 0 {
                        nets.remove(&net);
                    }
                }
            }
            keep
        });
    }

    /// The key to count `key` under: itself, or its `/48` when that has too many `/64`s.
    fn grouped(&mut self, key: Key, window: Duration, now: Instant) -> Key {
        let Key::Ip(IpAddr::V6(a)) = key else {
            return key;
        };
        let net = network(a, 48);
        let crowded = |t: &Self| t.nets.get(&net).is_some_and(|n| *n >= MAX_PER_NET);
        if self.entries.contains_key(&key) || !crowded(self) {
            return key;
        }
        self.prune(window, now);
        if crowded(self) { Key::Net48(net) } else { key }
    }

    /// Whether `key` must use an overflow bucket: it is not in the table and the table is
    /// still full after dropping expired entries.
    fn overflowed(&mut self, key: &Key, window: Duration, now: Instant) -> bool {
        if self.entries.contains_key(key) || self.entries.len() < MAX_ENTRIES {
            return false;
        }
        self.prune(window, now);
        self.entries.len() >= MAX_ENTRIES
    }

    /// The entry of `key`, made if it is new.
    fn entry(&mut self, key: Key, now: Instant) -> &mut Entry {
        if let (Key::Ip(IpAddr::V6(a)), false) = (key, self.entries.contains_key(&key)) {
            *self.nets.entry(network(a, 48)).or_insert(0) += 1;
        }
        self.entries.entry(key).or_insert_with(|| Entry::new(now))
    }
}

impl Lockout {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            params: std::sync::RwLock::new(Params::of(limits)),
            hasher: RandomState::new(),
            lockouts: std::sync::atomic::AtomicU64::new(0),
            logged: true,
            audit: None,
            state: Mutex::new(State {
                v4: Table::new(),
                v6: Table::new(),
            }),
        }
    }

    /// Has lockouts written to the audit log.
    pub(crate) fn with_audit(self, audit: std::sync::Arc<crate::audit::Audit>) -> Self {
        Self {
            audit: Some(audit),
            ..self
        }
    }

    /// The same count for something that locks nobody out ([`crate::logins`]): not logged.
    pub(crate) fn quiet(limits: &Limits) -> Self {
        Self {
            logged: false,
            ..Self::new(limits)
        }
    }

    /// `Err(time left)` while `peer` is locked out.
    pub(crate) fn check(&self, peer: Peer) -> Result<(), Duration> {
        self.check_at(Key::of(peer), Instant::now())
    }

    /// Records a wrong login from `peer`.
    pub(crate) fn failed(&self, peer: Peer) {
        if self.failed_at(Key::of(peer), Instant::now()) {
            self.lockouts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(audit) = &self.audit {
                audit.locked_out(peer);
            }
        }
    }

    /// Takes back one [`Self::failed`] of `peer`, and the lockout it may have started.
    pub(crate) fn forgive(&self, peer: Peer) {
        let (p, now) = (self.params(), Instant::now());
        let mut guard = self.lock();
        let key = Key::of(peer);
        let table = guard.table(&key);
        let key = table.grouped(key, p.window, now);
        // An overflow bucket is shared: what others did there stays.
        if let Some(e) = table.entries.get_mut(&key) {
            e.failures = e.failures.saturating_sub(1);
            if e.failures < p.max_failures {
                e.locked_until = None;
            }
        }
    }

    /// Lockouts started since the server started.
    pub(crate) fn lockouts(&self) -> u64 {
        self.lockouts.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Applies new `limits.auth_*` (reload). Entries already counted or locked keep theirs.
    pub(crate) fn set_limits(&self, limits: &Limits) {
        *self.params.write().unwrap_or_else(PoisonError::into_inner) = Params::of(limits);
    }

    fn params(&self) -> Params {
        *self.params.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // Each update is a few plain field writes; a panic can't leave an entry half-done.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check_at(&self, key: Key, now: Instant) -> Result<(), Duration> {
        let p = self.params();
        if p.max_failures == 0 {
            return Ok(());
        }
        let mut state = self.lock();
        let table = state.table(&key);
        let key = table.grouped(key, p.window, now);
        let entry = if table.overflowed(&key, p.window, now) {
            table.overflow[self.bucket(&key)].as_ref()
        } else {
            table.entries.get(&key)
        };
        match entry.and_then(|e| e.locked(now)) {
            Some(left) => Err(left),
            None => Ok(()),
        }
    }

    /// Returns `true` if this failure locked the address out.
    fn failed_at(&self, key: Key, now: Instant) -> bool {
        let p = self.params();
        if p.max_failures == 0 {
            return false;
        }
        let window = p.window;
        let mut guard = self.lock();
        let table = guard.table(&key);
        let key = table.grouped(key, window, now);
        let (e, who) = if table.overflowed(&key, window, now) {
            let b = self.bucket(&key);
            tracing::debug!(ip = %key, bucket = b, "auth lockout table full; counted in a shared bucket");
            (
                table.overflow[b].get_or_insert_with(|| Entry::new(now)),
                format!("{key} (shared overflow bucket {b})"),
            )
        } else {
            (table.entry(key, now), key.to_string())
        };
        if e.locked(now).is_some() {
            return false;
        }
        if Self::expired(e, window, now) {
            *e = Entry::new(now);
        }
        e.failures += 1;
        if e.failures < p.max_failures {
            return false;
        }
        e.locked_until = Some(now + p.lockout);
        if self.logged {
            // Never the credentials: only who, how often and for how long.
            tracing::warn!(
                ip = %who,
                failures = e.failures,
                lockout = ?p.lockout,
                "address locked out after repeated failed logins"
            );
        }
        true
    }

    fn bucket(&self, key: &Key) -> usize {
        // Truncation is fine: only the low bits pick a bucket.
        #[allow(clippy::cast_possible_truncation)]
        let h = self.hasher.hash_one(key) as usize;
        h % OVERFLOW_BUCKETS
    }

    /// Neither locked out nor inside a counting window any more.
    fn expired(e: &Entry, window: Duration, now: Instant) -> bool {
        e.locked(now).is_none() && now.saturating_duration_since(e.since) >= window
    }
}

/// `429` for a locked-out client, with `Retry-After` in whole seconds.
pub(crate) fn too_many(version: Version, left: Duration) -> Vec<u8> {
    let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    response::simple(
        version,
        429,
        "Too Many Requests",
        &[("Retry-After", &secs.to_string())],
        "Too many failed logins from this address; try again later\n",
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lockout(max: u32, window: u64, lock: u64) -> Lockout {
        Lockout::new(&Limits {
            auth_max_failures: max,
            auth_failure_window: cmx_core::config::Duration::from_secs(window),
            auth_lockout: cmx_core::config::Duration::from_secs(lock),
            ..Limits::default()
        })
    }

    fn ip(s: &str) -> Key {
        Key::ip(s.parse().unwrap())
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn locks_after_max_failures_and_lifts_after_the_lockout() {
        let l = lockout(3, 60, 100);
        let t = Instant::now();
        let a = ip("192.0.2.1");
        assert!(!l.failed_at(a, t));
        assert!(!l.failed_at(a, t + secs(1)));
        assert_eq!(l.check_at(a, t + secs(2)), Ok(()));
        assert!(l.failed_at(a, t + secs(2)));
        assert_eq!(l.check_at(a, t + secs(2)), Err(secs(100)));
        assert_eq!(l.check_at(a, t + secs(52)), Err(secs(50)));
        // Failures during the lockout don't extend it.
        assert!(!l.failed_at(a, t + secs(60)));
        assert_eq!(l.check_at(a, t + secs(102)), Ok(()));
        // Afterwards the count starts again from zero.
        assert!(!l.failed_at(a, t + secs(103)));
        assert!(!l.failed_at(a, t + secs(104)));
        assert_eq!(l.check_at(a, t + secs(104)), Ok(()));
        assert!(l.failed_at(a, t + secs(105)));
    }

    #[test]
    fn failures_older_than_the_window_are_forgotten() {
        let l = lockout(3, 60, 100);
        let t = Instant::now();
        let a = ip("192.0.2.1");
        l.failed_at(a, t);
        l.failed_at(a, t + secs(30));
        // The window opened at t; at t+60 it is over and this is the first failure of a new one.
        assert!(!l.failed_at(a, t + secs(60)));
        assert!(!l.failed_at(a, t + secs(61)));
        assert_eq!(l.check_at(a, t + secs(61)), Ok(()));
        assert!(l.failed_at(a, t + secs(62)));
    }

    #[test]
    fn addresses_are_counted_separately_and_ipv6_per_64() {
        let l = lockout(2, 60, 100);
        let t = Instant::now();
        l.failed_at(ip("2001:db8:1:2::1"), t);
        assert!(l.failed_at(ip("2001:db8:1:2:ffff::9"), t));
        assert!(l.check_at(ip("2001:db8:1:2::abcd"), t).is_err());
        assert_eq!(l.check_at(ip("2001:db8:1:3::1"), t), Ok(()));
        assert_eq!(l.check_at(ip("192.0.2.1"), t), Ok(()));
        // An IPv4-mapped IPv6 address is the IPv4 address.
        l.failed_at(ip("192.0.2.7"), t);
        assert!(l.failed_at(ip("::ffff:192.0.2.7"), t));
        assert!(l.check_at(ip("192.0.2.7"), t).is_err());
        assert_eq!(ip("2001:db8:1:2::1").to_string(), "2001:db8:1:2::/64");
    }

    #[test]
    fn zero_max_failures_turns_it_off() {
        let l = lockout(0, 60, 100);
        let t = Instant::now();
        for _ in 0..100 {
            assert!(!l.failed_at(ip("192.0.2.1"), t));
        }
        assert_eq!(l.check_at(ip("192.0.2.1"), t), Ok(()));
        assert!(l.lock().v4.entries.is_empty());
    }

    #[test]
    fn a_full_table_counts_newcomers_in_shared_buckets() {
        let l = lockout(2, 60, 100);
        let t = Instant::now();
        let n = |i: u32| Key::Ip(IpAddr::V4(i.into()));
        {
            let mut s = l.lock();
            for i in 0..MAX_ENTRIES as u32 {
                let since = if i == 0 { t } else { t + secs(50) };
                s.v4.entries.insert(n(i), Entry::new(since));
            }
        }
        // Newcomers (10.x.x.x, outside the table), sorted by bucket: three in one bucket, one
        // in another. 10,000 candidates make a short bucket practically impossible.
        let new = |i: u32| n(0x0A00_0000 + i);
        let first = l.bucket(&new(0));
        let same: Vec<Key> = (1..10_000)
            .map(new)
            .filter(|k| l.bucket(k) == first)
            .take(2)
            .collect();
        let other = (1..10_000).map(new).find(|k| l.bucket(k) != first).unwrap();

        // Full of live entries: newcomers are counted per bucket, not left unlimited.
        assert!(!l.failed_at(new(0), t + secs(55)));
        assert!(l.failed_at(same[0], t + secs(55)));
        assert!(l.check_at(same[1], t + secs(55)).is_err());
        assert_eq!(l.check_at(other, t + secs(55)), Ok(()));
        assert_eq!(l.lock().v4.entries.len(), MAX_ENTRIES);
        // Known addresses keep their own count.
        assert_eq!(l.check_at(n(1), t + secs(55)), Ok(()));
        // Once the first entry's window is over there is room again: a newcomer in the locked
        // bucket gets an entry of its own and is not held to the bucket's lock.
        assert_eq!(l.check_at(same[1], t + secs(61)), Ok(()));
        assert!(!l.failed_at(same[1], t + secs(61)));
        assert!(l.lock().v4.entries.contains_key(&same[1]));
        assert!(!l.lock().v4.entries.contains_key(&n(0)));
    }

    /// One `/48` has 65,536 `/64`s: alone it used to fill the table and, through the shared
    /// buckets, lock every newcomer out.
    #[test]
    fn one_ipv6_network_cannot_fill_the_table_or_lock_others_out() {
        let l = lockout(5, 600, 600);
        let t = Instant::now();
        for i in 0..70_000u32 {
            let k = ip(&format!("2001:db8:{:x}:{:x}::1", i >> 16, i & 0xffff));
            l.failed_at(k, t);
        }
        assert!(l.lock().v6.entries.len() < 200);
        assert!(
            l.check_at(ip("2001:db8:0:ffff::1"), t).is_err(),
            "the /48 is locked"
        );
        assert!(
            l.check_at(ip("2001:db8:9::1"), t).is_ok(),
            "another /48 is not"
        );
        for i in 0..1000u32 {
            assert!(l.check_at(Key::Ip(IpAddr::V4(i.into())), t).is_ok());
        }
        // Once the failures are old the /64s count on their own again.
        let later = t + secs(1300);
        assert!(!l.failed_at(ip("2001:db8:0:aaaa::1"), later));
        assert!(l.check_at(ip("2001:db8:0:aaaa::1"), later).is_ok());
        assert_eq!(l.lock().v6.nets.len(), 1);
    }

    /// Even many `/48`s only fill the IPv6 table.
    #[test]
    fn an_ipv6_flood_leaves_ipv4_alone() {
        let l = lockout(2, 600, 600);
        let t = Instant::now();
        for i in 0..80_000u32 {
            let k = ip(&format!("2001:{:x}:{:x}::1", i >> 16, i & 0xffff));
            l.failed_at(k, t);
        }
        assert_eq!(l.lock().v6.entries.len(), MAX_ENTRIES);
        for i in 0..1000u32 {
            assert!(l.check_at(Key::Ip(IpAddr::V4(i.into())), t).is_ok());
        }
    }

    #[test]
    fn unix_peers_share_one_count() {
        let l = lockout(2, 60, 100);
        l.failed(Peer::Unix);
        assert_eq!(l.check(Peer::Unix), Ok(()));
        l.failed(Peer::Unix);
        assert!(l.check(Peer::Unix).is_err());
        assert_eq!(l.check(Peer::Tcp("192.0.2.1:1".parse().unwrap())), Ok(()));
    }

    #[test]
    fn retry_after_rounds_up() {
        let r = String::from_utf8(too_many(Version::Http10, Duration::from_millis(1500))).unwrap();
        assert!(r.starts_with("HTTP/1.0 429 Too Many Requests\r\n"), "{r}");
        assert!(r.contains("\r\nRetry-After: 2\r\n"), "{r}");
    }
}
