//! Who may connect, and how often (spec "Abuse resistance"): the deny list, connections and new
//! connections per second for each address, and new connections per second for everybody.
//!
//! - IPv6 counts per `/64`, the block one user usually has, and a whole `/48` gets
//!   [`NET_SHARE`] times as much: some have 65,536 `/64`s for free, but a mobile operator has many
//!   phones in one.
//! - An address may open all its connections at once, since after a network failure everybody
//!   behind it comes back together. Only what goes beyond that is held to the rate.
//! - Ports without the `listeners` role count apart, so that listeners can't take a source's place.
//! - What was refused leaves nothing behind. An entry stands for open connections, or for one that
//!   was opened moments ago, so `limits.max_connections` also bounds the tables.
//! - Exempt: this machine, `limits.no_ip_limits`, and trusted proxies, whose clients count instead.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use cmx_core::config::{Limits, Networks};

/// A `/48` may have this many times what one address may.
const NET_SHARE: u32 = 4;
/// An address may open this many at once if the number of its connections has no limit.
const BURST: u32 = 500;
/// Refusals are logged at most this often.
const LOG_EVERY: Duration = Duration::from_secs(60);
/// Addresses told apart for one line in the log.
const LOG_ADDRESSES: usize = 1000;
/// Peers remembered that sent `X-Forwarded-For` and are not trusted.
const PROXIES: usize = 16;
/// Tables below this size are not searched for entries that are over.
const TIDY_FROM: usize = 1024;

/// Why somebody didn't get in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// `limits.deny_cidrs`.
    Denied,
    /// `allow_cidrs` or `require_trusted_proxy` of the `[[listen]]` block.
    NotAllowed,
    /// `limits.max_connections_per_ip`.
    Connections,
    /// `limits.max_new_connections_per_ip`.
    Rate,
    /// `limits.max_connections`.
    Full,
    /// `allow_cidrs` or `deny_cidrs` of the mount.
    Mount,
}

impl Refused {
    pub(crate) const ALL: [Self; 6] = [
        Self::Denied,
        Self::NotAllowed,
        Self::Connections,
        Self::Rate,
        Self::Full,
        Self::Mount,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::NotAllowed => "not_allowed",
            Self::Connections => "per_ip",
            Self::Rate => "per_ip_rate",
            Self::Full => "full",
            Self::Mount => "mount",
        }
    }

    /// Somebody may be missing a place; the others are what the config asks for.
    fn is_limit(self) -> bool {
        matches!(self, Self::Connections | Self::Rate | Self::Full)
    }
}

#[derive(Debug)]
struct Settings {
    deny: Networks,
    free: Networks,
    /// `0`: no limit.
    most: u32,
    /// Microseconds between two connections of one address. `0`: no limit.
    every: u64,
    /// The same for everybody.
    every_all: u64,
}

impl Settings {
    fn new(limits: &Limits, deny: Networks) -> Self {
        let every = |rate: u32| 1_000_000_u64.checked_div(rate.into()).unwrap_or(0);
        Self {
            deny,
            free: limits.no_ip_limits.iter().copied().collect(),
            most: limits.max_connections_per_ip,
            every: every(limits.max_new_connections_per_ip),
            every_all: every(limits.max_new_connections),
        }
    }
}

/// One address, or one `/48`.
#[derive(Debug, Default)]
struct Entry {
    open: u32,
    /// When it would have opened its connections if it had kept to the rate, in microseconds.
    due: u64,
}

impl Entry {
    fn over(&self, now: u64) -> bool {
        self.open == 0 && self.due <= now
    }

    fn admits(&self, most: u32, every: u64, now: u64) -> Result<(), Refused> {
        if most != 0 && self.open >= most {
            return Err(Refused::Connections);
        }
        let burst = u64::from(if most == 0 { BURST } else { most });
        if self.due.saturating_sub(now) > (burst - 1) * every {
            return Err(Refused::Rate);
        }
        Ok(())
    }

    fn admit(&mut self, every: u64, now: u64) {
        self.open += 1;
        self.due = self.due.max(now) + every;
    }
}

#[derive(Debug)]
struct Table<K> {
    entries: HashMap<K, Entry>,
    tidy_at: usize,
}

impl<K: Hash + Eq> Table<K> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            tidy_at: TIDY_FROM,
        }
    }

    fn admits(&self, key: &K, most: u32, every: u64, now: u64) -> Result<(), Refused> {
        self.entries
            .get(key)
            .map_or(Ok(()), |e| e.admits(most, every, now))
    }

    fn admit(&mut self, key: K, every: u64, now: u64) {
        if self.entries.len() >= self.tidy_at {
            self.entries.retain(|_, e| !e.over(now));
            self.tidy_at = TIDY_FROM.max(self.entries.len() * 2);
        }
        self.entries.entry(key).or_default().admit(every, now);
    }

    fn leave(&mut self, key: &K, now: u64) {
        if let Some(e) = self.entries.get_mut(key) {
            e.open = e.open.saturating_sub(1);
            if e.over(now) {
                self.entries.remove(key);
            }
        }
    }
}

/// What an address is counted as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    V4(u32),
    /// The first 64 bits.
    V6(u64),
}

impl Key {
    fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(a) => Self::V4(a.into()),
            #[allow(clippy::cast_possible_truncation)] // the upper half
            IpAddr::V6(a) => Self::V6((u128::from(a) >> 64) as u64),
        }
    }
}

/// The connections of one kind of port.
#[derive(Debug)]
struct Counts {
    start: Instant,
    tables: Mutex<Tables>,
}

#[derive(Debug)]
struct Tables {
    v4: Table<u32>,
    v6: Table<u64>,
    /// The first 48 bits.
    nets: Table<u64>,
}

impl Counts {
    fn new(start: Instant) -> Arc<Self> {
        Arc::new(Self {
            start,
            tables: Mutex::new(Tables {
                v4: Table::new(),
                v6: Table::new(),
                nets: Table::new(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Tables> {
        self.tables.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn admit(self: &Arc<Self>, key: Key, set: &Settings, now: Instant) -> Result<Slot, Refused> {
        let now = micros(self.start, now);
        let (most, every) = (set.most, set.every);
        let mut t = self.lock();
        match key {
            Key::V4(a) => {
                t.v4.admits(&a, most, every, now)?;
                t.v4.admit(a, every, now);
            }
            Key::V6(a) => {
                let (net, share) = (a >> 16, u64::from(NET_SHARE));
                let net_most = most.saturating_mul(NET_SHARE);
                t.v6.admits(&a, most, every, now)?;
                t.nets.admits(&net, net_most, every.div_ceil(share), now)?;
                t.v6.admit(a, every, now);
                t.nets.admit(net, every.div_ceil(share), now);
            }
        }
        drop(t);
        Ok(Slot {
            counts: Arc::clone(self),
            key,
        })
    }
}

fn micros(start: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(start).as_micros()).unwrap_or(u64::MAX)
}

/// The place of one connection; given back when dropped.
#[derive(Debug)]
pub(crate) struct Slot {
    counts: Arc<Counts>,
    key: Key,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let now = micros(self.counts.start, Instant::now());
        let mut t = self.counts.lock();
        match self.key {
            Key::V4(a) => t.v4.leave(&a, now),
            Key::V6(a) => {
                t.v6.leave(&a, now);
                t.nets.leave(&(a >> 16), now);
            }
        }
    }
}

/// Refusals that the log doesn't have yet.
#[derive(Debug, Default)]
struct Unsaid {
    logged: Option<Instant>,
    counts: [u64; Refused::ALL.len()],
    by: HashMap<IpAddr, u64>,
}

#[derive(Debug)]
pub(crate) struct Gate {
    settings: RwLock<Arc<Settings>>,
    start: Instant,
    public: Arc<Counts>,
    /// Of ports without the `listeners` role.
    other: Arc<Counts>,
    /// Of everybody: when the next connection is due, in microseconds.
    due: Mutex<u64>,
    refused: [AtomicU64; Refused::ALL.len()],
    unsaid: Mutex<Unsaid>,
    /// Untrusted peers that name somebody else as the client.
    proxies: Mutex<VecDeque<IpAddr>>,
    /// Count this machine too (tests).
    loopback: AtomicBool,
}

impl Gate {
    pub(crate) fn new(limits: &Limits, deny: Networks) -> Self {
        let start = Instant::now();
        Self {
            settings: RwLock::new(Arc::new(Settings::new(limits, deny))),
            start,
            public: Counts::new(start),
            other: Counts::new(start),
            due: Mutex::new(0),
            refused: Default::default(),
            unsaid: Mutex::default(),
            proxies: Mutex::default(),
            loopback: AtomicBool::new(false),
        }
    }

    /// Applies new `[limits]` (reload). Nobody is disconnected.
    pub(crate) fn set(&self, limits: &Limits, deny: Networks) {
        *self
            .settings
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(Settings::new(limits, deny));
    }

    /// Counts connections from this machine like all others.
    pub(crate) fn count_loopback(&self) {
        self.loopback.store(true, Ordering::Relaxed);
    }

    fn settings(&self) -> Arc<Settings> {
        Arc::clone(&self.settings.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// `limits.deny_cidrs`.
    pub(crate) fn denies(&self, ip: IpAddr) -> bool {
        self.settings().deny.contains(ip)
    }

    /// A place for one more connection from `ip`; `Ok(None)`: it isn't counted. `public`: on a port
    /// with the `listeners` role.
    pub(crate) fn enter(&self, ip: IpAddr, public: bool) -> Result<Option<Slot>, Refused> {
        self.enter_at(ip, public, Instant::now())
    }

    fn enter_at(&self, ip: IpAddr, public: bool, now: Instant) -> Result<Option<Slot>, Refused> {
        let set = self.settings();
        if set.deny.contains(ip) {
            return Err(Refused::Denied);
        }
        let here = ip.to_canonical().is_loopback() && !self.loopback.load(Ordering::Relaxed);
        // Counted even without a limit, so that a reload that sets one sees who is there.
        if here || set.free.contains(ip) {
            return Ok(None);
        }
        let counts = if public { &self.public } else { &self.other };
        counts.admit(Key::of(ip), &set, now).map(Some)
    }

    /// How long the next connection has to wait for `limits.max_new_connections`.
    pub(crate) fn wait(&self) -> Option<Duration> {
        self.wait_at(Instant::now())
    }

    fn wait_at(&self, now: Instant) -> Option<Duration> {
        let every = self.settings().every_all;
        if every == 0 {
            return None;
        }
        // A second's worth may come at once.
        let from = micros(self.start, now) + (1_000_000 - every);
        let due = *self.due.lock().unwrap_or_else(PoisonError::into_inner);
        let wait = due.saturating_sub(from);
        (wait > 0).then(|| Duration::from_micros(wait))
    }

    /// Counts a connection for [`Self::wait`].
    pub(crate) fn entered(&self) {
        self.entered_at(Instant::now());
    }

    fn entered_at(&self, now: Instant) {
        let every = self.settings().every_all;
        if every != 0 {
            let mut due = self.due.lock().unwrap_or_else(PoisonError::into_inner);
            *due = (*due).max(micros(self.start, now)) + every;
        }
    }

    /// Counts a refusal, and logs it if that isn't too soon.
    pub(crate) fn refused(&self, why: Refused, ip: Option<IpAddr>) {
        self.refused[why as usize].fetch_add(1, Ordering::Relaxed);
        if !why.is_limit() {
            return;
        }
        let mut unsaid = self.unsaid.lock().unwrap_or_else(PoisonError::into_inner);
        unsaid.counts[why as usize] += 1;
        if let Some(ip) = ip.map(|ip| ip.to_canonical())
            && (unsaid.by.len() < LOG_ADDRESSES || unsaid.by.contains_key(&ip))
        {
            *unsaid.by.entry(ip).or_default() += 1;
        }
        self.say(&mut unsaid);
    }

    /// Refusals so far, for `/metrics`.
    pub(crate) fn refusals(&self, why: Refused) -> u64 {
        self.refused[why as usize].load(Ordering::Relaxed)
    }

    /// Logs what was refused since the last line. Called now and then, for the end of a flood.
    pub(crate) fn report(&self) {
        self.say(&mut self.unsaid.lock().unwrap_or_else(PoisonError::into_inner));
    }

    fn say(&self, unsaid: &mut Unsaid) {
        let soon = unsaid.logged.is_some_and(|t| t.elapsed() < LOG_EVERY);
        if soon || unsaid.counts.iter().all(|n| *n == 0) {
            return;
        }
        let last = std::mem::take(unsaid);
        unsaid.logged = Some(Instant::now());
        let n = |why: Refused| last.counts[why as usize];
        let most = last.by.iter().max_by_key(|(_, n)| **n);
        let (ip, times) = most.map_or((String::from("-"), 0), |(ip, n)| (ip.to_string(), *n));
        tracing::warn!(
            too_many_per_ip = n(Refused::Connections),
            too_fast_per_ip = n(Refused::Rate),
            server_full = n(Refused::Full),
            most_from = %ip,
            times,
            "connections refused by [limits]"
        );
        let proxies = self.proxies.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((ip, _)) = most.filter(|(ip, _)| proxies.contains(ip)) {
            tracing::warn!(
                %ip,
                "this address sends X-Forwarded-For: if it is your reverse proxy, name it in server.trusted_proxies, or all its clients share the limits of one address"
            );
        }
    }

    /// Remembers a peer that sent `X-Forwarded-For` but is no trusted proxy.
    pub(crate) fn names_others(&self, ip: IpAddr) {
        let ip = ip.to_canonical();
        let mut proxies = self.proxies.lock().unwrap_or_else(PoisonError::into_inner);
        if !proxies.contains(&ip) {
            if proxies.len() >= PROXIES {
                proxies.pop_front();
            }
            proxies.push_back(ip);
        }
    }

    /// Entries in all tables.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let n = |c: &Counts| {
            let t = c.lock();
            t.v4.entries.len() + t.v6.entries.len() + t.nets.entries.len()
        };
        n(&self.public) + n(&self.other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(more: &str) -> Gate {
        let text = format!("[limits]\n{more}\n[[listen]]\naddress = \"127.0.0.1:80\"");
        let c = cmx_core::config::Config::parse(&text).unwrap();
        let deny = c.denied().unwrap();
        Gate::new(&c.limits, deny)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn v4(n: u32) -> IpAddr {
        IpAddr::V4((0x0A00_0000 + n).into())
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn one_address_gets_so_many_and_no_more() {
        let g = gate("max_connections_per_ip = 3\nmax_new_connections_per_ip = 0");
        let a = ip("192.0.2.1");
        let mut held: Vec<_> = (0..3).map(|_| g.enter(a, true).unwrap()).collect();
        assert_eq!(g.enter(a, true).unwrap_err(), Refused::Connections);
        // Written as IPv6 it is the same address.
        let mapped = ip("::ffff:192.0.2.1");
        assert_eq!(g.enter(mapped, true).unwrap_err(), Refused::Connections);
        // Others, and the ports for sources, are not touched.
        assert!(g.enter(ip("192.0.2.2"), true).unwrap().is_some());
        assert!(g.enter(a, false).unwrap().is_some());
        held.pop();
        let again = g.enter(a, true).unwrap();
        assert!(g.enter(a, true).is_err());
        drop((held, again));
        assert_eq!(g.len(), 0);
    }

    #[test]
    fn all_at_once_and_then_at_the_rate() {
        let g = gate("");
        let (a, t) = (ip("192.0.2.1"), Instant::now());
        // The default: everybody behind one address comes back after a failure.
        let held: Vec<_> = (0..500).map(|_| g.enter_at(a, true, t).unwrap()).collect();
        assert_eq!(g.enter_at(a, true, t).unwrap_err(), Refused::Connections);
        drop(held);
        assert_eq!(g.enter_at(a, true, t).unwrap_err(), Refused::Rate);
        // 50 a second from now on.
        let mut entered = 0;
        for n in 0..2000 {
            entered += u32::from(g.enter_at(a, true, t + ms(n)).is_ok());
        }
        assert!((99..=101).contains(&entered), "{entered}");
        // Refused ones cost nothing: after ten seconds it is as at the start.
        let t = t + ms(12_100);
        let held: Vec<_> = (0..500).map(|_| g.enter_at(a, true, t).unwrap()).collect();
        assert_eq!(held.len(), 500);
    }

    #[test]
    fn ipv6_counts_per_64_and_a_48_gets_four_times_as_much() {
        let g = gate("max_connections_per_ip = 10\nmax_new_connections_per_ip = 0");
        let a = |net: u16, host: u16| ip(&format!("2001:db8:1:{net:x}::{host:x}"));
        let mut held: Vec<_> = (0..10).map(|n| g.enter(a(1, n), true).unwrap()).collect();
        assert_eq!(g.enter(a(1, 77), true).unwrap_err(), Refused::Connections);
        for net in 2..2000 {
            held.extend(g.enter(a(net, 1), true).ok());
        }
        assert_eq!(held.len(), 40);
        assert!(g.enter(ip("2001:db8:2::1"), true).is_ok());
        // Those that were refused have no entry.
        assert_eq!(g.len(), 31 + 1);
        drop(held);
        assert_eq!(g.len(), 0);
    }

    #[test]
    fn who_is_not_counted_and_who_is_not_let_in() {
        let g = gate(
            "max_connections_per_ip = 1\nno_ip_limits = [\"198.51.100.0/24\"]\ndeny_cidrs = [\"203.0.113.7\", \"198.51.100.9\"]",
        );
        for free in [
            "127.0.0.1",
            "127.8.8.8",
            "::1",
            "::ffff:127.0.0.1",
            "198.51.100.4",
        ] {
            assert!(g.enter(ip(free), true).unwrap().is_none(), "{free}");
        }
        for no in ["203.0.113.7", "::ffff:203.0.113.7", "198.51.100.9"] {
            assert!(g.denies(ip(no)));
            assert_eq!(g.enter(ip(no), false).unwrap_err(), Refused::Denied, "{no}");
        }
        assert!(!g.denies(ip("203.0.113.8")));
        g.count_loopback();
        assert!(g.enter(ip("127.0.0.1"), true).unwrap().is_some());
    }

    #[test]
    fn zero_is_no_limit_and_a_reload_sees_who_is_there() {
        let g = gate("max_connections_per_ip = 0\nmax_new_connections_per_ip = 0");
        let a = ip("192.0.2.1");
        let mut held: Vec<_> = (0..2000).map(|_| g.enter(a, true).unwrap()).collect();
        let limits = Limits {
            max_connections_per_ip: 1999,
            ..Limits::default()
        };
        g.set(&limits, Networks::default());
        assert_eq!(g.enter(a, true).unwrap_err(), Refused::Connections);
        held.truncate(1998);
        assert_ne!(g.enter(a, true).err(), Some(Refused::Connections));
    }

    #[test]
    fn many_addresses_leave_nothing_behind() {
        let g = gate("");
        let t = Instant::now();
        // 100,000 a second, each from another address.
        for n in 0..200_000 {
            let at = t + Duration::from_micros(u64::from(n) * 10);
            drop(g.enter_at(v4(n), true, at).unwrap());
        }
        assert!(g.len() < 10_000, "{}", g.len());
        let held: Vec<_> = (0..50_000).map(|n| g.enter(v4(n), true).unwrap()).collect();
        assert!(g.len() < 60_000, "{}", g.len());
        drop(held);
    }

    #[test]
    fn everybody_together_waits() {
        let g = gate("max_new_connections = 100");
        let t = Instant::now();
        let (mut at, mut n) = (t, 0);
        while at < t + ms(3000) {
            match g.wait_at(at) {
                Some(wait) => at += wait,
                None => {
                    g.entered_at(at);
                    n += 1;
                }
            }
        }
        // A second's worth at once, then the rate.
        assert!((398..=402).contains(&n), "{n}");
        assert_eq!(gate("").wait(), None);
    }

    #[test]
    fn refusals_are_counted_and_the_log_gets_one_line() {
        let g = gate("");
        for n in 0..5000 {
            g.refused(Refused::Rate, Some(v4(n)));
            g.refused(Refused::Denied, None);
        }
        assert_eq!(g.refusals(Refused::Rate), 5000);
        assert_eq!(g.refusals(Refused::Denied), 5000);
        let unsaid = g.unsaid.lock().unwrap();
        // The first is in the log already; the rest waits for the next line.
        assert_eq!(unsaid.counts.iter().sum::<u64>(), 4999);
        assert_eq!(unsaid.by.len(), LOG_ADDRESSES);
        drop(unsaid);
        for n in 0..100 {
            g.names_others(v4(n));
        }
        assert_eq!(g.proxies.lock().unwrap().len(), PROXIES);
    }
}
