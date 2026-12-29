//! Listening sessions for timed titles (spec "Metadata → Timing").
//!
//! Every audio listener gets a session ID (`Castomatrix-Session`) and the stream position of
//! the first byte it was sent (`Castomatrix-Start-Time`). A player that can't read response
//! headers (an `<audio>` element) picks a random ID, adds `?session=<id>` to both the stream
//! URL and the SSE URL, and the SSE channel then sends a `sync` event with that session's start
//! time. IDs are random, short-lived and give access to nothing.
//!
//! The table is bounded: entries live while their listener is connected and [`KEEP`] after.
//! Above `max` entries, those that left longest ago go first; connected ones never do (the
//! listener limit bounds them).

use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::Notify;

/// How long a session stays known after its listener disconnects.
pub(crate) const KEEP: Duration = Duration::from_secs(600);

/// A valid client-chosen session ID: 8–64 characters of `A-Z a-z 0-9 _ -`.
pub(crate) fn valid_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A fresh random ID (128 bits, hex). From std's randomly keyed hasher: unpredictable enough
/// for an ID that grants nothing.
pub(crate) fn new_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let a = std::hash::RandomState::new().hash_one((n, t));
    let b = std::hash::RandomState::new().hash_one((t, n, a));
    format!("{a:016x}{b:016x}")
}

/// A session ID as the table keeps it, several times per listener. The server's own IDs are 32
/// hex digits, kept as the number they are; any other valid ID as its text. One ID always gives
/// the same key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Number([u8; 16]),
    Text(Box<str>),
}

impl Key {
    fn of(id: &str) -> Self {
        // Only what `new_id` writes: with other digits (upper case) it is another ID.
        let ours = id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        match u128::from_str_radix(id, 16) {
            Ok(n) if ours => Self::Number(n.to_be_bytes()),
            _ => Self::Text(id.into()),
        }
    }
}

#[derive(Debug)]
struct Entry {
    mount: Arc<str>,
    start_ms: u64,
    /// Listeners connected with this ID.
    connected: usize,
    /// When the last one left.
    left: Option<Instant>,
    /// Changes whenever a listener joins or leaves, to match `departed` entries.
    generation: u64,
}

#[derive(Debug, Default)]
struct Inner {
    map: HashMap<Key, Entry>,
    /// Sessions without a listener, in the order they were left: `(id, generation, when)`.
    /// Outdated once the entry's generation moved on (the ID was used again).
    departed: VecDeque<(Key, u64, Instant)>,
    generation: u64,
}

impl Inner {
    /// Removes the session that left first, or an outdated queue entry.
    fn drop_oldest_departed(&mut self) {
        if let Some((id, generation, _)) = self.departed.pop_front()
            && self.is_departed(&id, generation)
        {
            self.map.remove(&id);
        }
    }

    fn is_departed(&self, id: &Key, generation: u64) -> bool {
        self.map
            .get(id)
            .is_some_and(|e| e.generation == generation && e.connected == 0)
    }

    /// Drops what left more than [`KEEP`] ago, and the oldest of the rest above `max` entries.
    fn trim(&mut self, max: usize) {
        while self
            .departed
            .front()
            .is_some_and(|(_, _, t)| t.elapsed() >= KEEP)
        {
            self.drop_oldest_departed();
        }
        while self.map.len() > max && !self.departed.is_empty() {
            self.drop_oldest_departed();
        }
        // One ID coming and going leaves outdated queue entries behind.
        if self.departed.len() > 2 * max + 16 {
            let departed = std::mem::take(&mut self.departed);
            self.departed = departed
                .into_iter()
                .filter(|(id, g, _)| self.is_departed(id, *g))
                .collect();
        }
    }
}

/// The session table.
#[derive(Debug)]
pub(crate) struct Sessions {
    /// Most entries (`limits.max_listeners`); replaced on reload.
    max: std::sync::atomic::AtomicUsize,
    inner: Mutex<Inner>,
    /// Woken on every registration (an SSE client may be waiting for its session).
    registered: Notify,
}

/// A listener's place in the table; marks the session as left when dropped.
#[derive(Debug)]
pub(crate) struct SessionGuard {
    sessions: Arc<Sessions>,
    id: Key,
}

impl Sessions {
    /// A table of at most `max` sessions.
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max: std::sync::atomic::AtomicUsize::new(max.max(1)),
            inner: Mutex::default(),
            registered: Notify::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that a listener with `id` started on `mount` at `start_ms`.
    pub(crate) fn register(
        self: &Arc<Self>,
        id: &str,
        mount: &Arc<str>,
        start_ms: u64,
    ) -> SessionGuard {
        let id = Key::of(id);
        let mut inner = self.lock();
        inner.generation += 1;
        let generation = inner.generation;
        let connected = inner.map.get(&id).map_or(0, |e| e.connected);
        inner.map.insert(
            id.clone(),
            Entry {
                mount: Arc::clone(mount),
                start_ms,
                connected: connected + 1,
                left: None,
                generation,
            },
        );
        inner.trim(self.max.load(Ordering::Relaxed));
        drop(inner);
        self.registered.notify_waiters();
        SessionGuard {
            sessions: Arc::clone(self),
            id,
        }
    }

    /// Applies a new size (reload); extra entries go at the next registration.
    pub(crate) fn set_max(&self, max: usize) {
        self.max.store(max.max(1), Ordering::Relaxed);
    }

    /// The start time of session `id` on `mount`, if known and not expired.
    pub(crate) fn start_ms(&self, id: &str, mount: &str) -> Option<u64> {
        let id = Key::of(id);
        let mut inner = self.lock();
        let e = inner.map.get(&id)?;
        if e.left.is_some_and(|t| t.elapsed() >= KEEP) {
            inner.map.remove(&id);
            return None;
        }
        (&*e.mount == mount).then_some(e.start_ms)
    }

    /// Resolves at the next registration. Created before checking [`Sessions::start_ms`], it
    /// can't miss one in between.
    pub(crate) fn registered(&self) -> tokio::sync::futures::Notified<'_> {
        self.registered.notified()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().map.len()
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut guard = self.sessions.lock();
        let inner = &mut *guard;
        inner.generation += 1;
        if let Some(e) = inner.map.get_mut(&self.id) {
            e.connected = e.connected.saturating_sub(1);
            if e.connected == 0 {
                let now = Instant::now();
                e.left = Some(now);
                e.generation = inner.generation;
                let id = self.id.clone();
                inner.departed.push_back((id, inner.generation, now));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(valid_id("abcdEFGH"));
        assert!(valid_id(&"a".repeat(64)));
        assert!(valid_id("a1_-B2c3"));
        for bad in [
            "short",
            "",
            "has space",
            "semi;colon",
            "ünïcode1",
            &"a".repeat(65),
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
        let (a, b) = (new_id(), new_id());
        assert_ne!(a, b);
        assert!(valid_id(&a) && a.len() == 32, "{a}");
    }

    /// Kept as numbers or as text, IDs stay as different as they were.
    #[test]
    fn keys() {
        assert!(matches!(Key::of(&new_id()), Key::Number(_)));
        let lower = "0123456789abcdef0123456789abcdef";
        let upper = lower.to_uppercase();
        let ids = [lower, &upper, &lower[1..], &lower[..31], "123456789abcdef0"];
        for (i, a) in ids.iter().enumerate() {
            assert_eq!(Key::of(a), Key::of(a));
            for b in &ids[i + 1..] {
                assert_ne!(Key::of(a), Key::of(b), "{a} {b}");
            }
        }
    }

    #[test]
    fn lookup_is_per_mount_and_survives_the_listener_for_a_while() {
        let s = Sessions::new(10);
        let g = s.register("session-1", &"/live".into(), 1234);
        assert_eq!(s.start_ms("session-1", "/live"), Some(1234));
        assert_eq!(s.start_ms("session-1", "/other"), None);
        assert_eq!(s.start_ms("unknown-1", "/live"), None);
        drop(g);
        assert_eq!(
            s.start_ms("session-1", "/live"),
            Some(1234),
            "kept after leaving"
        );
        // Expiry, by backdating the time it was left.
        s.lock().map.get_mut(&Key::of("session-1")).unwrap().left =
            Instant::now().checked_sub(KEEP + Duration::from_secs(1));
        assert_eq!(s.start_ms("session-1", "/live"), None);
        assert_eq!(s.len(), 0, "removed when found expired");
    }

    #[test]
    fn reconnecting_updates_the_start_time() {
        let s = Sessions::new(10);
        let a = s.register("session-1", &"/live".into(), 100);
        let b = s.register("session-1", &"/live".into(), 900);
        assert_eq!(s.start_ms("session-1", "/live"), Some(900));
        drop(a);
        assert!(
            s.lock().map[&Key::of("session-1")].left.is_none(),
            "one still connected"
        );
        drop(b);
        assert!(s.lock().map[&Key::of("session-1")].left.is_some());
    }

    #[test]
    fn departed_sessions_go_first_and_connected_ones_never() {
        let s = Sessions::new(3);
        let kept = s.register("session-kept", &"/live".into(), 1);
        for i in 0..100 {
            drop(s.register(&format!("session-{i:03}"), &"/live".into(), i));
            assert!(s.len() <= 4);
        }
        assert_eq!(
            s.start_ms("session-kept", "/live"),
            Some(1),
            "still connected"
        );
        assert_eq!(s.start_ms("session-099", "/live"), Some(99));
        assert_eq!(s.start_ms("session-000", "/live"), None, "left longest ago");
        drop(kept);
        assert!(s.lock().departed.len() <= 2 * 3 + 17);
    }

    #[test]
    fn sessions_long_gone_are_purged() {
        let s = Sessions::new(1000);
        for i in 0..50 {
            drop(s.register(&format!("session-{i:03}"), &"/live".into(), i));
        }
        assert_eq!(s.len(), 50);
        let old = Instant::now()
            .checked_sub(KEEP + Duration::from_secs(1))
            .unwrap();
        for d in &mut s.lock().departed {
            d.2 = old;
        }
        let _g = s.register("session-new", &"/live".into(), 7);
        assert_eq!(s.len(), 1, "nobody had to look them up");
        assert!(s.lock().departed.is_empty());
    }

    #[test]
    fn one_id_coming_and_going_stays_bounded() {
        let s = Sessions::new(3);
        for i in 0..200 {
            drop(s.register("session-same", &"/live".into(), i));
        }
        assert_eq!(s.len(), 1);
        assert!(s.lock().departed.len() <= 2 * 3 + 17);
        // Back again: its old departures don't remove it.
        let _g = s.register("session-same", &"/live".into(), 5);
        for i in 0..20 {
            drop(s.register(&format!("session-{i:03}"), &"/live".into(), i));
        }
        assert_eq!(s.start_ms("session-same", "/live"), Some(5));
    }
}
