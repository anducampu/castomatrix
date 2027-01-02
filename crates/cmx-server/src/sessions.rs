//! Listening sessions for timed titles (spec "Metadata → Timing").
//!
//! Every audio listener gets a session ID (`Castomatrix-Session`) and the stream position of
//! the first byte it was sent (`Castomatrix-Start-Time`). A player that can't read response
//! headers (an `<audio>` element) picks a random ID, adds `?session=<id>` to both the stream
//! URL and the SSE URL, and the SSE channel then sends a `sync` event with that session's start
//! time. IDs are random, short-lived and give access to nothing.
//!
//! The same table is the list of listeners that the API shows, and through it one can be told to
//! leave ([`Sessions::disconnect`]).
//!
//! The table is bounded: entries live while their listener is connected and [`KEEP`] after.
//! Above `max` entries, those that left longest ago go first; connected ones never do (the
//! listener limit bounds them).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use cmx_auth::stats::{Title, Totals};
use tokio::sync::{Notify, Semaphore};

use crate::accounts::{Account, Now, Play};
use crate::records::Records;
use crate::streams::{Counted, Full, Streams};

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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    fn id(&self) -> String {
        match self {
            Self::Number(n) => format!("{:032x}", u128::from_be_bytes(*n)),
            Self::Text(t) => t.to_string(),
        }
    }
}

/// Longest name of a player that is kept, in characters.
const MAX_PLAYER: usize = 128;
/// Most different names of players at once. There are far fewer, unless somebody makes them up.
const MAX_PLAYERS: usize = 4096;
/// Most different users at once, and most listen keys: what fits the number of a name.
const MAX_USERS: usize = 65_000;
/// Instead of a name when there are too many.
const OTHER: &str = "other";

/// Names that many listeners share, each kept once, however many use it.
#[derive(Debug, Default)]
struct Names {
    by_name: HashMap<Arc<str>, u16>,
    /// Name and how many entries have it. Free places have no name.
    list: Vec<(Option<Arc<str>>, u32)>,
    free: Vec<u16>,
}

impl Names {
    const NONE: u16 = u16::MAX;
    const OTHER: u16 = u16::MAX - 1;

    /// `max`: most different ones at once.
    fn take(&mut self, name: Option<&str>, max: usize) -> u16 {
        let clean = |c: char| if c.is_control() { ' ' } else { c };
        let name: String = name
            .unwrap_or_default()
            .trim()
            .chars()
            .take(MAX_PLAYER)
            .map(clean)
            .collect();
        if name.is_empty() {
            return Self::NONE;
        }
        if let Some(&at) = self.by_name.get(name.as_str()) {
            self.list[usize::from(at)].1 += 1;
            return at;
        }
        if self.by_name.len() >= max {
            return Self::OTHER;
        }
        let name: Arc<str> = name.into();
        let new = (Some(Arc::clone(&name)), 1);
        let at = if let Some(at) = self.free.pop() {
            self.list[usize::from(at)] = new;
            at
        } else {
            self.list.push(new);
            u16::try_from(self.list.len() - 1).unwrap_or(Self::OTHER)
        };
        self.by_name.insert(name, at);
        at
    }

    /// One more entry with the name of another one.
    fn again(&mut self, at: u16) -> u16 {
        if let Some((_, count)) = self.list.get_mut(usize::from(at)) {
            *count += 1;
        }
        at
    }

    fn give_back(&mut self, at: u16) {
        let Some((name, count)) = self.list.get_mut(usize::from(at)) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            if let Some(name) = name.take() {
                self.by_name.remove(&name);
            }
            self.free.push(at);
        }
    }

    fn name(&self, at: u16) -> Option<&str> {
        if at == Self::OTHER {
            return Some(OTHER);
        }
        self.list.get(usize::from(at))?.0.as_deref()
    }
}

/// No start time: the listener started on a fallback, which has another clock.
const NO_START: u64 = u64::MAX;
/// In [`Entry::left`]: somebody is connected.
const CONNECTED: u32 = u32::MAX;

/// What the table is ordered by. An ID that a client uses on two mounts is two listeners: whoever
/// may see or end one may not know about the other.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Place {
    id: Key,
    /// The mount it asked for, in [`Inner::mounts`].
    mount: u32,
}

/// Every listener has one, so its size is memory per listener. `left` and
/// `departed` count seconds since the table was made.
#[derive(Debug)]
struct Entry {
    start_ms: u64,
    /// `::`: through a Unix socket.
    address: Ipv6Addr,
    /// When it joined, a Unix time.
    since: u32,
    /// When the last one left, or [`CONNECTED`].
    left: u32,
    /// Listeners connected with this ID on this mount.
    connected: u32,
    /// Changes whenever a listener joins or leaves, to match `departed` entries.
    generation: u32,
    /// In [`Names`].
    player: u16,
    /// The same for who logged in.
    user: u16,
    /// The same for the ID of the listen key.
    listen_key: u16,
    https: bool,
    preview: bool,
}

/// What the table keeps about a new listener.
#[derive(Debug, Default)]
pub(crate) struct Joined<'a> {
    /// The stream position of its first byte; `None`: it started on a fallback.
    pub(crate) start_ms: Option<u64>,
    /// `None`: through a Unix socket.
    pub(crate) address: Option<IpAddr>,
    /// `User-Agent`.
    pub(crate) player: Option<&'a str>,
    /// Who logged in, on a private mount.
    pub(crate) user: Option<&'a str>,
    /// The ID of the listen key it came with.
    pub(crate) listen_key: Option<&'a str>,
    /// The longest that it may stay.
    pub(crate) limit: Option<Duration>,
    /// The number that the station's backend knows it by.
    pub(crate) client: Option<u32>,
    /// Whose stream it is, if somebody may not have too many.
    pub(crate) counted: Option<Counted<'a>>,
    pub(crate) https: bool,
    /// It has no login, and `limit` is how long that may go on.
    pub(crate) preview: bool,
}

impl Joined<'_> {
    /// The same for each connection of one player at one address. With IPv6 a household has a /64.
    fn device(&self, sessions: &Sessions) -> Option<u64> {
        let address = crate::lockout::Key::ip(self.address?);
        Some(sessions.numbers.hash_one((address, self.player)))
    }
}

/// Why a listener has to go, other than by [`Sessions::disconnect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Over {
    /// Its time is up.
    Time,
    /// Another device of the same user took its place.
    Replaced,
    /// Its preview is over. Not told to leave yet: perhaps another mount goes on.
    Preview,
}

/// A listener as the API shows it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Shown {
    pub(crate) id: String,
    pub(crate) address: Option<IpAddr>,
    pub(crate) player: Option<String>,
    pub(crate) user: Option<String>,
    pub(crate) listen_key: Option<String>,
    pub(crate) preview: bool,
    pub(crate) since: SystemTime,
    pub(crate) https: bool,
    /// Connected with this ID; the rest is about the newest.
    pub(crate) connections: u32,
    /// See [`Sessions::by_number`].
    pub(crate) number: u64,
}

/// Listeners that were told to leave and have not done so yet.
#[derive(Debug)]
struct Cut {
    /// Those with a higher number joined later, with the same ID: they stay.
    up_to: u64,
    left: u32,
}

/// The listeners of a mount are asked to go to another one. Lasts as long as its [`Moving`].
#[derive(Debug)]
struct Move {
    to: Arc<str>,
    /// Those with a higher number came later: they stay.
    up_to: u64,
    /// The numbers of those that stay.
    stay: HashSet<u64>,
    moved: usize,
    /// Those that have not decided yet.
    left: usize,
    decided: Arc<Notify>,
}

impl Move {
    fn asks(&self, number: u64) -> bool {
        number <= self.up_to && !self.stay.contains(&number)
    }

    /// One less to wait for.
    fn decided(&mut self) {
        self.left = self.left.saturating_sub(1);
        if self.left == 0 {
            self.decided.notify_one();
        }
    }
}

/// Listeners being moved. Dropping it ends that: who has not decided stays.
#[derive(Debug)]
pub(crate) struct Moving {
    sessions: Arc<Sessions>,
    from: u32,
}

impl Moving {
    /// Waits until everybody has decided, for `limit` at most: how many went, and how many are
    /// still there.
    pub(crate) async fn done(self, limit: Duration) -> (usize, usize) {
        let decided = {
            let inner = self.sessions.lock();
            inner.moves.get(&self.from).map(|m| Arc::clone(&m.decided))
        };
        if let Some(decided) = decided {
            let _ = tokio::time::timeout(limit, decided.notified()).await;
        }
        let inner = self.sessions.lock();
        inner
            .moves
            .get(&self.from)
            .map_or((0, 0), |m| (m.moved, m.stay.len() + m.left))
    }
}

impl Drop for Moving {
    fn drop(&mut self) {
        if self.sessions.lock().moves.remove(&self.from).is_some() {
            self.sessions.calls.0.fetch_sub(1, Ordering::Release);
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    map: HashMap<Place, Entry>,
    /// The path of every mount that had a listener. Only what the config had, so never emptied.
    mounts: Vec<Arc<str>>,
    /// How long people listened to each of them.
    accounts: Vec<Account>,
    /// Sessions without a listener, in the order they were left: `(id, generation, when)`.
    /// Outdated once the entry's generation moved on (the ID was used again).
    departed: VecDeque<(Place, u32, u32)>,
    generation: u32,
    /// Listeners so far.
    joined: u64,
    players: Names,
    users: Names,
    listen_keys: Names,
    cuts: HashMap<Place, Cut>,
    /// By the mount that is left.
    moves: HashMap<u32, Move>,
    /// Listeners that were moved so far; each got a new number.
    moved: u64,
    /// [`Joined::client`] of those who have one, with their own number, the newest last. Of each: a
    /// listener can choose the ID, and come twice with the same.
    clients: HashMap<Place, Vec<(u64, u32)>>,
    /// Listeners that may stay for some time only, by their number: until when, their mount, and what it is
    /// that is over then.
    limited: HashMap<u64, (u32, u32, Over)>,
    /// The same by time.
    due: BTreeSet<(u32, u64)>,
    /// Those who have to go and are still there.
    over: HashMap<u64, Over>,
    streams: Streams,
}

impl Inner {
    /// The listener `number` on `mount` may stay until `until`.
    fn limit(&mut self, number: u64, mount: u32, until: u32, why: Over) {
        self.limited.insert(number, (until, mount, why));
        self.due.insert((until, number));
    }

    /// The listener `number` left this place: the number that its backend knows, if it has one.
    fn forget_client(&mut self, place: &Place, number: u64) -> Option<u32> {
        let same_id = self.clients.get_mut(place)?;
        let at = same_id.iter().position(|(n, _)| *n == number)?;
        let (_, client) = same_id.remove(at);
        if same_id.is_empty() {
            self.clients.remove(place);
        }
        Some(client)
    }

    /// It is not waited for any more: until when it might have stayed, and why not longer.
    fn unlimit(&mut self, number: u64) -> Option<(u32, Over)> {
        let (until, _, why) = self.limited.remove(&number)?;
        self.due.remove(&(until, number));
        Some((until, why))
    }

    /// The listener `number` goes from `place` to the mount `to`: its [`SessionGuard::packed`] there. A
    /// preview ends with that, since they go to public mounts only. It was on the old one since `since`.
    fn go(&mut self, place: &Place, number: u64, to: &Arc<str>, now: Now, since: u64) -> u64 {
        let at = self.mount_or_new(to);
        self.account(place.mount, |a| a.leave(now, since));
        self.account(at, |a| a.join(now));
        let new = Place {
            id: place.id.clone(),
            mount: at,
        };
        self.generation = self.generation.wrapping_add(1);
        self.joined += 1;
        self.moved += 1;
        if let Some(e) = self.map.get(place) {
            let entry = Entry {
                // Another clock.
                start_ms: NO_START,
                address: e.address,
                since: e.since,
                left: CONNECTED,
                connected: 1 + self.map.get(&new).map_or(0, |e| e.connected),
                generation: self.generation,
                player: self.players.again(e.player),
                user: self.users.again(e.user),
                listen_key: self.listen_keys.again(e.listen_key),
                https: e.https,
                preview: false,
            };
            if let Some(client) = self.forget_client(place, number) {
                let same_id = self.clients.entry(new.clone()).or_default();
                same_id.push((self.joined, client));
            }
            if let Some(old) = self.map.insert(new, entry) {
                self.players.give_back(old.player);
                self.users.give_back(old.user);
                self.listen_keys.give_back(old.listen_key);
            }
        }
        if let Some((until, why)) = self.unlimit(number).filter(|(_, w)| *w != Over::Preview) {
            self.limit(self.joined, at, until, why);
        }
        self.streams.renumber(number, self.joined, at);
        self.leave(place, seconds(now.steady));
        self.joined << MOUNT_BITS | u64::from(at)
    }

    /// Removes the session that left first, or an outdated queue entry.
    fn drop_oldest_departed(&mut self) {
        if let Some((id, generation, _)) = self.departed.pop_front()
            && self.is_departed(&id, generation)
        {
            self.remove(&id);
        }
    }

    /// The number of a mount, which it gets with its first listener.
    fn mount_or_new(&mut self, path: &Arc<str>) -> u32 {
        self.mount(path).unwrap_or_else(|| {
            self.mounts.push(Arc::clone(path));
            self.accounts.push(Account::default());
            u32::try_from(self.mounts.len() - 1).unwrap_or(u32::MAX)
        })
    }

    fn account(&mut self, mount: u32, what: impl FnOnce(&mut Account)) {
        if let Some(account) = self.accounts.get_mut(mount as usize) {
            what(account);
        }
    }

    /// A listener left this place.
    fn leave(&mut self, place: &Place, now: u32) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(e) = self.map.get_mut(place) {
            e.connected = e.connected.saturating_sub(1);
            if e.connected == 0 {
                e.left = now;
                e.generation = self.generation;
                self.departed
                    .push_back((place.clone(), self.generation, now));
            }
        }
    }

    /// The number of a mount, if it had a listener.
    fn mount(&self, path: &str) -> Option<u32> {
        let at = self.mounts.iter().position(|m| **m == *path)?;
        u32::try_from(at).ok()
    }

    fn remove(&mut self, id: &Place) {
        if let Some(e) = self.map.remove(id) {
            self.players.give_back(e.player);
            self.users.give_back(e.user);
            self.listen_keys.give_back(e.listen_key);
        }
    }

    fn is_departed(&self, id: &Place, generation: u32) -> bool {
        self.map
            .get(id)
            .is_some_and(|e| e.generation == generation && e.connected == 0)
    }

    /// Drops what left more than [`KEEP`] ago, and the oldest of the rest above `max` entries.
    fn trim(&mut self, max: usize, now: u32) {
        while self
            .departed
            .front()
            .is_some_and(|(_, _, left)| is_over(*left, now))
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

fn seconds(steady: u64) -> u32 {
    u32::try_from(steady / 1000).unwrap_or(CONNECTED - 1)
}

/// Whether a session that was left then is forgotten now.
fn is_over(left: u32, now: u32) -> bool {
    left != CONNECTED && u64::from(now.saturating_sub(left)) >= KEEP.as_secs()
}

/// The sessions of one server.
#[derive(Debug)]
pub(crate) struct Sessions {
    /// Most entries (`limits.max_listeners`); replaced on reload.
    max: AtomicUsize,
    /// `cuts` and `moves` in [`Inner`], so that listeners take the lock only if there are any. Hardly ever
    /// written, and every listener reads it for every chunk: not next to the lock, which is.
    calls: Apart<AtomicUsize>,
    inner: Mutex<Inner>,
    /// Woken on every registration (an SSE client may be waiting for its session).
    registered: Notify,
    began: Instant,
    /// Makes the numbers of [`Self::by_number`].
    numbers: std::hash::RandomState,
    /// Long lists are put together one at a time: listeners that come and go wait for that.
    listing: Arc<Semaphore>,
    /// What is written down about those who leave.
    pub(crate) records: Records,
}

/// On cache lines of its own.
#[derive(Debug)]
#[repr(align(128))]
struct Apart<T>(T);

/// A listener's place in the table; marks the session as left when dropped.
#[derive(Debug)]
pub(crate) struct SessionGuard {
    sessions: Arc<Sessions>,
    id: Key,
    /// [`Place::mount`] in the lowest [`MOUNT_BITS`], above them a number that counts up with every
    /// listener. Together, because this is memory per listener.
    packed: u64,
    /// When it came to this mount ([`Now::steady`]).
    since: u64,
}

const MOUNT_BITS: u32 = 20;

impl Sessions {
    /// A table of at most `max` sessions.
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Self::since(max, Instant::now())
    }

    fn since(max: usize, began: Instant) -> Arc<Self> {
        Arc::new(Self {
            max: AtomicUsize::new(max.max(1)),
            calls: Apart(AtomicUsize::new(0)),
            inner: Mutex::default(),
            registered: Notify::new(),
            began,
            numbers: std::hash::RandomState::new(),
            listing: Arc::new(Semaphore::new(1)),
            records: Records::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> u32 {
        seconds(self.moment().steady)
    }

    fn moment(&self) -> Now {
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let wall = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        Now {
            steady: ms(self.began.elapsed()),
            wall: wall.map_or(0, ms),
        }
    }

    /// How long people listened to each mount since the last call, hour by hour: the mount, when the hour
    /// began (seconds since 1970), and what is known.
    pub(crate) fn take_hours(&self) -> Vec<(Arc<str>, u64, Totals)> {
        let now = self.moment();
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut out = Vec::new();
        for (path, account) in inner.mounts.iter().zip(&mut inner.accounts) {
            let hours = account.take(now);
            out.extend(hours.map(|(start, totals)| (Arc::clone(path), start, totals)));
        }
        out
    }

    /// How long people listened to each mount since the server started, all together.
    pub(crate) fn listened(&self) -> HashMap<Arc<str>, Duration> {
        let now = self.moment();
        let mut guard = self.lock();
        let inner = &mut *guard;
        let each = inner.mounts.iter().zip(&mut inner.accounts);
        each.map(|(path, a)| (Arc::clone(path), Duration::from_millis(a.listened(now))))
            .collect()
    }

    /// What the listeners of each of these mounts hear now; `None`: nobody knows. The name it had before, if
    /// it was only changed, goes with it.
    pub(crate) fn hear(&self, now_on: Vec<(Arc<str>, Option<Heard>)>) {
        let now = self.moment();
        let mut guard = self.lock();
        for (path, heard) in now_on {
            // A mount that never had a title needs no place.
            let Some(at) = guard
                .mount(&path)
                .or_else(|| heard.is_some().then(|| guard.mount_or_new(&path)))
            else {
                continue;
            };
            guard.account(at, |a| {
                let (title, before) = heard.map_or((None, None), |h| (Some(h.title), h.before));
                if a.title() != title.as_ref() {
                    let old = a.title().map(|t| (&t.display, &t.album));
                    let same_names = title.as_ref().map(|t| (&t.display, &t.album)) == old;
                    let changed = before.as_ref().map(|(d, a)| (d, a)) == old;
                    let same = old.is_some() && (same_names || changed);
                    a.song(now, title, same);
                }
            });
        }
    }

    /// The songs since the last call, and those that are playing ([`Account::take_songs`]).
    pub(crate) fn take_songs(&self, all: bool) -> Vec<(Arc<str>, Play)> {
        let now = self.moment();
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut out = Vec::new();
        for (path, account) in inner.mounts.iter().zip(&mut inner.accounts) {
            let songs = account.take_songs(now, all).into_iter();
            out.extend(songs.map(|s| (Arc::clone(path), s)));
        }
        out
    }

    /// [`Self::enter`] for one that nobody has to go for.
    #[cfg(test)]
    pub(crate) fn register(
        self: &Arc<Self>,
        id: &str,
        mount: &Arc<str>,
        joined: &Joined<'_>,
    ) -> SessionGuard {
        self.enter(id, mount, joined).unwrap().0
    }

    /// Whether a listener would be refused because its user has too many streams.
    pub(crate) fn has_room(&self, joined: &Joined<'_>) -> Result<(), Full> {
        let Some(counted) = &joined.counted else {
            return Ok(());
        };
        let (device, now) = (joined.device(self), self.now());
        self.lock().streams.look(counted, device, now)
    }

    /// Records a listener with `id` that asked for `mount`. With it come the mounts whose rings have to be
    /// nudged: there, older streams of the same user have to go ([`SessionGuard::is_cut`]).
    pub(crate) fn enter(
        self: &Arc<Self>,
        id: &str,
        mount: &Arc<str>,
        joined: &Joined<'_>,
    ) -> Result<(SessionGuard, Vec<Arc<str>>), Full> {
        let device = joined.device(self);
        let id = Key::of(id);
        let moment = self.moment();
        let now = seconds(moment.steady);
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut nudge = Vec::new();
        let at = inner.mount_or_new(mount);
        if let Some(counted) = &joined.counted {
            let new = (inner.joined + 1, at);
            for (number, mount) in inner.streams.enter(counted, new, device, now)? {
                inner.unlimit(number);
                if inner.over.insert(number, Over::Replaced).is_none() {
                    self.calls.0.fetch_add(1, Ordering::Release);
                }
                if let Some(path) = inner.mounts.get(mount as usize) {
                    nudge.push(Arc::clone(path));
                }
            }
        }
        let place = Place {
            id: id.clone(),
            mount: at,
        };
        inner.generation = inner.generation.wrapping_add(1);
        inner.joined += 1;
        let number = inner.joined;
        inner.account(at, |a| a.join(moment));
        let entry = Entry {
            start_ms: joined.start_ms.unwrap_or(NO_START),
            address: match joined.address {
                Some(IpAddr::V4(a)) => a.to_ipv6_mapped(),
                Some(IpAddr::V6(a)) => a,
                None => Ipv6Addr::UNSPECIFIED,
            },
            since: u32::try_from(cmx_auth::unix_now()).unwrap_or(u32::MAX),
            left: CONNECTED,
            connected: 1 + inner.map.get(&place).map_or(0, |e| e.connected),
            generation: inner.generation,
            player: inner.players.take(joined.player, MAX_PLAYERS),
            user: inner.users.take(joined.user, MAX_USERS),
            listen_key: inner.listen_keys.take(joined.listen_key, MAX_USERS),
            https: joined.https,
            preview: joined.preview,
        };
        if let Some(client) = joined.client {
            let same_id = inner.clients.entry(place.clone()).or_default();
            same_id.push((number, client));
        }
        if let Some(old) = inner.map.insert(place, entry) {
            inner.players.give_back(old.player);
            inner.users.give_back(old.user);
            inner.listen_keys.give_back(old.listen_key);
        }
        if let Some(limit) = joined.limit {
            // Rounded up: nobody gets less.
            let until = (self.began.elapsed() + limit).as_secs() + 1;
            let why = if joined.preview {
                Over::Preview
            } else {
                Over::Time
            };
            inner.limit(number, at, u32::try_from(until).unwrap_or(u32::MAX), why);
        }
        inner.trim(self.max.load(Ordering::Relaxed), now);
        drop(guard);
        self.registered.notify_waiters();
        let guard = SessionGuard {
            sessions: Arc::clone(self),
            id,
            packed: number << MOUNT_BITS | u64::from(at),
            since: moment.steady,
        };
        Ok((guard, nudge))
    }

    /// Applies a new size (reload); extra entries go at the next registration.
    pub(crate) fn set_max(&self, max: usize) {
        self.max.store(max.max(1), Ordering::Relaxed);
    }

    /// The start time of session `id` on `mount`, if it has one, is known and not expired.
    pub(crate) fn start_ms(&self, id: &str, mount: &str) -> Option<u64> {
        let id = Key::of(id);
        let now = self.now();
        let mut inner = self.lock();
        let place = Place {
            id,
            mount: inner.mount(mount)?,
        };
        let e = inner.map.get(&place)?;
        if is_over(e.left, now) {
            inner.remove(&place);
            return None;
        }
        (e.start_ms != NO_START).then_some(e.start_ms)
    }

    /// Resolves at the next registration. Created before checking [`Sessions::start_ms`], it
    /// can't miss one in between.
    pub(crate) fn registered(&self) -> tokio::sync::futures::Notified<'_> {
        self.registered.notified()
    }

    /// Up to `limit` connected listeners that asked for `mount`, by ID, from the first one after
    /// `after`; and whether there are more; made into an answer by `write`. Not on the runtime's
    /// thread: it looks at every entry, and a long answer takes its time too.
    pub(crate) async fn list<T: Send + 'static>(
        self: &Arc<Self>,
        mount: Arc<str>,
        after: Option<String>,
        limit: usize,
        write: impl FnOnce(Vec<Shown>, bool) -> T + Send + 'static,
    ) -> Option<T> {
        let turn = Arc::clone(&self.listing).acquire_owned().await;
        let sessions = Arc::clone(self);
        let list = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let (found, more) = sessions.page(&mount, after.as_deref(), limit);
            write(found, more)
        });
        list.await.ok()
    }

    fn page(&self, mount: &str, after: Option<&str>, limit: usize) -> (Vec<Shown>, bool) {
        let after = after.map(Key::of);
        let inner = self.lock();
        let Some(mount) = inner.mount(mount) else {
            return (Vec::new(), false);
        };
        let mut found: Vec<(&Place, &Entry)> = inner
            .map
            .iter()
            .filter(|(p, e)| {
                e.connected > 0 && p.mount == mount && after.as_ref().is_none_or(|a| p.id > *a)
            })
            .collect();
        let more = found.len() > limit;
        if more {
            found.select_nth_unstable_by(limit, |a, b| a.0.id.cmp(&b.0.id));
            found.truncate(limit);
        }
        found.sort_unstable_by(|a, b| a.0.id.cmp(&b.0.id));
        let shown = |(place, e): (&Place, &Entry)| Shown {
            id: place.id.id(),
            address: Some(e.address)
                .filter(|a| !a.is_unspecified())
                .map(|a| IpAddr::V6(a).to_canonical()),
            player: inner.players.name(e.player).map(str::to_owned),
            user: inner.users.name(e.user).map(str::to_owned),
            listen_key: inner.listen_keys.name(e.listen_key).map(str::to_owned),
            since: SystemTime::UNIX_EPOCH + Duration::from_secs(e.since.into()),
            https: e.https,
            preview: e.preview,
            connections: e.connected,
            number: self.number(&inner, place),
        };
        (found.into_iter().map(shown).collect(), more)
    }

    /// The ID as a number, for Icecast's admin endpoints: the same until the server restarts, and at
    /// most 2^53, which every language can hold. Made with a secret, so nobody can choose an ID that
    /// has somebody else's number. A listener whom a backend for Icecast let in has the number that it
    /// knows: it may end that one.
    fn number(&self, inner: &Inner, place: &Place) -> u64 {
        let hash = || (self.numbers.hash_one(&place.id) >> 11).max(1);
        inner
            .clients
            .get(place)
            .and_then(|all| all.last())
            .map_or_else(hash, |(_, n)| u64::from(*n))
    }

    /// The ID of the listener on `mount` with this [`Shown::number`]. Looks at every listener, so
    /// not on the runtime's thread.
    pub(crate) async fn by_number(
        self: &Arc<Self>,
        mount: Arc<str>,
        number: u64,
    ) -> Option<String> {
        let turn = Arc::clone(&self.listing).acquire_owned().await;
        let sessions = Arc::clone(self);
        let find = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let inner = sessions.lock();
            let mount = inner.mount(&mount)?;
            let mut there = inner.map.iter().filter(|(p, e)| {
                let known =
                    |all: &Vec<(u64, u32)>| all.iter().any(|(_, n)| u64::from(*n) == number);
                e.connected > 0
                    && p.mount == mount
                    && (inner.clients.get(p).is_some_and(known)
                        || sessions.number(&inner, p) == number)
            });
            there.next().map(|(p, _)| p.id.id())
        });
        find.await.ok().flatten()
    }

    /// Listeners so far.
    pub(crate) fn so_far(&self) -> u64 {
        let inner = self.lock();
        inner.joined - inner.moved
    }

    /// How many streams the platform's user `sub` has on mounts that `on` picks. `groups`: the `user_group`s
    /// there are, each once.
    pub(crate) fn of_user<'a>(
        &self,
        groups: impl Iterator<Item = &'a str>,
        sub: &str,
        on: impl Fn(&str) -> bool,
    ) -> usize {
        let inner = self.lock();
        let on = |m: u32| inner.mounts.get(m as usize).is_some_and(|path| on(path));
        groups.map(|g| inner.streams.of_user(g, sub, on)).sum()
    }

    /// Asks everybody who listens to `from` now to go to `to`. They see it
    /// ([`SessionGuard::destination`]) when their ring is nudged after this. `None`: they are being
    /// moved already.
    pub(crate) fn ask_to_move(self: &Arc<Self>, from: &Arc<str>, to: &Arc<str>) -> Option<Moving> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let at = inner.mount_or_new(from);
        if inner.moves.contains_key(&at) {
            return None;
        }
        let there = inner.map.iter().filter(|(p, _)| p.mount == at);
        let left = there.map(|(_, e)| e.connected as usize).sum();
        let decided = Arc::new(Notify::new());
        if left == 0 {
            decided.notify_one();
        }
        let ask = Move {
            to: Arc::clone(to),
            up_to: inner.joined,
            stay: HashSet::new(),
            moved: 0,
            left,
            decided,
        };
        inner.moves.insert(at, ask);
        self.calls.0.fetch_add(1, Ordering::Release);
        Some(Moving {
            sessions: Arc::clone(self),
            from: at,
        })
    }

    /// Tells the listeners connected with this ID to leave, on every mount that `may` allows, and
    /// says how many that are on each. They see it ([`SessionGuard::is_cut`]) when their ring is
    /// nudged after this.
    pub(crate) fn disconnect(&self, id: &str, may: impl Fn(&str) -> bool) -> Vec<(Arc<str>, u32)> {
        let id = Key::of(id);
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut told = Vec::new();
        for (mount, path) in (0..).zip(&inner.mounts) {
            let place = Place {
                id: id.clone(),
                mount,
            };
            let Some(e) = inner.map.get(&place).filter(|e| e.connected > 0) else {
                continue;
            };
            if !may(path) {
                continue;
            }
            told.push((Arc::clone(path), e.connected));
            let cut = Cut {
                up_to: inner.joined,
                left: e.connected,
            };
            if inner.cuts.insert(place, cut).is_none() {
                self.calls.0.fetch_add(1, Ordering::Release);
            }
        }
        told
    }

    /// Tells the listeners whose time is up to leave. They see it ([`SessionGuard::is_cut`], or
    /// [`SessionGuard::preview_is_over`]) when their
    /// ring is nudged after this: the mounts they asked for.
    pub(crate) fn time_up(&self) -> Vec<Arc<str>> {
        let now = self.now();
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut mounts = BTreeSet::new();
        while let Some(&(until, number)) = inner.due.first().filter(|(until, _)| *until <= now) {
            inner.due.remove(&(until, number));
            if let Some((_, mount, why)) = inner.limited.remove(&number) {
                mounts.insert(mount);
                inner.over.insert(number, why);
                self.calls.0.fetch_add(1, Ordering::Release);
            }
        }
        let path = |m: u32| inner.mounts.get(m as usize).cloned();
        mounts.into_iter().filter_map(path).collect()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().map.len()
    }
}

/// What the listeners of a mount hear.
#[derive(Debug)]
pub(crate) struct Heard {
    pub(crate) title: Title,
    /// The names of the title that this is a changed version of.
    pub(crate) before: Option<(String, Option<String>)>,
}

/// A listener, for its record.
pub(crate) struct About {
    pub(crate) id: String,
    /// The one it asked for.
    pub(crate) mount: Arc<str>,
    /// How long it has been there, in milliseconds.
    pub(crate) stayed: u64,
    pub(crate) player: Option<String>,
    pub(crate) https: bool,
}

impl SessionGuard {
    /// Where its record goes.
    pub(crate) fn records(&self) -> &Records {
        self.sessions.records()
    }

    pub(crate) fn about(&self) -> About {
        let (now, place) = (self.sessions.moment(), self.place());
        let inner = self.sessions.lock();
        let entry = inner.map.get(&place);
        let mount = inner.mounts.get(place.mount as usize);
        About {
            id: place.id.id(),
            mount: mount.cloned().unwrap_or_else(|| "".into()),
            stayed: now.steady.saturating_sub(self.since),
            player: entry
                .and_then(|e| inner.players.name(e.player))
                .map(str::to_owned),
            https: entry.is_some_and(|e| e.https),
        }
    }

    fn place(&self) -> Place {
        Place {
            id: self.id.clone(),
            mount: u32::try_from(self.packed & ((1 << MOUNT_BITS) - 1)).unwrap_or(u32::MAX),
        }
    }

    fn number(&self) -> u64 {
        self.packed >> MOUNT_BITS
    }

    /// True if any listener was told to leave or to go to another mount.
    pub(crate) fn any_call(&self) -> bool {
        self.sessions.calls.0.load(Ordering::Acquire) != 0
    }

    /// True if this one was.
    pub(crate) fn is_called(&self) -> bool {
        self.any_call() && {
            let inner = self.sessions.lock();
            let (place, number) = (self.place(), self.number());
            inner.cuts.get(&place).is_some_and(|c| number <= c.up_to)
                || inner.over.contains_key(&number)
                || inner
                    .moves
                    .get(&place.mount)
                    .is_some_and(|m| m.asks(number))
        }
    }

    /// The mount to which this listener is asked to go, and whether it came through HTTPS.
    pub(crate) fn destination(&self) -> Option<(Arc<str>, bool)> {
        if !self.any_call() {
            return None;
        }
        let inner = self.sessions.lock();
        let place = self.place();
        let to = inner.moves.get(&place.mount);
        let to = to.filter(|m| m.asks(self.number()))?;
        let https = inner.map.get(&place).is_some_and(|e| e.https);
        Some((Arc::clone(&to.to), https))
    }

    /// It is not going where it was asked to go.
    pub(crate) fn stays(&self) {
        let mut inner = self.sessions.lock();
        if let Some(m) = inner.moves.get_mut(&self.place().mount)
            && m.asks(self.number())
        {
            m.stay.insert(self.number());
            m.decided();
        }
    }

    /// It went to `to`: a place there instead of this one. False, with nothing changed: it is told
    /// to leave, or not asked to go any more.
    pub(crate) fn goes_to(&mut self, to: &Arc<str>) -> bool {
        let (now, place, number) = (self.sessions.moment(), self.place(), self.number());
        let mut guard = self.sessions.lock();
        let inner = &mut *guard;
        if inner.cuts.get(&place).is_some_and(|c| number <= c.up_to)
            || inner.over.contains_key(&number)
        {
            return false;
        }
        let Some(m) = inner.moves.get_mut(&place.mount).filter(|m| m.asks(number)) else {
            return false;
        };
        m.moved += 1;
        m.decided();
        let packed = inner.go(&place, number, to, now, self.since);
        drop(guard);
        self.packed = packed;
        self.since = now.steady;
        true
    }

    /// True if its preview is over, and it has not gone elsewhere.
    pub(crate) fn preview_is_over(&self) -> bool {
        self.over() == Some(Over::Preview)
    }

    /// Whether it came through HTTPS.
    pub(crate) fn https(&self) -> bool {
        let inner = self.sessions.lock();
        inner.map.get(&self.place()).is_some_and(|e| e.https)
    }

    /// After its preview it goes on, on the mount `to`; `None`: here, where nobody has to log in any more.
    /// False, with nothing changed: it is told to leave.
    pub(crate) fn after_preview(&mut self, to: Option<&Arc<str>>) -> bool {
        let (now, place, number) = (self.sessions.moment(), self.place(), self.number());
        let mut guard = self.sessions.lock();
        let inner = &mut *guard;
        if inner.cuts.get(&place).is_some_and(|c| number <= c.up_to)
            || inner.over.get(&number) != Some(&Over::Preview)
        {
            return false;
        }
        inner.over.remove(&number);
        self.sessions.calls.0.fetch_sub(1, Ordering::Release);
        let Some(to) = to else {
            if let Some(e) = inner.map.get_mut(&place) {
                e.preview = false;
            }
            return true;
        };
        // It is not there any more for an operator who moves the others just now.
        if let Some(m) = inner.moves.get_mut(&place.mount) {
            if m.asks(number) {
                m.decided();
            } else {
                m.stay.remove(&number);
            }
        }
        let packed = inner.go(&place, number, to, now, self.since);
        drop(guard);
        self.packed = packed;
        self.since = now.steady;
        true
    }

    /// Why it has to go, if not by [`Sessions::disconnect`].
    pub(crate) fn over(&self) -> Option<Over> {
        let inner = self.any_call().then(|| self.sessions.lock())?;
        inner.over.get(&self.number()).copied()
    }

    /// True if this one was told to leave, or has to for another reason.
    pub(crate) fn is_cut(&self) -> bool {
        self.any_call() && {
            let inner = self.sessions.lock();
            let over = inner.over.get(&self.number());
            over.is_some_and(|why| *why != Over::Preview)
                || inner
                    .cuts
                    .get(&self.place())
                    .is_some_and(|c| self.number() <= c.up_to)
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let (now, place) = (self.sessions.moment(), self.place());
        let mut guard = self.sessions.lock();
        let inner = &mut *guard;
        inner.leave(&place, seconds(now.steady));
        inner.account(place.mount, |a| a.leave(now, self.since));
        inner.unlimit(self.number());
        inner.forget_client(&place, self.number());
        inner.streams.leave(self.number());
        if inner.over.remove(&self.number()).is_some() {
            self.sessions.calls.0.fetch_sub(1, Ordering::Release);
        }
        if let Some(m) = inner.moves.get_mut(&place.mount)
            && m.asks(self.number())
        {
            m.decided();
        } else if let Some(m) = inner.moves.get_mut(&place.mount) {
            // It stayed, and is gone now.
            m.stay.remove(&self.number());
        }
        if let Some(cut) = inner.cuts.get_mut(&place)
            && self.number() <= cut.up_to
        {
            cut.left = cut.left.saturating_sub(1);
            if cut.left == 0 {
                inner.cuts.remove(&place);
                self.sessions.calls.0.fetch_sub(1, Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On the first mount that had a listener.
    fn first(id: &str) -> Place {
        Place {
            id: Key::of(id),
            mount: 0,
        }
    }

    fn at(start_ms: u64) -> Joined<'static> {
        Joined {
            start_ms: Some(start_ms),
            ..Joined::default()
        }
    }

    /// A table made an hour ago, so that 0 is long gone.
    fn old(max: usize) -> Arc<Sessions> {
        let hour = Duration::from_secs(3600);
        Sessions::since(max, Instant::now().checked_sub(hour).unwrap())
    }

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
        let s = old(10);
        let g = s.register("session-1", &"/live".into(), &at(1234));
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
        s.lock().map.get_mut(&first("session-1")).unwrap().left = 0;
        assert_eq!(s.start_ms("session-1", "/live"), None);
        assert_eq!(s.len(), 0, "removed when found expired");
    }

    #[test]
    fn reconnecting_updates_the_start_time() {
        let s = Sessions::new(10);
        let a = s.register("session-1", &"/live".into(), &at(100));
        let b = s.register("session-1", &"/live".into(), &at(900));
        assert_eq!(s.start_ms("session-1", "/live"), Some(900));
        drop(a);
        let left = || s.lock().map[&first("session-1")].left;
        assert_eq!(left(), CONNECTED, "one still connected");
        drop(b);
        assert_ne!(left(), CONNECTED);
    }

    #[test]
    fn departed_sessions_go_first_and_connected_ones_never() {
        let s = Sessions::new(3);
        let kept = s.register("session-kept", &"/live".into(), &at(1));
        for i in 0..100 {
            drop(s.register(&format!("session-{i:03}"), &"/live".into(), &at(i)));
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
        let s = old(1000);
        for i in 0..50 {
            drop(s.register(&format!("session-{i:03}"), &"/live".into(), &at(i)));
        }
        assert_eq!(s.len(), 50);
        for d in &mut s.lock().departed {
            d.2 = 0;
        }
        let _g = s.register("session-new", &"/live".into(), &at(7));
        assert_eq!(s.len(), 1, "nobody had to look them up");
        assert!(s.lock().departed.is_empty());
    }

    #[test]
    fn one_id_coming_and_going_stays_bounded() {
        let s = Sessions::new(3);
        for i in 0..200 {
            drop(s.register("session-same", &"/live".into(), &at(i)));
        }
        assert_eq!(s.len(), 1);
        assert!(s.lock().departed.len() <= 2 * 3 + 17);
        // Back again: its old departures don't remove it.
        let _g = s.register("session-same", &"/live".into(), &at(5));
        for i in 0..20 {
            drop(s.register(&format!("session-{i:03}"), &"/live".into(), &at(i)));
        }
        assert_eq!(s.start_ms("session-same", "/live"), Some(5));
    }

    #[test]
    fn a_preview_that_is_over_is_called_and_not_cut() {
        let s = old(10);
        let msg: Arc<str> = "/msg".into();
        let preview = |id: &str| {
            let joined = Joined {
                limit: Some(Duration::from_secs(0)),
                preview: true,
                ..Joined::default()
            };
            s.register(id, &"/live".into(), &joined)
        };
        let (mut a, mut b, mut c) = (
            preview("session-a"),
            preview("session-b"),
            preview("session-c"),
        );
        assert!(s.page("/live", None, 9).0.iter().all(|l| l.preview));
        assert!(!a.preview_is_over() && !a.after_preview(Some(&msg)));
        // They end up to a second later than they might.
        for guard in [&a, &b, &c] {
            let mut inner = s.lock();
            inner.unlimit(guard.number());
            inner.limit(guard.number(), 0, 0, Over::Preview);
        }
        assert_eq!(s.time_up(), ["/live".into()]);
        assert!(a.is_called() && a.preview_is_over() && !a.is_cut());
        // One goes on elsewhere, while an operator moves everybody; one stays; one is told to leave.
        let moving = s.ask_to_move(&"/live".into(), &"/other".into()).unwrap();
        assert!(a.after_preview(Some(&msg)));
        assert!(!a.is_called() && !a.after_preview(Some(&msg)));
        assert_eq!(s.lock().moves[&0].left, 2);
        drop(moving);
        assert!(b.after_preview(None) && !b.is_called());
        s.disconnect("session-c", |_| true);
        assert!(c.is_cut() && !c.after_preview(Some(&msg)));
        let (there, here) = (s.page("/msg", None, 9).0, s.page("/live", None, 9).0);
        assert!(there.iter().chain(&here[..1]).all(|l| !l.preview));
        assert_eq!((there.len(), here.len()), (1, 2));
        drop((a, b, c));
        let inner = s.lock();
        assert!(inner.over.is_empty() && inner.limited.is_empty() && inner.due.is_empty());
        assert_eq!(s.calls.0.load(Ordering::Acquire), 0);
    }

    #[test]
    fn an_entry_stays_small() {
        let size = std::mem::size_of::<(Place, Entry)>();
        assert!(size <= 88, "{size}");
    }

    #[test]
    fn a_listener_on_a_fallback_has_no_start_time() {
        let s = Sessions::new(10);
        let _g = s.register("session-1", &"/live".into(), &Joined::default());
        assert_eq!(s.start_ms("session-1", "/live"), None);
        assert_eq!(s.page("/live", None, 10).0.len(), 1);
    }

    #[test]
    fn pages_go_through_every_listener_of_the_mount_once() {
        let s = Sessions::new(1000);
        let mut guards = Vec::new();
        for i in 0..250 {
            let id = if i % 3 == 0 {
                format!("session-{i:03}")
            } else {
                new_id()
            };
            guards.push(s.register(&id, &"/live".into(), &at(1)));
            guards.push(s.register(&new_id(), &"/other".into(), &at(1)));
        }
        drop(s.register("session-gone", &"/live".into(), &at(1)));
        let (all, more) = s.page("/live", None, 1000);
        assert_eq!((all.len(), more), (250, false));
        let (mut seen, mut after) = (Vec::new(), None);
        loop {
            let (page, more) = s.page("/live", after.as_deref(), 100);
            after = page.last().map(|l| l.id.clone());
            seen.extend(page);
            if !more {
                break;
            }
        }
        assert_eq!(seen, all, "in order, none twice");
    }

    #[test]
    fn a_listener_is_shown_as_it_came() {
        let s = Sessions::new(10);
        let ips = ["192.0.2.7", "2001:db8::7"].map(|a| a.parse().unwrap());
        for (i, address) in ips.into_iter().map(Some).chain([None]).enumerate() {
            let joined = Joined {
                address,
                player: Some("  VLC\t3.0 "),
                user: Some("ana"),
                listen_key: Some("3VX8R1TC"),
                https: i == 0,
                ..Joined::default()
            };
            let _g = s.register("session-1", &"/live".into(), &joined);
            let l = s.page("/live", None, 10).0.remove(0);
            assert_eq!((l.id.as_str(), l.address), ("session-1", address));
            assert_eq!((l.player.as_deref(), l.https), (Some("VLC 3.0"), i == 0));
            assert_eq!(l.user.as_deref(), Some("ana"));
            assert_eq!(l.listen_key.as_deref(), Some("3VX8R1TC"));
            assert!(l.since.elapsed().unwrap() < Duration::from_secs(60));
        }
    }

    #[test]
    fn nothing_is_left_of_a_time_limit() {
        let s = Sessions::new(10);
        let join = |secs: Option<u64>| {
            let joined = Joined {
                limit: secs.map(Duration::from_secs),
                ..Joined::default()
            };
            s.register("session-1", &"/live".into(), &joined)
        };
        let (gone, stays, free) = (join(Some(5)), join(Some(3600)), join(None));
        assert!(s.time_up().is_empty() && !gone.is_called());
        drop(join(Some(3600)));
        assert_eq!(s.lock().limited.len(), 2, "one left before its time");
        let past = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
        let mut s2 = Sessions::new(10);
        Arc::get_mut(&mut s2).unwrap().began = past;
        let limit = Some(Duration::ZERO);
        let joined = Joined {
            limit,
            ..Joined::default()
        };
        let over = s2.register("session-2", &"/live".into(), &joined);
        Arc::clone(&s2).lock().due.clear();
        s2.lock().due.insert((1, over.number()));
        assert_eq!(s2.time_up(), ["/live".into()]);
        assert!(over.is_cut() && over.over() == Some(Over::Time) && over.is_called());
        drop(over);
        for (s, left) in [(&s2, 0), (&s, 2)] {
            let inner = s.lock();
            assert_eq!((inner.limited.len(), inner.due.len()), (left, left));
            assert!(inner.over.is_empty());
            assert_eq!(s.calls.0.load(Ordering::Acquire), 0);
        }
        drop((gone, stays, free));
        assert!(s.lock().due.is_empty());
    }

    #[test]
    fn players_are_kept_once_and_forgotten_with_their_last_listener() {
        let mut p = Names::default();
        let (a, b) = (
            p.take(Some("VLC"), MAX_PLAYERS),
            p.take(Some("VLC"), MAX_PLAYERS),
        );
        assert_eq!((a, p.name(a)), (b, Some("VLC")));
        let long = p.take(Some(&"ü".repeat(500)), MAX_PLAYERS);
        assert_eq!(p.name(long).unwrap().chars().count(), MAX_PLAYER);
        for nothing in [None, Some(""), Some("  ")] {
            assert_eq!(p.take(nothing, MAX_PLAYERS), Names::NONE);
        }
        assert_eq!(p.name(Names::NONE), None);
        p.give_back(Names::NONE);
        let made_up: Vec<_> = (0..5000)
            .map(|i| p.take(Some(&format!("bot {i}")), MAX_PLAYERS))
            .collect();
        assert_eq!(p.by_name.len(), MAX_PLAYERS);
        assert_eq!(p.name(made_up[4999]), Some("other"));
        for at in made_up {
            p.give_back(at);
        }
        p.give_back(a);
        assert_eq!(p.name(b), Some("VLC"), "one still has it");
        p.give_back(b);
        p.give_back(long);
        assert!(p.by_name.is_empty() && p.list.iter().all(|(n, _)| n.is_none()));
        let again = p.take(Some("mpv"), MAX_PLAYERS);
        assert!(p.list.len() <= MAX_PLAYERS);
        assert_eq!(p.name(again), Some("mpv"));
    }

    fn end(s: &Sessions) -> u32 {
        let told = s.disconnect("session-1", |_| true);
        told.iter().map(|(_, n)| n).sum()
    }

    /// Nobody hides from a mount's list, or is cut elsewhere, by using an ID twice.
    #[test]
    fn one_id_on_two_mounts_is_two_listeners() {
        let s = Sessions::new(10);
        let a = s.register("session-1", &"/a".into(), &at(1));
        let b = s.register("session-1", &"/b".into(), &at(2));
        for (mount, start) in [("/a", 1), ("/b", 2)] {
            assert_eq!(s.start_ms("session-1", mount), Some(start));
            assert_eq!(s.page(mount, None, 10).0.len(), 1);
        }
        let told = s.disconnect("session-1", |m| m == "/a");
        assert_eq!(told, [("/a".into(), 1)]);
        assert!(a.is_cut() && !b.is_cut());
        drop(a);
        assert!(s.page("/a", None, 10).0.is_empty() && !b.any_call());
        assert_eq!(s.page("/b", None, 10).0.len(), 1);
    }

    #[test]
    fn only_those_connected_by_then_are_told_to_leave() {
        let s = Sessions::new(10);
        assert_eq!(end(&s), 0);
        let join = || s.register("session-1", &"/live".into(), &at(1));
        let (a, b) = (join(), join());
        let other = s.register("session-2", &"/live".into(), &at(1));
        assert_eq!(end(&s), 2);
        let back = join();
        assert!(a.is_cut() && b.is_cut() && !back.is_cut() && !other.is_cut());
        // Again, before they have left.
        assert_eq!(end(&s), 3);
        assert!(back.is_cut());
        drop((a, b));
        assert!(back.is_cut());
        drop(back);
        assert!(!other.any_call(), "nobody left to wait for");
        assert!(!join().is_cut());
        assert_eq!(end(&s), 0, "it has left");
        assert!(s.lock().cuts.is_empty());
    }

    #[test]
    fn hours_go_with_the_listener_to_another_mount() {
        let s = old(10);
        let (a, b): (Arc<str>, Arc<str>) = ("/a".into(), "/b".into());
        let mut one = s.register("session-1", &a, &at(0));
        let two = s.register("session-2", &a, &at(0));
        let moving = s.ask_to_move(&a, &b).unwrap();
        assert!(one.goes_to(&b));
        drop((moving, two));
        let sum = |path: &str| {
            let mut all = Totals::default();
            for (_, _, t) in s.take_hours().iter().filter(|(p, ..)| **p == *path) {
                all.add(t);
            }
            (all.starts, all.short, all.peak)
        };
        assert_eq!(sum("/a"), (2, 2, 2));
        drop(one);
        // Taking the hours of one mount takes all.
        assert_eq!(sum("/b"), (0, 1, 0));
        assert!(s.take_hours().is_empty());
    }
}
