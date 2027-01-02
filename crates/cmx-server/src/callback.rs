//! Listeners whom a station's own backend decides about (`[mount.callback]`): asking it, and what is
//! remembered of its answers.
//!
//! - A backend that is slow or gone delays only those who want to come in, and not for long. Who
//!   listens already never waits for it.
//! - No answer is not a "no": the listener is told to try again, so that no password looks wrong.
//! - The same question asked by many at once is sent once, and its answer is kept for a while.
//! - Refusals count towards the lockout, since passwords can be guessed here. The same refused login
//!   from the same address counts once: an old radio tries it all day. [`PER_ADDRESS`] questions at
//!   a time, each counted before the next is sent, so that guessing in parallel gains next to nothing.
//! - What a listener sent is never logged and not kept: only a keyed fingerprint is.

mod icecast;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use aws_lc_rs::hmac;
use cmx_auth::listener::Keys;
use cmx_auth::revoked::Mark;
use cmx_auth::tier::{InTier, Tiers};
use cmx_core::config::listener_tokens::MountPattern;
use cmx_core::config::{CallbackConfig, CallbackFail, CallbackFormat, Config, MountConfig};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, timeout};

use crate::conn::{Ctx, Peer};
use crate::http_client::{Authorities, Client, Failure};
use crate::lockout;

/// Questions sent at once to one backend.
const ASKING: usize = 32;
/// More that wait for their turn.
const WAITING: usize = 256;
/// Questions sent at once for one address.
const PER_ADDRESS: usize = 4;
/// More of them that wait.
const WAITING_PER_ADDRESS: usize = 60;
/// Answers remembered, and refused logins.
const MEMORY: usize = 10_000;
/// How long a "yes" is good if the backend doesn't say.
const ALLOW_FOR: Duration = Duration::from_secs(30);
/// The longest it can say.
const MAX_ALLOW_FOR: Duration = Duration::from_secs(3600);
/// How long a "no" is good.
const REFUSE_FOR: Duration = Duration::from_secs(10);
/// How long a backend that can't be reached is not asked, if everybody gets in meanwhile.
const DOWN_FOR: Duration = Duration::from_secs(5);
/// So many addresses that got no answer in time make it one that can't be reached.
const DOWN_AFTER: usize = 3;
/// The largest answer.
const MAX_ANSWER: usize = 16 * 1024;
/// Longest `sub`, in bytes.
const MAX_SUB: usize = 128;
/// Most `mounts` in an answer.
const MAX_MOUNTS: usize = 100;
/// The same trouble is logged at most this often.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// What somebody wants to have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    Audio,
    /// Titles as they come, or the last one.
    Metadata,
    /// Past titles, which are part of the API.
    History,
}

impl Channel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Metadata | Self::History => "metadata",
        }
    }
}

/// The login in a request's `Authorization`. Never printed.
pub(crate) enum Credential {
    Basic { user: String, password: String },
    Bearer(String),
}

/// What the backend is asked. Never printed.
pub(crate) struct Question {
    pub(crate) channel: Channel,
    pub(crate) credential: Option<Credential>,
    /// Of the address, as sent, but for `session`.
    pub(crate) query: Option<String>,
    pub(crate) user_agent: Option<String>,
    /// The listener's session ID.
    pub(crate) session: Option<Box<str>>,
    /// The name and port that the listener connected to, as far as it says so.
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Question {
    /// Whether the listener showed anything that can be right or wrong.
    fn has_login(&self) -> bool {
        self.credential.is_some() || self.query.is_some()
    }

    fn json(&self, mount: &str, peer: Peer) -> String {
        let credential = self.credential.as_ref().map(|c| match c {
            Credential::Basic { user, password } => {
                json!({"type": "basic", "user": user, "password": password})
            }
            Credential::Bearer(token) => json!({"type": "bearer", "token": token}),
        });
        json!({
            "version": 1,
            "mount": mount,
            "channel": self.channel.as_str(),
            "session": self.session,
            "ip": peer.address(),
            "user_agent": self.user_agent,
            "credential": credential,
            "query": self.query,
        })
        .to_string()
    }
}

/// Whom the backend lets in.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Allowed {
    sub: Option<Box<str>>,
    /// Other mounts an operator may move them to.
    mounts: Vec<MountPattern>,
    /// The longest that one connection may last.
    session_ttl: Option<Duration>,
    /// Streams that the user may play at once. Then there is a `sub`.
    max_streams: Option<u32>,
    /// Their plan: what of it is a `[[tier]]` is looked up each time.
    tier: Option<Box<str>>,
    /// A backend for Icecast is told when they have gone.
    removal: Option<icecast::Removal>,
}

impl Allowed {
    /// What makes it useless on a mount with this `config`, if anything.
    pub(crate) fn problem(&self, config: &MountConfig, tiers: &Tiers) -> Option<String> {
        if let Some(tier) = self.tier.as_deref().filter(|t| !tiers.knows(t)) {
            return Some(format!("there is no [[tier]] {tier:?}"));
        }
        // It would get around the limit.
        (config.max_streams.is_some() && self.sub.is_none() && self.removal.is_none())
            .then(|| "no \"sub\", and the mount has max_streams".to_owned())
    }

    pub(crate) fn join_tier(&self, tiers: &Tiers) -> Option<InTier> {
        self.tier.as_deref().map(|t| tiers.join(t))
    }
}

/// What an answer says.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Yes(Allowed, Duration),
    No,
}

/// Any JSON is taken at first, so that the log can name what is wrong. A field that is there twice is
/// an error, and `null` is the same as missing.
#[derive(Deserialize)]
struct Fields {
    allow: Option<Value>,
    sub: Option<Value>,
    mounts: Option<Value>,
    cache_seconds: Option<Value>,
    session_ttl: Option<Value>,
    max_streams: Option<Value>,
    tier: Option<Value>,
}

/// Reads an answer. The error says what is wrong with it.
pub(crate) fn read_answer(status: u16, body: &[u8]) -> Result<Verdict, String> {
    if status != 200 {
        return Err(format!("status {status}"));
    }
    // Also where it isn't looked at.
    let body = std::str::from_utf8(body).map_err(|_| "no UTF-8".to_owned())?;
    let f: Fields =
        serde_json::from_str(body).map_err(|_| "no JSON object, or a field twice".to_owned())?;
    match f.allow {
        Some(Value::Bool(true)) => {}
        // Whatever else it says.
        Some(Value::Bool(false)) => return Ok(Verdict::No),
        _ => return Err("\"allow\" is not true or false".to_owned()),
    }
    let wrong = |name: &str| format!("\"{name}\" can't be used");
    let name = |field: Option<Value>, called: &str| match field {
        None => Ok(None),
        Some(Value::String(s)) if usable_sub(&s) => Ok(Some(s.into())),
        Some(_) => Err(wrong(called)),
    };
    let (sub, tier) = (name(f.sub, "sub")?, name(f.tier, "tier")?);
    let max_streams = match f.max_streams {
        None => None,
        Some(_) if sub.is_none() => return Err("\"max_streams\" needs a \"sub\"".to_owned()),
        Some(v) => Some(cmx_auth::listener::stream_limit(&v).ok_or_else(|| wrong("max_streams"))?),
    };
    let mounts = match f.mounts {
        None => Vec::new(),
        Some(v) => serde_json::from_value::<Vec<MountPattern>>(v)
            .ok()
            .filter(|m| m.len() <= MAX_MOUNTS)
            .ok_or_else(|| wrong("mounts"))?,
    };
    let keep = match f.cache_seconds {
        None => ALLOW_FOR,
        Some(v) => Duration::from_secs(v.as_u64().ok_or_else(|| wrong("cache_seconds"))?),
    };
    let session_ttl = match f.session_ttl {
        None => None,
        Some(v) => Some(cmx_auth::listener::session_time(&v).ok_or_else(|| wrong("session_ttl"))?),
    };
    Ok(Verdict::Yes(
        Allowed {
            sub,
            mounts,
            session_ttl,
            max_streams,
            tier,
            removal: None,
        },
        keep.min(MAX_ALLOW_FOR),
    ))
}

/// Whether the log and the lists can show it.
fn usable_sub(sub: &str) -> bool {
    (1..=MAX_SUB).contains(&sub.len()) && !sub.chars().any(char::is_control)
}

/// How many clients of one mount the backend let in.
#[derive(Debug, Default)]
pub(crate) struct Clients {
    all: AtomicUsize,
    /// Those who came over plain HTTP.
    plain: AtomicUsize,
}

impl Clients {
    pub(crate) fn all(&self) -> usize {
        self.all.load(Ordering::Acquire)
    }

    pub(crate) fn plain(&self) -> usize {
        self.plain.load(Ordering::Acquire)
    }
}

/// One of them.
#[derive(Debug)]
struct Counted {
    clients: Arc<Clients>,
    plain: bool,
}

impl Counted {
    fn new(clients: &Arc<Clients>, plain: bool) -> Self {
        clients.all.fetch_add(1, Ordering::AcqRel);
        clients.plain.fetch_add(plain.into(), Ordering::AcqRel);
        Self {
            clients: Arc::clone(clients),
            plain,
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.clients.all.fetch_sub(1, Ordering::AcqRel);
        self.clients
            .plain
            .fetch_sub(self.plain.into(), Ordering::AcqRel);
    }
}

/// A client whom the backend let in, counted for as long as it is there.
#[derive(Debug)]
pub(crate) struct Consent {
    allowed: Arc<Allowed>,
    /// Of who said so.
    settings: Arc<CallbackConfig>,
    /// The mount it was asked about.
    mount: Arc<str>,
    /// The session ID that the backend knows.
    session: Option<Box<str>>,
    /// It came over plain HTTP.
    plain: bool,
    tier: Option<InTier>,
    /// When the backend was asked.
    mark: Mark,
    counted: Counted,
}

impl Consent {
    pub(crate) fn max_streams(&self) -> Option<u32> {
        self.allowed.max_streams
    }

    /// A backend for Icecast is told about everybody who comes and goes.
    pub(crate) fn counts_itself(&self) -> bool {
        self.settings.format == CallbackFormat::Icecast
    }

    /// What the platform calls them.
    pub(crate) fn sub(&self) -> Option<&str> {
        self.allowed.sub.as_deref()
    }

    pub(crate) fn session_ttl(&self) -> Option<Duration> {
        self.allowed.session_ttl
    }

    /// The number that a backend for Icecast knows them by.
    pub(crate) fn client(&self) -> Option<u32> {
        self.allowed.removal.as_ref().map(|r| r.client)
    }

    pub(crate) fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// Whether it may have what `mount` sends: now, or after something changed.
    pub(crate) fn may_hear(&self, mount: &str, config: &MountConfig, keys: &Keys) -> bool {
        let tiers = keys.tiers();
        let ended = |sub| keys.revoked().ends(sub, mount, self.mark);
        config
            .asks()
            .is_some_and(|c| c.is_same_backend(&self.settings))
            && !(self.plain && config.require_tls)
            && !self.sub().is_some_and(ended)
            && match &self.tier {
                None => *self.mount == *mount || self.names(mount),
                Some(tier) => self.names(mount) || tiers.opens(tier.name(), mount),
            }
    }

    fn names(&self, mount: &str) -> bool {
        self.allowed.mounts.iter().any(|m| m.contains(mount))
    }

    /// Whether only the tier stands in the way.
    pub(crate) fn in_other_tier(&self, mount: &str, tiers: &Tiers) -> bool {
        let tier = self.tier.as_ref();
        tier.is_some_and(|t| !tiers.opens(t.name(), mount)) && !self.names(mount)
    }

    /// The same client on a mount with these `clients`; `None`: it is there already.
    pub(crate) fn on(&self, clients: &Arc<Clients>) -> Option<Self> {
        (!Arc::ptr_eq(&self.counted.clients, clients)).then(|| Self {
            allowed: Arc::clone(&self.allowed),
            settings: Arc::clone(&self.settings),
            mount: Arc::clone(&self.mount),
            session: self.session.clone(),
            plain: self.plain,
            tier: self.tier.clone(),
            mark: self.mark,
            counted: Counted::new(clients, self.plain),
        })
    }
}

/// What became of a question.
#[derive(Debug, Clone)]
pub(crate) enum Outcome {
    /// With when it was asked: before or after the streams of a user were ended.
    Allowed(Arc<Allowed>, Mark),
    Refused,
    /// The backend can't be reached.
    Down,
    /// It answered in a way that can't be read, which the listener may have caused: never let in.
    Unclear,
    /// It was not asked: too many wait.
    Busy,
    LockedOut(Duration),
}

/// For `/metrics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Count {
    Allowed,
    Refused,
    Failed,
    Remembered,
    Busy,
}

impl Count {
    pub(crate) const ALL: [(Self, &str); 5] = [
        (Self::Allowed, "allowed"),
        (Self::Refused, "refused"),
        (Self::Failed, "failed"),
        (Self::Remembered, "remembered"),
        (Self::Busy, "busy"),
    ];
}

/// A keyed fingerprint of a question.
type Print = [u8; 32];

/// Something for each fingerprint, for some time: the oldest goes first when it is full.
struct Memory<T> {
    map: HashMap<Print, (T, Instant)>,
    order: VecDeque<(Print, Instant)>,
}

impl<T: Clone> Memory<T> {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, print: &Print, now: Instant) -> Option<T> {
        let (value, until) = self.map.get(print)?;
        (*until > now).then(|| value.clone())
    }

    fn put(&mut self, print: Print, value: T, now: Instant, keep: Duration) {
        while let Some((oldest, until)) = self.order.front()
            && (*until <= now || self.order.len() >= MEMORY)
        {
            // Unless it was put there again since.
            if self.map.get(oldest).is_some_and(|(_, u)| u == until) {
                self.map.remove(oldest);
            }
            self.order.pop_front();
        }
        if !keep.is_zero() {
            self.map.insert(print, (value, now + keep));
            self.order.push_back((print, now + keep));
        }
    }
}

struct State {
    answers: Memory<Outcome>,
    /// Refused logins that the lockout has counted.
    counted: Memory<()>,
    /// Questions on their way.
    flights: HashMap<Print, watch::Receiver<Option<Outcome>>>,
    /// Who got no answer in time since the last one that came.
    timeouts: HashSet<lockout::Key>,
    down_until: Option<Instant>,
    /// When trouble was last logged, and how much there was since.
    logged: Option<Instant>,
    unsaid: u64,
}

/// One mount's backend.
pub(crate) struct Backend {
    mount: Box<str>,
    settings: Arc<CallbackConfig>,
    /// Never logged.
    secret: Option<String>,
    client: Client,
    /// Asked in Icecast's format, if it is for that.
    icecast: Option<icecast::Icecast>,
    /// Random, for this backend in this process.
    key: hmac::Key,
    places: Semaphore,
    asking: Arc<Semaphore>,
    state: Mutex<State>,
    /// Who waits for answers.
    addresses: Arc<Addresses>,
    counts: [AtomicU64; Count::ALL.len()],
    micros: AtomicU64,
}

/// A question on its way: others with the same one wait for its answer.
struct Flight<'a> {
    backend: &'a Backend,
    print: Print,
    done: watch::Sender<Option<Outcome>>,
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.backend.state().flights.remove(&self.print);
    }
}

/// Those who wait for answers, or whose question is still on its way, by address.
#[derive(Default)]
struct Addresses(Mutex<HashMap<lockout::Key, Address>>);

struct Address {
    here: usize,
    /// For questions sent.
    turns: Arc<Semaphore>,
}

impl Addresses {
    fn lock(&self) -> MutexGuard<'_, HashMap<lockout::Key, Address>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One more from there. `None`: there are too many.
    fn join(self: &Arc<Self>, address: lockout::Key) -> Option<Here> {
        let mut all = self.lock();
        let a = all.entry(address).or_insert_with(|| Address {
            here: 0,
            turns: Arc::new(Semaphore::new(PER_ADDRESS)),
        });
        if a.here >= PER_ADDRESS + WAITING_PER_ADDRESS {
            return None;
        }
        a.here += 1;
        Some(Here {
            turns: Arc::clone(&a.turns),
            addresses: Arc::clone(self),
            address,
        })
    }
}

/// One of them.
struct Here {
    addresses: Arc<Addresses>,
    address: lockout::Key,
    turns: Arc<Semaphore>,
}

impl Drop for Here {
    fn drop(&mut self) {
        let mut all = self.addresses.lock();
        if let Some(a) = all.get_mut(&self.address) {
            a.here -= 1;
            if a.here == 0 {
                all.remove(&self.address);
            }
        }
    }
}

/// The turn of an address, and a place among the questions on their way.
struct Turns {
    _turn: OwnedSemaphorePermit,
    /// Dropped last: the turns are counted for as long as somebody is there.
    _here: Here,
    asking: Option<OwnedSemaphorePermit>,
}

enum Trouble {
    Failure(Failure),
    /// Something in front of the backend says that it isn't there.
    Unavailable(u16),
    Answer(String),
}

impl std::fmt::Display for Trouble {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failure(e) => e.fmt(f),
            Self::Unavailable(status) => write!(f, "status {status}"),
            Self::Answer(why) => write!(f, "it can't be understood: {why}"),
        }
    }
}

impl Backend {
    fn new(
        mount: &str,
        settings: &CallbackConfig,
        secret: Option<String>,
        authorities: Arc<Authorities>,
        pending: &Arc<icecast::Pending>,
    ) -> Option<Self> {
        let mut key = [0u8; 32];
        aws_lc_rs::rand::fill(&mut key).ok()?;
        Some(Self {
            mount: mount.into(),
            settings: Arc::new(settings.clone()),
            secret,
            icecast: (settings.format == CallbackFormat::Icecast)
                .then(|| icecast::Icecast::new(mount, settings, &authorities, pending)),
            client: Client::new(settings.url.clone(), authorities),
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            places: Semaphore::new(ASKING + WAITING),
            asking: Arc::new(Semaphore::new(ASKING)),
            state: Mutex::new(State {
                answers: Memory::new(),
                counted: Memory::new(),
                flights: HashMap::new(),
                timeouts: HashSet::new(),
                down_until: None,
                logged: None,
                unsaid: 0,
            }),
            addresses: Arc::default(),
            counts: Default::default(),
            micros: AtomicU64::new(0),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count(&self, what: Count) {
        self.counts[what as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn counted(&self, what: Count) -> u64 {
        self.counts[what as usize].load(Ordering::Relaxed)
    }

    /// Time spent asking, in seconds.
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn seconds(&self) -> f64 {
        self.micros.load(Ordering::Relaxed) as f64 / 1e6
    }

    /// Messages about listeners who left, if it is told.
    pub(crate) fn removed(&self) -> Option<&icecast::Removed> {
        let told = self.settings.remove_url.is_some();
        self.icecast.as_ref().filter(|_| told).map(|i| &*i.removed)
    }

    /// Questions on their way or waiting.
    pub(crate) fn waiting(&self) -> usize {
        (ASKING + WAITING).saturating_sub(self.places.available_permits())
    }

    /// `channel`: answers may differ; for the lockout it is the same login.
    fn print(&self, q: &Question, peer: Peer, channel: bool) -> Print {
        let mut h = hmac::Context::with_key(&self.key);
        let mut part = |bytes: &[u8]| {
            h.update(&(bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        };
        part(if channel { q.channel.as_str() } else { "" }.as_bytes());
        part(
            peer.address()
                .map(|a| a.to_string())
                .unwrap_or_default()
                .as_bytes(),
        );
        match &q.credential {
            None => part(b"none"),
            Some(Credential::Basic { user, password }) => {
                part(b"basic");
                part(user.as_bytes());
                part(password.as_bytes());
            }
            Some(Credential::Bearer(token)) => {
                part(b"bearer");
                part(token.as_bytes());
            }
        }
        part(q.query.as_deref().unwrap_or_default().as_bytes());
        let mut print = [0; 32];
        print.copy_from_slice(h.sign().as_ref());
        print
    }

    /// Lets a client in whom the backend allows, or who can't be asked about if the settings say so.
    pub(crate) fn consent(
        &self,
        (allowed, mark): (Arc<Allowed>, Mark),
        q: Question,
        mount: &Arc<str>,
        clients: &Arc<Clients>,
        plain: bool,
        tier: Option<InTier>,
    ) -> Consent {
        Consent {
            allowed,
            settings: Arc::clone(&self.settings),
            mount: Arc::clone(mount),
            session: q.session,
            plain,
            tier,
            mark,
            counted: Counted::new(clients, plain),
        }
    }

    /// Whether who can't be asked about gets in.
    pub(crate) fn fails_open(&self) -> bool {
        self.settings.callback_fail == CallbackFail::Allow
    }

    /// Asks about a client, unless the answer is known.
    pub(crate) async fn decide(&self, ctx: &Ctx, q: &Question, peer: Peer) -> Outcome {
        let outcome = self.find_out(ctx, q, peer).await;
        // Here, so that an answer counts that somebody else waited for, or nobody any more.
        if matches!(outcome, Outcome::Refused) && q.has_login() {
            self.count_refusal(ctx, q, peer);
        }
        outcome
    }

    fn count_refusal(&self, ctx: &Ctx, q: &Question, peer: Peer) {
        let print = self.print(q, peer, false);
        let now = Instant::now();
        let mut state = self.state();
        if state.counted.get(&print, now).is_some() {
            return;
        }
        let window = ctx.cfg().limits.auth_failure_window.as_std();
        let window = window.max(Duration::from_secs(1));
        state.counted.put(print, (), now, window);
        drop(state);
        ctx.listener_lockout.failed(peer);
    }

    async fn find_out(&self, ctx: &Ctx, q: &Question, peer: Peer) -> Outcome {
        let print = self.print(q, peer, true);
        let now = Instant::now();
        let limit = self.settings.timeout.as_std();
        let keys = ctx.mounts.keys();
        let mark = keys.revoked().mark();
        // A "yes" from before its user's streams were ended says nothing any more.
        let counts = |answer: &Outcome| match answer {
            Outcome::Allowed(a, asked) => {
                let ended = |sub: &str| keys.revoked().ends(sub, &self.mount, *asked);
                !a.sub.as_deref().is_some_and(ended)
            }
            _ => true,
        };
        let known = {
            let state = self.state();
            let down = self.fails_open() && state.down_until.is_some_and(|t| t > now);
            let answer = state.answers.get(&print, now).filter(counts);
            answer.or(down.then_some(Outcome::Down))
        };
        if let Some(known) = known {
            self.count(Count::Remembered);
            return known;
        }
        // The address first: one that asks all day takes no more than its share of the places.
        let here = self.addresses.join(lockout::Key::of(peer));
        let place = here.as_ref().and_then(|_| self.places.try_acquire().ok());
        let (Some(here), Some(_place)) = (here, place) else {
            self.count(Count::Busy);
            return Outcome::Busy;
        };
        let (flight, other) = {
            let mut state = self.state();
            match state.flights.get(&print) {
                // Such a backend counts: each listener is asked about.
                _ if self.icecast.is_some() => (None, None),
                Some(other) => (None, Some(other.clone())),
                None => {
                    let (done, waiting) = watch::channel(None);
                    state.flights.insert(print, waiting);
                    let backend = self;
                    (
                        Some(Flight {
                            backend,
                            print,
                            done,
                        }),
                        None,
                    )
                }
            }
        };
        if let Some(mut other) = other {
            // Its turn may come late.
            let answer = timeout(limit * 2, other.wait_for(Option::is_some)).await;
            let answer = answer.ok().and_then(Result::ok).and_then(|a| a.clone());
            self.count(if answer.is_some() {
                Count::Remembered
            } else {
                Count::Busy
            });
            return answer.unwrap_or(Outcome::Busy);
        }
        let all = Arc::clone(&self.asking);
        let turn = timeout(limit, async move {
            let turn = Arc::clone(&here.turns).acquire_owned().await.ok()?;
            let asking = all.acquire_owned().await.ok()?;
            Some(Turns {
                _turn: turn,
                asking: Some(asking),
                _here: here,
            })
        });
        let Some(turns) = turn.await.ok().flatten() else {
            self.count(Count::Busy);
            return Outcome::Busy;
        };
        // While it waited, others from there may have guessed.
        if let Err(left) = ctx.listener_lockout.check(peer) {
            return Outcome::LockedOut(left);
        }
        let (outcome, turns) = self.ask(q, peer, (print, mark), limit, turns).await;
        // Before the next from this address gets its turn.
        if matches!(outcome, Outcome::Refused) && q.has_login() {
            self.count_refusal(ctx, q, peer);
        }
        drop(turns);
        if let Some(flight) = flight {
            flight.done.send_replace(Some(outcome.clone()));
        }
        outcome
    }

    async fn ask(
        &self,
        q: &Question,
        peer: Peer,
        (print, mark): (Print, Mark),
        limit: Duration,
        mut turns: Turns,
    ) -> (Outcome, Option<Turns>) {
        let started = Instant::now();
        let (answer, turns) = match &self.icecast {
            Some(i) => {
                let (answer, turns) = i.ask(q, &self.mount, peer, limit, turns).await;
                let verdict = |a: Option<Allowed>| match a {
                    Some(allowed) => Verdict::Yes(allowed, Duration::ZERO),
                    None => Verdict::No,
                };
                (answer.map(verdict), turns)
            }
            None => {
                let answer = self.ask_json(q, peer, limit).await;
                turns.asking = None;
                (answer, Some(turns))
            }
        };
        let took = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.micros.fetch_add(took, Ordering::Relaxed);
        let now = Instant::now();
        let (outcome, keep) = match answer {
            Ok(Verdict::Yes(allowed, keep)) => (Outcome::Allowed(Arc::new(allowed), mark), keep),
            Ok(Verdict::No) => (Outcome::Refused, REFUSE_FOR),
            Err(why) => {
                self.count(Count::Failed);
                return (self.in_trouble(&why, peer, now), turns);
            }
        };
        self.count(if matches!(outcome, Outcome::Refused) {
            Count::Refused
        } else {
            Count::Allowed
        });
        let mut state = self.state();
        if self.icecast.is_none() {
            state.answers.put(print, outcome.clone(), now, keep);
        }
        state.down_until = None;
        state.timeouts.clear();
        drop(state);
        (outcome, turns)
    }

    async fn ask_json(
        &self,
        q: &Question,
        peer: Peer,
        limit: Duration,
    ) -> Result<Verdict, Trouble> {
        let body = q.json(&self.mount, peer);
        let mut headers = "Content-Type: application/json\r\n".to_owned();
        if let Some(secret) = &self.secret {
            headers += &format!("Authorization: Bearer {secret}\r\n");
        }
        let answer = self.client.post(&headers, body.as_bytes(), MAX_ANSWER);
        match timeout(limit, answer).await {
            Ok(Ok((head, _))) if matches!(head.status, 502..=504) => {
                Err(Trouble::Unavailable(head.status))
            }
            Ok(Ok((head, body))) => read_answer(head.status, &body).map_err(Trouble::Answer),
            Ok(Err(e)) => Err(Trouble::Failure(e)),
            Err(_) => Err(Trouble::Failure(Failure::Timeout)),
        }
    }

    /// Takes note of an answer that could be read but not used here.
    pub(crate) fn unusable(&self, why: &str, peer: Peer) {
        self.in_trouble(&Trouble::Answer(why.to_owned()), peer, Instant::now());
    }

    fn in_trouble(&self, why: &Trouble, peer: Peer, now: Instant) -> Outcome {
        let mut state = self.state();
        // What one listener can bring about must not open the mount, least of all for everybody.
        let (outcome, down) = match why {
            Trouble::Failure(e) if e.is_unreachable() => (Outcome::Down, true),
            Trouble::Failure(Failure::Timeout) => {
                state.timeouts.insert(lockout::Key::of(peer));
                (Outcome::Down, state.timeouts.len() >= DOWN_AFTER)
            }
            Trouble::Unavailable(_) => (Outcome::Down, false),
            _ => (Outcome::Unclear, false),
        };
        if down {
            state.down_until = Some(now + DOWN_FOR);
            state.timeouts.clear();
        }
        state.unsaid += 1;
        if state.logged.is_none_or(|t| now - t >= LOG_EVERY) {
            state.logged = Some(now);
            let times = std::mem::take(&mut state.unsaid);
            drop(state);
            let listeners = if self.fails_open() && matches!(outcome, Outcome::Down) {
                "let in"
            } else {
                "told to try again"
            };
            tracing::warn!(
                mount = %self.mount, url = %self.settings.url, error = %why, times,
                "no answer about a listener from the callback; listeners are {listeners}"
            );
        }
        outcome
    }
}

/// The backends of all mounts.
#[derive(Default)]
pub(crate) struct Callbacks {
    backends: RwLock<HashMap<String, Arc<Backend>>>,
    authorities: OnceLock<Arc<Authorities>>,
    /// What backends are still to be told.
    pending: Arc<icecast::Pending>,
}

impl std::fmt::Debug for Callbacks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Callbacks(..)")
    }
}

impl Callbacks {
    /// What `https://` backends are checked against. Before the first [`Self::apply`].
    pub(crate) fn trust(&self, authorities: &Arc<Authorities>) {
        let _ = self.authorities.set(Arc::clone(authorities));
    }

    /// Takes over the settings in `cfg`, at the start and on a reload. A backend whose settings are the
    /// same keeps what it knows. `env` looks up secrets.
    pub(crate) fn apply(&self, cfg: &Config, env: &dyn Fn(&str) -> Option<String>) {
        let Some(authorities) = self.authorities.get() else {
            return;
        };
        let mut backends = self.write();
        let mut before = std::mem::take(&mut *backends);
        for m in &cfg.mounts {
            let Some(settings) = m.asks() else { continue };
            let secret = settings.secret_env.as_deref().and_then(env);
            // It becomes a header.
            let secret =
                secret.filter(|s| !s.is_empty() && s.bytes().all(|b| (b' '..=b'~').contains(&b)));
            let same = before
                .remove(&m.path)
                .filter(|b| *b.settings == *settings && b.secret == secret);
            let backend = same.or_else(|| {
                let new = Backend::new(
                    &m.path,
                    settings,
                    secret,
                    Arc::clone(authorities),
                    &self.pending,
                );
                new.map(Arc::new)
            });
            if let Some(backend) = backend {
                backends.insert(m.path.clone(), backend);
            }
        }
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, Arc<Backend>>> {
        self.backends
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the backends have been told who left, for `limit` at most.
    pub(crate) async fn settle(&self, limit: Duration) {
        if timeout(limit, self.pending.settled()).await.is_err() {
            tracing::warn!("stopping before the callbacks were told that all listeners left");
        }
    }

    pub(crate) fn of(&self, mount: &str) -> Option<Arc<Backend>> {
        let backends = self.backends.read();
        let backends = backends.unwrap_or_else(PoisonError::into_inner);
        backends.get(mount).cloned()
    }

    /// Each mount's, in the order of their paths.
    pub(crate) fn sorted(&self) -> Vec<(String, Arc<Backend>)> {
        let backends = self.backends.read();
        let backends = backends.unwrap_or_else(PoisonError::into_inner);
        let mut all: Vec<_> = backends
            .iter()
            .map(|(m, b)| (m.clone(), Arc::clone(b)))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(body: &str) -> Result<Verdict, String> {
        read_answer(200, body.as_bytes())
    }

    fn keep(body: &str) -> u64 {
        match read(body) {
            Ok(Verdict::Yes(_, keep)) => keep.as_secs(),
            other => panic!("{body}: {other:?}"),
        }
    }

    #[test]
    fn answers() {
        let all = r#"{"allow":true,"sub":"u1","mounts":["/a","/b/*"],"cache_seconds":5,"session_ttl":9,"max_streams":3,"tier":"gold","new":[1]}"#;
        let allowed = Allowed {
            sub: Some("u1".into()),
            mounts: vec!["/a".parse().unwrap(), "/b/*".parse().unwrap()],
            session_ttl: Some(Duration::from_secs(9)),
            max_streams: Some(3),
            tier: Some("gold".into()),
            removal: None,
        };
        assert_eq!(read(all), Ok(Verdict::Yes(allowed, Duration::from_secs(5))));
        assert_eq!(keep(r#"{"allow":true}"#), 30);
        assert_eq!(
            keep(r#"{"allow":true,"cache_seconds":null,"sub":null}"#),
            30
        );
        assert_eq!(
            keep(r#"{"allow":true,"cache_seconds":99999999999999}"#),
            3600
        );
        // A no is a no, whatever else is wrong.
        assert_eq!(read(r#"{"allow":false,"tier":1,"sub":1}"#), Ok(Verdict::No));
        let long = format!(r#"{{"allow":true,"sub":"{}"}}"#, "x".repeat(129));
        for bad in [
            "",
            "{}",
            "null",
            "[]",
            "true",
            r#"{"allow":1}"#,
            r#"{"allow":null}"#,
            r#"{"allow":true"#,
            r#"{"allow":true}x"#,
            r#"{"allow":false,"allow":true}"#,
            r#"{"allow":true,"sub":""}"#,
            r#"{"allow":true,"sub":"a\nb"}"#,
            &long,
            r#"{"allow":true,"mounts":"/a"}"#,
            r#"{"allow":true,"mounts":["a"]}"#,
            r#"{"allow":true,"cache_seconds":-1}"#,
            r#"{"allow":true,"cache_seconds":1.5}"#,
            r#"{"allow":true,"tier":7}"#,
            r#"{"allow":true,"tier":""}"#,
            r#"{"allow":true,"sub":"u1","max_streams":0}"#,
            r#"{"allow":true,"sub":"u1","max_streams":"2"}"#,
            r#"{"allow":true,"sub":"u1","max_streams":1001}"#,
            r#"{"allow":true,"max_streams":2}"#,
            r#"{"allow":true,"session_ttl":0}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
        assert!(read_answer(200, b"{\"allow\":true,\"new\":\"\xFF\"}").is_err());
        for status in [204, 301, 401, 403, 500] {
            assert!(read_answer(status, all.as_bytes()).is_err(), "{status}");
        }
    }

    #[test]
    fn the_memory_is_bounded_and_forgets() {
        let print = |n: usize| {
            let mut p = [0; 32];
            p[..8].copy_from_slice(&n.to_be_bytes());
            p
        };
        let (mut m, now) = (Memory::new(), Instant::now());
        let (second, hour) = (Duration::from_secs(1), Duration::from_secs(3600));
        m.put(print(0), 0, now, Duration::ZERO);
        assert_eq!(m.get(&print(0), now), None);
        // Put there again, it stays when its first place in the queue is over.
        m.put(print(1), 1, now, second);
        m.put(print(1), 2, now, hour);
        m.put(print(2), 2, now + second, hour);
        assert_eq!(m.get(&print(1), now + second), Some(2));
        for n in 3..3 * MEMORY {
            m.put(print(n), n, now, hour);
        }
        assert!(m.map.len() <= MEMORY && m.order.len() <= MEMORY);
        assert_eq!(m.get(&print(3), now), None, "the oldest goes first");
        assert_eq!(m.get(&print(3 * MEMORY - 1), now), Some(3 * MEMORY - 1));
        assert_eq!(m.get(&print(3 * MEMORY - 1), now + hour), None);
    }
}
