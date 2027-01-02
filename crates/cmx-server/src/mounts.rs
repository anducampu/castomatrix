//! Runtime state of each configured mount: its ring and its single source slot.
//!
//! The ring's only writer lives in the mount's source slot. A source takes it for the length
//! of its session and gives it back on disconnect, so "mount busy" and "one writer per ring"
//! are the same check, and the mount clock (`media_time`) keeps running across sources
//! (spec "Scaling out" → rule 1).
//!
//! With `takeover` a new source (see [`crate::turn`] for which) can ask the connected one to leave. The old session
//! gives the writer back with a "handover" flag set, so the mount does not go off air and
//! listeners stay connected while the new source starts.
//!
//! Fallback: each mount has a *chain*, itself then its `fallback`s in order. A listener plays
//! the first live mount of its chain. Every mount keeps a "chain changed" counter that is
//! bumped whenever a mount in its chain goes live, off air or changes stream header, so a
//! listener holds one watch receiver and wakes only for changes that can concern it.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use cmx_auth::listener::{Grant, Keys, Refused};
use cmx_core::config::{AuthMethod, Config, MountConfig, Takeover};
use cmx_core::ring::{self, RingHandle, RingLimits, RingStats, RingWriter};
use cmx_meta::json::{PatchV1, PostError};
use cmx_meta::{Metadata, Origin};
use tokio::sync::{Notify, watch};

use crate::admission::{User, Users};
use crate::conn::Peer;
use crate::logins::Secret;
use crate::turn::Holder;
use crate::webhooks::Webhooks;

/// Hard cap on ring memory: `buffer` × this many bytes per second (10 Mbit/s: above 24-bit
/// 192 kHz stereo FLAC, about 6 Mbit/s, and raw 24/192 PCM rates), so a source with bogus
/// timing can't pin unbounded memory while a hi-res mount still gets its whole buffer.
const MAX_RING_BYTES_PER_SEC: u64 = 1_250_000;

/// A mount's passwords, looked up by the names in its config.
#[derive(Debug, Default)]
struct Passwords {
    source: Option<Arc<Secret>>,
    metadata: Option<Arc<Secret>>,
    /// Who may listen, if the mount is private.
    users: Users,
    /// Whose tokens are good here, if the mount takes tokens.
    tokens: Option<Arc<Keys>>,
    /// With the tiers, which the answers of a backend can name too.
    keys: Arc<Keys>,
}

impl Passwords {
    fn load(
        m: &MountConfig,
        env: &dyn Fn(&str) -> Option<String>,
        keys: &Arc<Keys>,
        old: Option<&Self>,
    ) -> Self {
        Self {
            source: Secret::load(m.source_password_env.as_deref(), env).map(Arc::new),
            metadata: Secret::load(m.metadata_password_env.as_deref(), env).map(Arc::new),
            users: Users::load(m, env, old.map(|o| &o.users)),
            tokens: m.takes(AuthMethod::Token).then(|| Arc::clone(keys)),
            keys: Arc::clone(keys),
        }
    }
}

/// A mount whose chain contains another: its change counter and the rings its listeners may
/// be reading.
#[derive(Debug, Clone)]
struct Dependent {
    counter: Arc<watch::Sender<u64>>,
    rings: Vec<cmx_core::ring::RingHandle>,
}

impl Dependent {
    /// Bumps the counter, then wakes the readers of every ring so they check it. In this
    /// order: a reader that checked before the bump marked its ring seen first, so the nudge
    /// still wakes it (`RingReader::next_batch_or`).
    fn signal(&self) {
        self.counter.send_modify(|n| *n = n.wrapping_add(1));
        for ring in &self.rings {
            ring.nudge();
        }
    }
}

/// One mount at runtime.
#[derive(Debug)]
pub(crate) struct MountRuntime {
    /// The mount's path (never changes).
    pub(crate) path: Arc<str>,
    /// Its settings; replaced on reload. Read them with [`MountRuntime::config`].
    config: RwLock<Arc<MountConfig>>,
    ring: RingHandle,
    /// The source slot: the ring writer while no source holds it, plus takeover state.
    source: Mutex<SourceState>,
    /// Woken when a source gives the writer back (a waiting takeover picks it up).
    released: Notify,
    /// Woken when a takeover is over, one way or the other: a higher source may wait for that.
    settled: Notify,
    /// The same for a relay waiting for its turn, which must not use up a takeover's wake-up.
    vacant: Notify,
    /// The source password (`None`: the mount accepts no sources, the secure default) and the
    /// metadata password (`metadata_password_env`: may update metadata, can't publish audio).
    /// Re-read on reload.
    passwords: RwLock<Passwords>,
    /// What listeners get while the mount is live (a source connected and its codec known);
    /// `None` otherwise. Listeners watch it to notice the source leaving.
    live: watch::Sender<Option<Arc<LiveInfo>>>,
    /// Bumped when the live state of any mount in this mount's chain changes.
    chain_changed: Arc<watch::Sender<u64>>,
    /// Listeners left the Ogg chain whose audio starts here (in the ring) while it went on: see
    /// [`Self::left_chain`].
    left_chain: AtomicU64,
    /// The `chain_changed` counters of every mount whose chain contains this one (itself
    /// included), each with the rings of that mount's chain: the counter is bumped whenever
    /// this mount's live state changes, then the rings are nudged, so the listeners reading
    /// them look (they don't wait on the counter, see [`Self::chain_changed`]).
    /// Recomputed when fallback chains change (reload).
    dependents: RwLock<Vec<Dependent>>,
    /// Set when a reload removes the mount: its source, listeners and SSE clients end.
    removed: watch::Sender<bool>,
    /// Listeners currently connected to this mount.
    listeners: AtomicUsize,
    /// Woken by the first listener, for a relay that runs on demand.
    wanted: Notify,
    /// Most listeners at once during the current source session.
    listener_peak: AtomicUsize,
    /// Metadata push-channel (SSE) clients of this mount, limited like listeners.
    push_clients: AtomicUsize,
    /// Of both, those with a listen key.
    keyed: Arc<crate::keyed::Clients>,
    /// Of both, those whom the backend let in.
    asked: Arc<crate::callback::Clients>,
    /// Of the listeners, those without a login ([`crate::preview`]).
    previews: Arc<AtomicUsize>,
    /// Counters for `/metrics`.
    metrics: crate::metrics::MountMetrics,
    /// Current metadata; `None` until the first update. Sent only under `meta_log`'s lock.
    meta: watch::Sender<Option<Arc<MetaState>>>,
    /// Sequence numbers and the recent history (spec "Metadata" → History).
    meta_log: Mutex<MetaLog>,
    /// Rate limiting of metadata updates (`metadata_rate_limit`).
    meta_rate: Mutex<RateState>,
    /// The pending `delay_ms` update of the metadata API, if any (a newer one replaces it).
    meta_delayed: Mutex<Delayed>,
    /// Titles accepted from the API or `updinfo`, held or applied (see [`MountRuntime::explicit_updates`]).
    explicit: AtomicU64,
    /// Who is told of titles, and of going on and off air.
    webhooks: Arc<Webhooks>,
}

/// Who holds the mount's ring writer.
#[derive(Debug)]
struct SourceState {
    /// `Some` while no source is connected.
    writer: Option<RingWriter>,
    /// Asks the connected source's session to end (a takeover); `None` while free.
    kick: Option<Arc<Notify>>,
    /// A takeover is in progress, by this source: the leaving one must not take the mount off
    /// air, and other new ones are refused until it completes, or wait if they are higher.
    taking: Option<Holder>,
    /// Who is connected (or was).
    holder: Holder,
    /// Where it connected from.
    from: Option<Peer>,
    /// When something last arrived from it.
    heard: tokio::time::Instant,
    /// The mount has a relay ([`RelayClaim`]). It takes over when an encoder leaves, so the mount
    /// stays on air then.
    has_relay: bool,
    /// [`MountRuntime::explicit_updates`] when the takeover began: later titles are the new
    /// source's, and outlive the leaving session.
    titles_from: Option<u64>,
    /// When the current (or last) source session started.
    started: Option<SystemTime>,
    /// The connected source was told to leave for good: [`Kicked::TokenRevoked`] or
    /// [`Kicked::ByOperator`].
    told: Option<Kicked>,
}

/// Events kept per mount (spec "Metadata" → History: the last 50).
pub(crate) const HISTORY_LEN: usize = 50;

/// The mount's metadata numbering and its last [`HISTORY_LEN`] events, oldest first. It
/// outlives source sessions: `seq` keeps counting per mount, so a reconnecting push-channel
/// client can catch up across a source reconnect.
#[derive(Debug)]
struct MetaLog {
    /// Last `seq` handed out (spec: `seq` assigned by the mount).
    seq: u64,
    history: VecDeque<Arc<MetaState>>,
}

/// What a client that last saw some `seq` missed, and a receiver for what comes next.
/// Taken under one lock, so the replay and the live updates neither overlap nor leave a gap:
/// the receiver has already seen the newest event in `missed`.
#[derive(Debug)]
pub(crate) struct Replay {
    /// Events after the client's `seq`, oldest first.
    pub(crate) missed: Vec<Arc<MetaState>>,
    /// `false` if some events the client missed are no longer kept (it fell more than
    /// [`HISTORY_LEN`] behind, or its `seq` is from before a restart).
    pub(crate) complete: bool,
    pub(crate) updates: watch::Receiver<Option<Arc<MetaState>>>,
}

/// Rate-limit state: when the last update was applied, and the newest held-back update.
#[derive(Debug, Default)]
struct RateState {
    // tokio's clock: the same as std in production, and it follows a paused test clock.
    last_applied: Option<tokio::time::Instant>,
    /// When the last one from the API or `updinfo` was applied: titles from inside the stream
    /// don't hold those up.
    last_explicit: Option<tokio::time::Instant>,
    /// The held update and its number (see `current_no`).
    pending: Option<(Metadata, u64)>,
    timer_running: bool,
    /// The current title's number: the count of explicit titles when it was accepted, 0 for
    /// one from the stream or the server.
    current_no: u64,
}

/// A change to the current title through the API.
#[derive(Debug)]
pub(crate) enum Edit {
    Patch(PatchV1),
    Clear,
}

/// What came of an [`Edit`].
#[derive(Debug)]
pub(crate) struct Edited {
    /// Of the current title, whether it is new or not.
    pub(crate) seq: u64,
    pub(crate) media_time: Duration,
    /// False: there was nothing to change.
    pub(crate) changed: bool,
}

/// Why an [`Edit`] did nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotEdited {
    NoSource,
    /// The client meant another title.
    Changed,
    Invalid(PostError),
    /// `metadata_rate_limit`: try again after this.
    TooSoon(Duration),
}

/// The pending `delay_ms` update.
#[derive(Debug, Default)]
struct Delayed {
    /// Tells a task whose time has come whether it is still the pending one.
    generation: u64,
    task: Option<tokio::task::AbortHandle>,
}

impl Delayed {
    fn cancel(&mut self) {
        self.generation += 1;
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// What happened to a metadata update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataUpdate {
    /// Applied now, with this `seq`.
    Applied(u64),
    /// Arrived within `metadata_rate_limit` of the previous one: held, and applied when the
    /// interval ends unless a newer update replaces it first (the newest always wins).
    Deferred,
}

/// What a live mount is sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveInfo {
    /// `Content-Type` for listeners.
    pub(crate) content_type: String,
    /// Codec header that every new listener must receive before audio (Ogg header pages,
    /// native FLAC `fLaC` + metadata); `None` for MP3 and AAC.
    pub(crate) header: Option<StreamHeader>,
    /// ICY metadata blocks can be interleaved (MP3 and AAC only; never Ogg or FLAC,
    /// observed Icecast 2.4.4).
    pub(crate) icy: bool,
    /// What the source announced about itself (`ice-*` headers).
    pub(crate) source: SourceInfo,
    /// Codec inside an Ogg stream (`Opus`, `Vorbis`, `FLAC`), shown as `subtype` in status
    /// JSON (observed, Icecast 2.4.4); `None` for other formats.
    pub(crate) subtype: Option<&'static str>,
    /// Sequence number of this source's first chunk. The ring outlives sources, so a burst
    /// must not reach back before it: that is another source's audio, maybe another codec's.
    pub(crate) first_seq: u64,
}

impl LiveInfo {
    /// Where a listener joining this stream may start at the earliest: the source's first
    /// chunk, and after the current codec header, which is sent separately.
    pub(crate) fn earliest(&self) -> u64 {
        self.header
            .as_ref()
            .map_or(self.first_seq, |h| h.audio_start.max(self.first_seq))
    }
}

/// What a source announced in its `ice-*` request headers, cleaned (spec "Ingest").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SourceInfo {
    pub(crate) name: Option<String>,
    pub(crate) genre: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) url: Option<String>,
    pub(crate) public: bool,
    /// kbit/s, from `ice-bitrate`/`ice-audio-info`, or the MP3 frame headers.
    pub(crate) bitrate: Option<u32>,
    /// The program (`User-Agent`).
    pub(crate) agent: Option<String>,
}

/// How a mount describes itself to listeners (`icy-*` headers) and in status JSON: the mount
/// config overrides what the source announced, and the station name is the last resort for
/// the name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Announced<'a> {
    pub(crate) name: &'a str,
    pub(crate) genre: Option<&'a str>,
    pub(crate) description: Option<&'a str>,
    pub(crate) url: Option<&'a str>,
}

impl<'a> Announced<'a> {
    pub(crate) fn new(
        settings: &'a cmx_core::config::MountSettings,
        source: &'a SourceInfo,
        station: &'a str,
    ) -> Self {
        Self {
            name: settings
                .icy_name
                .as_deref()
                .or(source.name.as_deref())
                .unwrap_or(station),
            genre: settings.icy_genre.as_deref().or(source.genre.as_deref()),
            description: settings
                .icy_description
                .as_deref()
                .or(source.description.as_deref()),
            url: settings.icy_url.as_deref().or(source.url.as_deref()),
        }
    }
}

/// The mount's current metadata, with its ICY block encoded once for every listener.
#[derive(Debug)]
pub(crate) struct MetaState {
    pub(crate) seq: u64,
    /// The event in SSE framing, encoded once for every client (see [`MetaState::sse_frame`]).
    sse: std::sync::OnceLock<Bytes>,
    pub(crate) metadata: Metadata,
    /// [`Metadata::names`] of the title that this one is a changed version of ([`Edit::Patch`]).
    pub(crate) edited: Option<(String, Option<String>)>,
    pub(crate) icy_block: Bytes,
    /// When the mount accepted the change (format v1 `at`).
    pub(crate) at: SystemTime,
    /// The mount clock then: the stream position the change applies to (format v1
    /// `media_time_ms`, spec "Timing").
    pub(crate) media_time: Duration,
}

impl MetaState {
    /// The event in SSE framing. `mount` is the path of the mount it belongs to.
    pub(crate) fn sse_frame(&self, mount: &str) -> &Bytes {
        self.sse.get_or_init(|| {
            let json = self.event_v1(mount, &self.at_rfc3339()).to_json();
            Bytes::from(format!("id: {}\ndata: {json}\n\n", self.seq))
        })
    }

    /// The event in metadata format v1 for `mount`.
    pub(crate) fn event_v1<'a>(
        &'a self,
        mount: &'a str,
        at: &'a str,
    ) -> cmx_meta::json::EventV1<'a> {
        let ms = u64::try_from(self.media_time.as_millis()).unwrap_or(u64::MAX);
        cmx_meta::json::EventV1::new(mount, &self.metadata, at, Some(ms))
    }

    /// `at` as format v1 writes it.
    pub(crate) fn at_rfc3339(&self) -> String {
        crate::response::rfc3339_date(self.at)
    }
}

/// The current chain's codec header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StreamHeader {
    /// Bytes to send first.
    pub(crate) bytes: bytes::Bytes,
    /// Sequence number of the chain's first audio chunk. The header itself sits in the ring
    /// as the chunk just before it (`audio_start - 1`), for listeners already connected.
    pub(crate) audio_start: u64,
}

/// A source's hold on a mount's ring writer. Dropping it gives the writer back.
pub(crate) struct SourceSlot {
    mount: Arc<MountRuntime>,
    writer: Option<RingWriter>,
    kick: Arc<Notify>,
    explicit_before: u64,
    by_relay: bool,
    /// Whom it replaced, for the log.
    replaced: Option<Holder>,
}

/// A connected source, for the API.
pub(crate) struct OnAir {
    pub(crate) holder: Holder,
    pub(crate) from: Option<Peer>,
    pub(crate) since: Option<SystemTime>,
}

/// Why a source did not get the mount.
#[derive(Debug)]
pub(crate) enum Busy {
    /// This one stays: it is on air, or about to be.
    Stays(Holder),
    /// The one that should have left didn't in time.
    Stuck,
    /// A reload removed the mount.
    Removed,
}

/// Why a source's session must end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kicked {
    /// A new source takes the mount over.
    TakenOver,
    /// A reload removed the mount.
    MountRemoved,
    /// The access token it logged in with was revoked.
    TokenRevoked,
    /// Through the API.
    ByOperator,
}

/// What [`MountRuntime::end_source`] found.
#[derive(Debug)]
pub(crate) enum EndSource {
    Ended(Holder),
    /// Nobody is on air.
    None,
    /// It is the mount's relay, which would connect again.
    Relay,
}

/// Says that the mount has a relay, for as long as it exists.
pub(crate) struct RelayClaim<'a>(&'a MountRuntime);

impl Drop for RelayClaim<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock_source();
        state.has_relay = false;
        // Left on air by an encoder, for a relay that will not come.
        if state.writer.is_some() && state.taking.is_none() && self.0.live_info().is_some() {
            self.0.publish_live(None);
        }
    }
}

impl SourceSlot {
    /// [`MountRuntime::explicit_updates`] when this session began. For a takeover: when the
    /// takeover began, so a title sent while the old source was leaving counts as this one's.
    pub(crate) fn explicit_before(&self) -> u64 {
        self.explicit_before
    }

    /// True if listeners left the chain whose audio starts at `audio_start` while it went on.
    pub(crate) fn chain_was_left(&self, audio_start: u64) -> bool {
        self.mount.left_chain.load(Ordering::Relaxed) == audio_start
    }

    /// The ring writer, for the duration of the source session.
    pub(crate) fn writer(&self) -> Option<&RingWriter> {
        self.writer.as_ref()
    }

    /// Marks the mount live once the source's codec is known (before its first chunk, so a
    /// listener that sees "live" can always wait for audio).
    pub(crate) fn set_live(&self, info: LiveInfo) {
        self.mount.publish_live(Some(Arc::new(info)));
    }

    /// Whom this source replaced.
    pub(crate) fn replaced(&self) -> Option<&Holder> {
        self.replaced.as_ref()
    }

    /// Notes where the source connected from.
    pub(crate) fn set_from(&self, peer: Peer) {
        self.mount.lock_source().from = Some(peer);
    }

    /// Counts what the source sent.
    pub(crate) fn received(&self, bytes: u64) {
        let count = &self.mount.metrics.ingress_bytes;
        count.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Notes that something arrived from the source.
    pub(crate) fn heard(&self) {
        self.mount.lock_source().heard = tokio::time::Instant::now();
    }

    /// Resolves when the session must end, with the reason. Cancel-safe, and a kick that arrives while
    /// nobody waits is kept. A kept kick from a takeover that has since given up (it waited too
    /// long) is ignored: the session goes on.
    pub(crate) async fn kicked(&self) -> Kicked {
        loop {
            self.kick.notified().await;
            if self.mount.is_removed() {
                return Kicked::MountRemoved;
            }
            let state = self.mount.lock_source();
            if let Some(why) = state.told {
                return why;
            }
            if state.taking.is_some() {
                return Kicked::TakenOver;
            }
        }
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut state = self.mount.lock_source();
        if let Some(w) = self.writer.take() {
            state.writer = Some(w);
        }
        state.kick = None;
        state.holder = Holder::Password;
        // During a takeover the mount stays live: listeners keep their connections and wait
        // for the new source's audio. Under the lock, so a new source can't go live first.
        // So do they when an encoder leaves the mount to its relay.
        let to_relay = state.has_relay && !self.by_relay;
        if state.taking.is_none() && !to_relay {
            self.mount.publish_live(None);
        }
        // A title scheduled for this source's programme is not the next one's.
        self.mount.cancel_delayed();
        // Still under the lock: once it is free, a new source may set its own first title.
        let keep_after = state.titles_from.filter(|_| state.taking.is_some());
        self.mount.clear_metadata(keep_after);
        drop(state);
        self.mount.released.notify_one();
        self.mount.vacant.notify_waiters();
    }
}

/// A listener's place on a mount and in the global count. Dropping it frees both.
pub(crate) struct ListenerSlot {
    mount: Arc<MountRuntime>,
    global: Arc<AtomicUsize>,
}

impl ListenerSlot {
    /// Gives this place up for one on `to`. False if that is full. The global count stays.
    pub(crate) fn go_to(&mut self, to: &Arc<MountRuntime>) -> bool {
        if !take(&to.listeners, to.config().settings.max_listeners) {
            return false;
        }
        let now = to.listeners.load(Ordering::Acquire);
        to.listener_peak.fetch_max(now, Ordering::AcqRel);
        to.wanted.notify_one();
        self.mount.listeners.fetch_sub(1, Ordering::AcqRel);
        self.mount = Arc::clone(to);
        true
    }

    /// Back to the mount it came from, full or not.
    pub(crate) fn go_back(&mut self, to: &Arc<MountRuntime>) {
        to.listeners.fetch_add(1, Ordering::AcqRel);
        self.mount.listeners.fetch_sub(1, Ordering::AcqRel);
        self.mount = Arc::clone(to);
    }
}

impl Drop for ListenerSlot {
    fn drop(&mut self) {
        self.mount.listeners.fetch_sub(1, Ordering::AcqRel);
        self.global.fetch_sub(1, Ordering::AcqRel);
    }
}

/// An admitted push-channel client; releases its place in both limits when dropped.
#[derive(Debug)]
pub(crate) struct PushSlot {
    mount: Arc<MountRuntime>,
    global: Arc<AtomicUsize>,
}

impl Drop for PushSlot {
    fn drop(&mut self) {
        self.mount.push_clients.fetch_sub(1, Ordering::AcqRel);
        self.global.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Takes a place in `counter` if it is below `max`.
pub(crate) fn take(counter: &AtomicUsize, max: usize) -> bool {
    if counter.fetch_add(1, Ordering::AcqRel) >= max {
        counter.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    true
}

/// Ring limits for a mount: its `buffer`, and a byte cap of `buffer` (at least 1 s, rounded
/// up to the millisecond) × 10 Mbit/s.
fn ring_limits(m: &MountConfig) -> RingLimits {
    let buffer = m.settings.buffer.as_std();
    let ms = u64::try_from(buffer.as_nanos().div_ceil(1_000_000))
        .unwrap_or(u64::MAX)
        .max(1000);
    let cap = ms.saturating_mul(MAX_RING_BYTES_PER_SEC) / 1000;
    RingLimits {
        buffer,
        max_bytes: usize::try_from(cap).unwrap_or(usize::MAX),
    }
}

impl MountRuntime {
    /// A new, empty mount (startup, or added by a reload).
    fn new(
        m: &MountConfig,
        env: &dyn Fn(&str) -> Option<String>,
        keys: &Arc<Keys>,
        first_seq: u64,
        webhooks: &Arc<Webhooks>,
    ) -> Self {
        let (writer, ring) = ring::channel(ring_limits(m));
        Self {
            path: m.path.as_str().into(),
            config: RwLock::new(Arc::new(m.clone())),
            ring,
            source: Mutex::new(SourceState {
                writer: Some(writer),
                kick: None,
                taking: None,
                holder: Holder::Password,
                from: None,
                heard: tokio::time::Instant::now(),
                has_relay: false,
                titles_from: None,
                started: None,
                told: None,
            }),
            released: Notify::new(),
            settled: Notify::new(),
            vacant: Notify::new(),
            passwords: RwLock::new(Passwords::load(m, env, keys, None)),
            live: watch::Sender::new(None),
            chain_changed: Arc::new(watch::Sender::new(0)),
            left_chain: AtomicU64::new(0),
            dependents: RwLock::new(Vec::new()),
            removed: watch::Sender::new(false),
            listeners: AtomicUsize::new(0),
            wanted: Notify::new(),
            listener_peak: AtomicUsize::new(0),
            push_clients: AtomicUsize::new(0),
            keyed: Arc::default(),
            asked: Arc::default(),
            previews: Arc::default(),
            metrics: crate::metrics::MountMetrics::default(),
            meta: watch::Sender::new(None),
            meta_log: Mutex::new(MetaLog {
                seq: first_seq,
                history: VecDeque::new(),
            }),
            meta_rate: Mutex::new(RateState::default()),
            meta_delayed: Mutex::default(),
            explicit: AtomicU64::new(0),
            webhooks: Arc::clone(webhooks),
        }
    }

    /// Ends the mount (removed by a reload): its source is asked to leave (no takeover, so it
    /// goes off air), and listeners and SSE clients, which watch `removed`, close.
    fn retire(&self) {
        self.removed.send_replace(true);
        {
            let state = self.lock_source();
            if let Some(kick) = &state.kick {
                kick.notify_one();
            }
        }
        // The reload nudges every ring its listeners may be reading after this.
        self.chain_changed.send_modify(|n| *n = n.wrapping_add(1));
        tracing::info!(mount = %self.path, listeners = self.listeners(), "mount removed");
    }

    /// The connected source.
    pub(crate) fn on_air(&self) -> Option<OnAir> {
        let state = self.lock_source();
        state.writer.is_none().then(|| OnAir {
            holder: state.holder.clone(),
            from: state.from,
            since: state.started,
        })
    }

    /// True if the connected source logged in with this access token.
    pub(crate) fn source_used(&self, token: &str) -> bool {
        self.lock_source().holder.token() == Some(token)
    }

    /// Asks the connected source to leave if it logged in with this token, which was revoked.
    /// True if it did.
    pub(crate) fn end_source_of(&self, token: &str) -> bool {
        let mut state = self.lock_source();
        if state.holder.token() != Some(token) {
            return false;
        }
        state.told = Some(Kicked::TokenRevoked);
        if let Some(kick) = &state.kick {
            kick.notify_one();
        }
        true
    }

    /// Asks the connected source to leave, whoever it is.
    pub(crate) fn end_source(&self) -> EndSource {
        let mut state = self.lock_source();
        if state.writer.is_some() {
            return EndSource::None;
        }
        if matches!(state.holder, Holder::Relay) {
            return EndSource::Relay;
        }
        state.told.get_or_insert(Kicked::ByOperator);
        if let Some(kick) = &state.kick {
            kick.notify_one();
        }
        EndSource::Ended(state.holder.clone())
    }

    /// True once a reload removed the mount.
    pub(crate) fn is_removed(&self) -> bool {
        *self.removed.borrow()
    }

    /// Watches for the mount's removal.
    pub(crate) fn removed(&self) -> watch::Receiver<bool> {
        self.removed.subscribe()
    }

    /// The source password; `None`: no sources accepted.
    pub(crate) fn source_password(&self) -> Option<Arc<Secret>> {
        self.passwords
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .source
            .clone()
    }

    /// The metadata-only password, if configured.
    pub(crate) fn metadata_password(&self) -> Option<Arc<Secret>> {
        self.passwords
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .metadata
            .clone()
    }

    /// The user of this name who may listen, if the mount is private.
    pub(crate) fn user(&self, name: &str) -> Option<Arc<User>> {
        let passwords = self.passwords.read();
        let passwords = passwords.unwrap_or_else(PoisonError::into_inner);
        passwords.users.get(name)
    }

    /// What a token that a client sent for this mount gives.
    pub(crate) fn grant(
        &self,
        token: &[u8],
        client: Option<IpAddr>,
        now: u64,
    ) -> Result<Grant, Refused> {
        let passwords = self.passwords.read();
        let keys = passwords
            .unwrap_or_else(PoisonError::into_inner)
            .tokens
            .clone();
        // None: a reload since the mount's settings were read.
        keys.ok_or(Refused::Mount)?
            .admit(token, &self.path, client, now)
    }

    /// Who is here with a listen key.
    pub(crate) fn keyed(&self) -> &Arc<crate::keyed::Clients> {
        &self.keyed
    }

    /// How many are here whom the backend let in.
    pub(crate) fn asked(&self) -> &Arc<crate::callback::Clients> {
        &self.asked
    }

    /// How many listen without a login.
    pub(crate) fn previews(&self) -> &Arc<AtomicUsize> {
        &self.previews
    }

    /// Listeners and metadata clients who came with a token.
    pub(crate) fn clients_with_tokens(&self) -> usize {
        let config = self.config();
        let named: usize = config.users().map(|(name, _)| self.clients_of(name)).sum();
        (self.listeners() + self.push_clients()).saturating_sub(
            named + self.keyed.all() + self.asked.all() + self.previews.load(Ordering::Acquire),
        )
    }

    /// Listeners and metadata clients logged in as `name`.
    pub(crate) fn clients_of(&self, name: &str) -> usize {
        let passwords = self.passwords.read();
        let passwords = passwords.unwrap_or_else(PoisonError::into_inner);
        passwords.users.clients(name)
    }

    /// Whether a client that logged in as `user` may have what this mount sends, here or after a
    /// reload: the user it is here. `Some(None)`: nobody has to log in.
    pub(crate) fn admits(&self, user: Option<&Arc<User>>) -> Option<Option<Arc<User>>> {
        // Counted here from now on, if it comes from another mount.
        let moved = |user: &User| match user {
            User::Key(key) => key.on(&self.keyed).map(|k| Arc::new(User::Key(k))),
            User::Asked(c) => c.on(&self.asked).map(|c| Arc::new(User::Asked(c))),
            User::Named(_) | User::Token(_) | User::Preview(_) => None,
        };
        if !self.config().is_private() {
            // They have all of it now.
            if user.is_some_and(|u| u.preview().is_some()) {
                return Some(None);
            }
            let counted_here = user.and_then(|u| moved(u));
            return Some(counted_here.or_else(|| user.cloned()));
        }
        let passwords = self.passwords.read();
        let passwords = passwords.unwrap_or_else(PoisonError::into_inner);
        let user = user?;
        match &**user {
            User::Named(named) => passwords.users.same(named).map(Some),
            User::Token(grant) => passwords
                .tokens
                .as_ref()
                .filter(|keys| keys.still_opens(grant, &self.path, cmx_auth::unix_now()))
                .map(|_| Some(Arc::clone(user))),
            User::Key(key) => key
                .may_hear(&self.path, &self.config())
                .then(|| Some(moved(user).unwrap_or_else(|| Arc::clone(user)))),
            User::Preview(_) => self.config().preview().map(|_| Some(Arc::clone(user))),
            User::Asked(consent) => consent
                .may_hear(&self.path, &self.config(), &passwords.keys)
                .then(|| Some(moved(user).unwrap_or_else(|| Arc::clone(user)))),
        }
    }

    /// Applies reloaded settings (the whole `MountConfig`) and re-reads the passwords. The
    /// ring's buffer and the fallback chains follow in [`Mounts::apply`], which calls this.
    pub(crate) fn reconfigure(
        &self,
        cfg: &MountConfig,
        env: &dyn Fn(&str) -> Option<String>,
        keys: &Arc<Keys>,
    ) {
        let mut passwords = self
            .passwords
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *passwords = Passwords::load(cfg, env, keys, Some(&passwords));
        drop(passwords);
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(cfg.clone());
    }

    /// A snapshot of the mount's settings (cheap: an `Arc`).
    pub(crate) fn config(&self) -> Arc<MountConfig> {
        Arc::clone(&self.config.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Admits a push-channel client if neither this mount's `max_listeners` (counted apart
    /// from audio listeners) nor the global `limits.max_listeners` (shared with them) is
    /// reached (spec "Safety and limits"). `None`: full (answer `503`).
    pub(crate) fn admit_push(
        self: &Arc<Self>,
        global: &Arc<AtomicUsize>,
        global_max: usize,
    ) -> Option<PushSlot> {
        if !take(&self.push_clients, self.config().settings.max_listeners) {
            return None;
        }
        if !take(global, global_max) {
            self.push_clients.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(PushSlot {
            mount: Arc::clone(self),
            global: Arc::clone(global),
        })
    }

    fn lock_source(&self) -> std::sync::MutexGuard<'_, SourceState> {
        // Plain fields set in one step each; a panic elsewhere can't leave them inconsistent.
        self.source.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the writer out of `state` as a slot (the caller checked it is there).
    fn slot_from(self: &Arc<Self>, state: &mut SourceState, holder: Holder) -> Option<SourceSlot> {
        // Under the source lock, which `retire` takes after setting `removed`: either this sees
        // the removal, or `retire` sees this slot's kick and ends it. A removed mount never
        // gets a source.
        if self.is_removed() {
            return None;
        }
        let writer = state.writer.take()?;
        let kick = Arc::new(Notify::new());
        state.kick = Some(Arc::clone(&kick));
        let by_relay = matches!(holder, Holder::Relay);
        state.holder = holder;
        state.from = None;
        state.heard = tokio::time::Instant::now();
        state.told = None;
        state.taking = None;
        self.settled.notify_waiters();
        let explicit_before = state
            .titles_from
            .take()
            .unwrap_or_else(|| self.explicit_updates());
        // A new session: its own start time and listener peak (a takeover starts one too).
        state.started = Some(SystemTime::now());
        self.listener_peak
            .store(self.listeners.load(Ordering::Acquire), Ordering::Release);
        Some(SourceSlot {
            mount: Arc::clone(self),
            writer: Some(writer),
            kick,
            explicit_before,
            by_relay,
            replaced: None,
        })
    }

    /// Takes the source slot, or `None` if a source is connected or a takeover is under way.
    #[cfg(test)]
    pub(crate) fn take_source_slot(self: &Arc<Self>) -> Option<SourceSlot> {
        self.take_free_slot(Holder::Password)
    }

    /// The same for the mount's relay.
    pub(crate) fn take_relay_slot(self: &Arc<Self>) -> Option<SourceSlot> {
        self.take_free_slot(Holder::Relay)
    }

    fn take_free_slot(self: &Arc<Self>, holder: Holder) -> Option<SourceSlot> {
        let mut state = self.lock_source();
        if state.taking.is_some() {
            return None;
        }
        self.slot_from(&mut state, holder)
    }

    /// Notes that the mount has a relay.
    pub(crate) fn claim_for_relay(&self) -> RelayClaim<'_> {
        self.lock_source().has_relay = true;
        RelayClaim(self)
    }

    /// Waits until no encoder has the mount. If one left it on air, the relay has it from then on.
    pub(crate) async fn relay_turn(self: &Arc<Self>) -> Option<SourceSlot> {
        loop {
            // Registered before the check, so a release in between is not missed.
            let vacant = self.vacant.notified();
            tokio::pin!(vacant);
            vacant.as_mut().enable();
            {
                let mut state = self.lock_source();
                if state.writer.is_some() && state.taking.is_none() {
                    return match self.live_info() {
                        Some(_) => self.slot_from(&mut state, Holder::Relay),
                        None => None,
                    };
                }
            }
            vacant.await;
        }
    }

    /// Takes the source slot for `new`, replacing the connected source if there is one and `setting`
    /// allows it ([`Holder::may_replace`]): that source's session is told to end, and the slot
    /// passes over without the mount going off air. If another takeover is under way, a source that
    /// is higher waits for its end and is then compared with whoever has the mount. All of it
    /// within `wait`.
    pub(crate) async fn take_over(
        self: &Arc<Self>,
        wait: Duration,
        new: Holder,
        setting: Takeover,
    ) -> Result<SourceSlot, Busy> {
        let deadline = tokio::time::Instant::now() + wait;
        let replaced = loop {
            // Registered before the check, so an end in between is not missed.
            let settled = self.settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            {
                let mut state = self.lock_source();
                if let Some(taking) = &state.taking {
                    if setting == Takeover::Never || !new.outranks(taking) {
                        return Err(Busy::Stays(taking.clone()));
                    }
                } else if state.writer.is_some() {
                    return self.slot_from(&mut state, new).ok_or(Busy::Removed);
                } else if new.may_replace(&state.holder, state.heard.elapsed(), setting) {
                    state.taking = Some(new.clone());
                    state.titles_from = Some(self.explicit_updates());
                    if let Some(kick) = &state.kick {
                        kick.notify_one();
                    }
                    break state.holder.clone();
                } else {
                    return Err(Busy::Stays(state.holder.clone()));
                }
            }
            if tokio::time::timeout_at(deadline, settled).await.is_err() {
                return Err(Busy::Stuck);
            }
        };
        loop {
            // Registered before the check, so a release in between is not missed.
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            let in_time = {
                let mut state = self.lock_source();
                if state.writer.is_some() {
                    let mut slot = self.slot_from(&mut state, new).ok_or(Busy::Removed)?;
                    slot.replaced = Some(replaced);
                    return Ok(slot);
                }
                let in_time = tokio::time::Instant::now() < deadline;
                if !in_time {
                    // The old source keeps the mount; when it does leave, it goes off air.
                    state.taking = None;
                    state.titles_from = None;
                    self.settled.notify_waiters();
                }
                in_time
            };
            if !in_time {
                return Err(Busy::Stuck);
            }
            let _ = tokio::time::timeout_at(deadline, released).await;
        }
    }

    /// Handle for creating listener readers.
    pub(crate) fn ring(&self) -> &RingHandle {
        &self.ring
    }

    /// True while a source holds the mount (live or still starting).
    pub(crate) fn is_source_connected(&self) -> bool {
        self.lock_source().writer.is_none()
    }

    /// Sets what the mount is sending and tells every listener whose chain contains it.
    fn publish_live(&self, info: Option<Arc<LiveInfo>>) {
        let before = self.live.send_replace(info.clone());
        self.webhooks
            .live(&self.path, before.as_ref(), info.as_ref());
        let dependents = self
            .dependents
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for d in &dependents {
            d.signal();
        }
    }

    /// Makes the mount's own listeners and metadata clients check whether they may still be here.
    pub(crate) fn look_again(&self) {
        let dependents = self.dependents.read();
        let dependents = dependents.unwrap_or_else(PoisonError::into_inner);
        let own = dependents
            .iter()
            .find(|d| Arc::ptr_eq(&d.counter, &self.chain_changed));
        if let Some(own) = own {
            own.signal();
        }
    }

    /// What the mount is sending now; `None` while not live.
    pub(crate) fn live_info(&self) -> Option<Arc<LiveInfo>> {
        self.live.borrow().clone()
    }

    /// A listener moves away from this mount, which stays on air. It may come back, and must not
    /// find the serial it had (Firefox stops for good): the source's session starts a new chain,
    /// once for all who left. `audio_start`: of the chain it heard.
    pub(crate) fn left_chain(&self, audio_start: u64) {
        self.left_chain.fetch_max(audio_start, Ordering::Relaxed);
    }

    /// Watches changes anywhere in this mount's fallback chain. Listeners don't await it:
    /// they check it whenever their ring wakes them, and a change nudges every ring of the
    /// chain (one wait per listener and chunk instead of two, `BENCHMARKS.md` 2026-11-23).
    pub(crate) fn chain_changed(&self) -> watch::Receiver<u64> {
        self.chain_changed.subscribe()
    }

    /// True while a source is connected and its codec is known.
    #[cfg(test)]
    pub(crate) fn is_live(&self) -> bool {
        self.live.borrow().is_some()
    }

    /// Watches the mount's current metadata.
    pub(crate) fn metadata_updates(&self) -> watch::Receiver<Option<Arc<MetaState>>> {
        self.meta.subscribe()
    }

    /// The mount's current metadata.
    pub(crate) fn metadata(&self) -> Option<Arc<MetaState>> {
        self.meta.borrow().clone()
    }

    /// Replaces the mount's metadata: assigns the next `seq`, encodes the ICY block once for
    /// every listener. Returns the new `seq`.
    pub(crate) fn set_metadata(&self, metadata: Metadata) -> u64 {
        let no = match metadata.origin {
            Origin::Inband | Origin::Server => 0,
            Origin::Api | Origin::Updinfo => self.explicit_updates(),
        };
        self.publish(&mut self.lock_rate(), metadata, no).seq
    }

    /// Publishes `metadata`, whose number is `no` ([`RateState::current_no`]). The caller holds
    /// the rate lock from its decision to publish until here, so that the clearing at the end
    /// of a session comes before or after an update, never in between.
    fn publish(&self, rate: &mut RateState, metadata: Metadata, no: u64) -> Arc<MetaState> {
        self.publish_edited(rate, metadata, no, None)
    }

    /// [`Self::publish`]; `edited`: [`MetaState::edited`].
    fn publish_edited(
        &self,
        rate: &mut RateState,
        mut metadata: Metadata,
        no: u64,
        edited: Option<(String, Option<String>)>,
    ) -> Arc<MetaState> {
        rate.current_no = no;
        let mut log = self.lock_meta_log();
        log.seq += 1;
        let seq = log.seq;
        metadata.seq = seq;
        let charset = if self.config().settings.icy_latin1 {
            cmx_icy::metadata::Charset::Latin1
        } else {
            cmx_icy::metadata::Charset::Utf8
        };
        let icy_block = cmx_icy::metadata::encode_block_as(&metadata, charset);
        let state = Arc::new(MetaState {
            seq,
            sse: std::sync::OnceLock::new(),
            metadata,
            edited,
            icy_block,
            at: SystemTime::now(),
            media_time: self.ring.stats().media_time,
        });
        if log.history.len() == HISTORY_LEN {
            log.history.pop_front();
        }
        log.history.push_back(Arc::clone(&state));
        // Under the lock: `seq` order on the watch matches the history, and a `replay` sees
        // either both or neither.
        self.meta.send_replace(Some(Arc::clone(&state)));
        self.webhooks.title(&self.path, &state);
        self.metrics.metadata_applied(state.metadata.origin);
        state
    }

    /// Ends the title when the source session ends: it described that session's programme,
    /// and the next source would otherwise start with it (SSE, `/metadata.json`, ICY, status).
    /// A title held by the rate limit goes too. `keep_after` (a takeover): explicit titles with
    /// a higher number were sent after the takeover began, for the new source, and stay.
    /// One set through [`Mounts::update_metadata`] while no source is connected is kept for the
    /// next session; over the network such a title is refused (spec "Metadata").
    fn clear_metadata(&self, keep_after: Option<u64>) {
        let keep = |no: u64| keep_after.is_some_and(|k| no > k);
        let mut rate = self.lock_rate();
        rate.pending.take_if(|(_, no)| !keep(*no));
        let current = self.metadata();
        if !keep(rate.current_no) && current.is_some_and(|c| !c.metadata.is_empty()) {
            let empty = Metadata {
                origin: Origin::Server,
                ..Metadata::default()
            };
            self.publish(&mut rate, empty, 0);
        }
    }

    /// Counters for `/metrics`.
    pub(crate) fn metrics(&self) -> &crate::metrics::MountMetrics {
        &self.metrics
    }

    /// Metadata push (SSE) clients connected.
    pub(crate) fn push_clients(&self) -> usize {
        self.push_clients.load(Ordering::Acquire)
    }

    fn lock_meta_log(&self) -> std::sync::MutexGuard<'_, MetaLog> {
        self.meta_log.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The kept events, oldest first.
    pub(crate) fn history(&self) -> Vec<Arc<MetaState>> {
        self.lock_meta_log().history.iter().cloned().collect()
    }

    /// Events after `since` (`None`: a new client, which gets just the current event) and a
    /// receiver for later ones (spec: SSE `Last-Event-ID` replay).
    pub(crate) fn replay(&self, since: Option<u64>) -> Replay {
        let log = self.lock_meta_log();
        let mut updates = self.meta.subscribe();
        updates.borrow_and_update();
        let (missed, complete) = match since {
            None => (log.history.back().cloned().into_iter().collect(), true),
            // From the future: a `seq` handed out before a restart. Everything kept is new.
            Some(s) if s > log.seq => (log.history.iter().cloned().collect(), false),
            Some(s) => {
                let missed: Vec<_> = log.history.iter().filter(|m| m.seq > s).cloned().collect();
                let oldest_needed = s + 1;
                let complete = missed.first().is_none_or(|m| m.seq == oldest_needed);
                (missed, complete)
            }
        };
        Replay {
            missed,
            complete,
            updates,
        }
    }

    /// Titles the API or `updinfo` set so far, counted when accepted (also while held by the
    /// rate limit). They win over titles in the stream (spec "Where metadata comes from").
    pub(crate) fn explicit_updates(&self) -> u64 {
        self.explicit.load(Ordering::Acquire)
    }

    /// How long `origin` must wait before its next update, and whether an update at least as
    /// important is already held.
    fn rate_wait(
        rate: &RateState,
        interval: Duration,
        explicit: bool,
        now: tokio::time::Instant,
    ) -> (Duration, bool) {
        let last = if explicit {
            rate.last_explicit
        } else {
            rate.last_applied
        };
        let wait = last
            .map(|t| interval.saturating_sub(now.duration_since(t)))
            .unwrap_or_default();
        let held = rate
            .pending
            .as_ref()
            .is_some_and(|(p, _)| !explicit || p.origin != Origin::Inband);
        (wait, held)
    }

    /// Books an update applied now.
    fn rate_applied(rate: &mut RateState, explicit: bool, now: tokio::time::Instant) {
        rate.last_applied = Some(now);
        if explicit {
            rate.last_explicit = Some(now);
            // Whatever the stream said meanwhile is out of date.
            rate.pending = None;
        }
    }

    fn lock_rate(&self) -> std::sync::MutexGuard<'_, RateState> {
        self.meta_rate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes an accepted title from the API or `updinfo`. It also replaces one scheduled
    /// earlier with `delay_ms`, as the newest always wins. Returns the title's number.
    fn note_explicit(&self) -> u64 {
        let no = self.explicit.fetch_add(1, Ordering::AcqRel) + 1;
        self.cancel_delayed();
        no
    }

    fn cancel_delayed(&self) {
        self.lock_delayed().cancel();
    }

    fn lock_delayed(&self) -> std::sync::MutexGuard<'_, Delayed> {
        self.meta_delayed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Applies `metadata` now, or holds it until `metadata_rate_limit` has passed since the
    /// last applied update. Holding never loses the newest title: when the interval ends the
    /// newest held update is applied. A title from inside the stream never replaces a held one
    /// from `updinfo`, and doesn't delay it either.
    pub(crate) fn update_metadata(self: &Arc<Self>, metadata: Metadata) -> MetadataUpdate {
        let interval = self.config().settings.metadata_rate_limit.as_std();
        let explicit = metadata.origin != Origin::Inband;
        let no = if explicit { self.note_explicit() } else { 0 };
        let mut rate = self.lock_rate();
        let now = tokio::time::Instant::now();
        let (wait, held) = Self::rate_wait(&rate, interval, explicit, now);
        if wait.is_zero() && !held {
            Self::rate_applied(&mut rate, explicit, now);
            return MetadataUpdate::Applied(self.publish(&mut rate, metadata, no).seq);
        }
        let outranked = !explicit
            && rate
                .pending
                .as_ref()
                .is_some_and(|(p, _)| p.origin != Origin::Inband);
        if outranked {
            return MetadataUpdate::Deferred;
        }
        rate.pending = Some((metadata, no));
        if !rate.timer_running {
            rate.timer_running = true;
            let mount = Arc::clone(self);
            tokio::spawn(async move {
                let mut wait = wait;
                loop {
                    tokio::time::sleep(wait).await;
                    let mut rate = mount.lock_rate();
                    let now = tokio::time::Instant::now();
                    let Some((m, no)) = rate.pending.take() else {
                        rate.timer_running = false;
                        return; // overtaken by an explicit title
                    };
                    let explicit = m.origin != Origin::Inband;
                    // Another update may have been applied meanwhile.
                    (wait, _) = Self::rate_wait(&rate, interval, explicit, now);
                    if !wait.is_zero() {
                        rate.pending = Some((m, no));
                        continue;
                    }
                    rate.timer_running = false;
                    Self::rate_applied(&mut rate, explicit, now);
                    mount.publish(&mut rate, m, no);
                    return;
                }
            });
        }
        MetadataUpdate::Deferred
    }

    /// Applies `metadata` now if `metadata_rate_limit` allows, else says how long to wait
    /// (the metadata API answers `429` instead of holding the update, spec "Sending
    /// metadata"). An update held for `updinfo` counts as pending: wait for it.
    /// On success: the new `seq` and the stream position it applies to.
    pub(crate) fn try_update_metadata(
        &self,
        metadata: Metadata,
    ) -> Result<(u64, Duration), Duration> {
        let interval = self.config().settings.metadata_rate_limit.as_std();
        let explicit = metadata.origin != Origin::Inband;
        let mut rate = self.lock_rate();
        let now = tokio::time::Instant::now();
        let (wait, held) = Self::rate_wait(&rate, interval, explicit, now);
        if !wait.is_zero() || held {
            // A held update fires when `wait` ends; at least a moment if it is due now.
            return Err(wait.max(Duration::from_millis(1)));
        }
        Self::rate_applied(&mut rate, explicit, now);
        let no = if explicit { self.note_explicit() } else { 0 };
        let state = self.publish(&mut rate, metadata, no);
        Ok((state.seq, state.media_time))
    }

    /// Changes or clears the current title, whoever set it, if `is_meant` says that the client
    /// means the one with this `seq`. Unlike a new title it doesn't count as explicit: titles
    /// from inside the stream go on, and a change leaves a scheduled title alone.
    pub(crate) fn edit_metadata(
        &self,
        edit: &Edit,
        is_meant: impl FnOnce(Option<u64>) -> bool,
    ) -> Result<Edited, NotEdited> {
        // A session ends under this lock: its title can't be brought back after that.
        let source = self.lock_source();
        if source.writer.is_some() {
            return Err(NotEdited::NoSource);
        }
        let interval = self.config().settings.metadata_rate_limit.as_std();
        // Held from reading the title until the new one is there, so no change gets lost.
        let mut rate = self.lock_rate();
        let current = self.metadata();
        if !is_meant(current.as_ref().map(|c| c.seq)) {
            return Err(NotEdited::Changed);
        }
        let old = current.as_ref().map(|c| c.metadata.clone());
        let old = old.unwrap_or_default();
        let new = match edit {
            Edit::Patch(patch) => patch.apply(&old).map_err(NotEdited::Invalid)?,
            Edit::Clear => Metadata {
                seq: old.seq,
                origin: old.origin,
                ..Metadata::default()
            },
        };
        let now = tokio::time::Instant::now();
        // One that waits is newer than what the client saw.
        let (wait, held) = Self::rate_wait(&rate, interval, false, now);
        let changed = new != old;
        if held || changed && !wait.is_zero() {
            return Err(NotEdited::TooSoon(wait.max(Duration::from_millis(1))));
        }
        if matches!(edit, Edit::Clear) {
            self.cancel_delayed();
        }
        if !changed {
            let (seq, media_time) = match &current {
                Some(c) => (c.seq, c.media_time),
                None => (self.lock_meta_log().seq, self.ring.stats().media_time),
            };
            return Ok(Edited {
                seq,
                media_time,
                changed,
            });
        }
        let edited = match edit {
            Edit::Patch(_) => {
                let before = current.as_ref().and_then(|c| c.edited.clone());
                before.or_else(|| Some(old.names()))
            }
            Edit::Clear => None,
        };
        let new = Metadata {
            origin: Origin::Api,
            ..new
        };
        Self::rate_applied(&mut rate, false, now);
        // The number stays: in a takeover the title still belongs to the same source.
        let no = rate.current_no;
        let state = self.publish_edited(&mut rate, new, no, edited);
        Ok(Edited {
            seq: state.seq,
            media_time: state.media_time,
            changed,
        })
    }

    /// Applies `metadata` after `delay` (the metadata API's `delay_ms`), through the rate
    /// limit like `updinfo` since nobody is left to retry. One pending update per mount: a
    /// newer one, scheduled or immediate, replaces it, and it ends with the source session.
    /// Wall-clock time for now; stream time once the mount tracks `media_time`.
    pub(crate) fn schedule_metadata(self: &Arc<Self>, metadata: Metadata, delay: Duration) {
        let mount = Arc::clone(self);
        let mut slot = self.lock_delayed();
        slot.cancel();
        let generation = slot.generation;
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            // A session ends under this lock (cancelling this, then clearing the title), so an
            // old programme's title can't slip in after it.
            let _source = mount.lock_source();
            if mount.lock_delayed().generation == generation {
                mount.update_metadata(metadata);
            }
        });
        slot.task = Some(task.abort_handle());
    }

    /// Watches whether the mount is live and what it sends.
    pub(crate) fn live(&self) -> watch::Receiver<Option<Arc<LiveInfo>>> {
        self.live.subscribe()
    }

    /// Admits a listener if neither this mount's `max_listeners` nor the global
    /// `limits.max_listeners` is reached. `None`: full (answer `503`).
    pub(crate) fn admit_listener(
        self: &Arc<Self>,
        global: &Arc<AtomicUsize>,
        global_max: usize,
    ) -> Option<ListenerSlot> {
        let before = self.listeners.fetch_add(1, Ordering::AcqRel);
        if before >= self.config().settings.max_listeners {
            self.listeners.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        if global.fetch_add(1, Ordering::AcqRel) >= global_max {
            global.fetch_sub(1, Ordering::AcqRel);
            self.listeners.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let now = self.listeners.load(Ordering::Acquire);
        self.listener_peak.fetch_max(now, Ordering::AcqRel);
        if before == 0 {
            self.wanted.notify_one();
        }
        Some(ListenerSlot {
            mount: Arc::clone(self),
            global: Arc::clone(global),
        })
    }

    /// Waits until somebody listens. For one caller, the mount's relay.
    pub(crate) async fn wanted(&self) {
        while self.listeners() == 0 {
            self.wanted.notified().await;
        }
    }

    /// Waits until nobody has listened for `time` (to within a second).
    pub(crate) async fn unwanted(&self, time: Duration) {
        const LOOK_EVERY: Duration = Duration::from_secs(1);
        let mut since = tokio::time::Instant::now();
        loop {
            if self.listeners() > 0 {
                since = tokio::time::Instant::now();
            } else if since.elapsed() >= time {
                return;
            }
            tokio::time::sleep(LOOK_EVERY.min(time)).await;
        }
    }

    /// Listeners connected to this mount (counted on the mount they asked for, also while a
    /// fallback plays).
    pub(crate) fn listeners(&self) -> usize {
        self.listeners.load(Ordering::Acquire)
    }

    /// Most listeners at once since the current source session started.
    pub(crate) fn listener_peak(&self) -> usize {
        self.listener_peak.load(Ordering::Acquire)
    }

    /// When the current source session started; `None` if no source ever connected.
    pub(crate) fn session_started(&self) -> Option<SystemTime> {
        self.lock_source().started
    }

    fn stats(&self) -> MountStats {
        MountStats {
            source_connected: self.is_source_connected(),
            content_type: self.live.borrow().as_ref().map(|l| l.content_type.clone()),
            listeners: self.listeners.load(Ordering::Acquire),
            ring: self.ring.stats(),
        }
    }
}

/// Every configured mount, by path. The table changes on reload (mounts added, removed,
/// fallback chains rebuilt); lookups return `Arc` handles that stay valid.
#[derive(Debug)]
pub struct Mounts {
    table: RwLock<Table>,
    /// Whose tokens are good here: for the mounts that take tokens.
    keys: RwLock<Arc<Keys>>,
    /// The `seq` a new mount counts from.
    first_seq: fn() -> u64,
    webhooks: Arc<Webhooks>,
}

#[derive(Debug, Default)]
struct Table {
    by_path: HashMap<String, Arc<MountRuntime>>,
    /// Fallback chain of each mount, itself first.
    chains: HashMap<String, Vec<Arc<MountRuntime>>>,
}

/// Paths of the fallback chain starting at `path` (itself first). Config validation rejects
/// loops and unknown fallbacks; the length cap only guards against a config built in code.
fn chain_paths<'a>(cfg: &'a Config, path: &'a str) -> Vec<&'a str> {
    let mut chain = vec![path];
    let mut next = cfg.mount(path).and_then(|m| m.fallback.as_deref());
    while let Some(p) = next {
        if chain.contains(&p) || chain.len() > cfg.mounts.len() {
            break;
        }
        chain.push(p);
        next = cfg.mount(p).and_then(|m| m.fallback.as_deref());
    }
    chain
}

/// A mount's live state, for status pages, metrics and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountStats {
    /// A source currently holds the mount.
    pub source_connected: bool,
    /// `Content-Type` of what the mount is sending; `None` while not live.
    pub content_type: Option<String>,
    /// Listeners connected to the mount.
    pub listeners: usize,
    /// Ring fill level and mount clock.
    pub ring: RingStats,
}

impl Mounts {
    #[cfg(test)]
    pub(crate) fn new(
        cfg: &Config,
        env: &dyn Fn(&str) -> Option<String>,
        first_seq: fn() -> u64,
    ) -> Self {
        Self::with_keys(cfg, env, Keys::default(), first_seq)
    }

    /// Builds runtime state for every mount, loading source passwords through `env`.
    /// `first_seq` gives the metadata `seq` each new mount counts from.
    pub(crate) fn with_keys(
        cfg: &Config,
        env: &dyn Fn(&str) -> Option<String>,
        keys: Keys,
        first_seq: fn() -> u64,
    ) -> Self {
        let m = Self {
            table: RwLock::new(Table::default()),
            keys: RwLock::new(Arc::new(keys)),
            first_seq,
            webhooks: Arc::default(),
        };
        m.apply(cfg, env);
        m
    }

    pub(crate) fn webhooks(&self) -> &Arc<Webhooks> {
        &self.webhooks
    }

    pub(crate) fn keys(&self) -> Arc<Keys> {
        Arc::clone(&self.keys.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// For a reload: [`Self::apply`] gives them to the mounts.
    pub(crate) fn set_keys(&self, keys: Keys) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
    }

    fn table(&self) -> std::sync::RwLockReadGuard<'_, Table> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes the listeners of a mount look whether they were told something, whichever mount of its chain
    /// they hear.
    pub(crate) fn nudge_chain(&self, path: &str) {
        for m in self.chain(path) {
            m.ring().nudge();
        }
    }

    /// Brings the table in line with `cfg` (startup and reload): running mounts keep their
    /// ring, source, listeners and metadata and take the new settings; new mounts start empty;
    /// mounts no longer configured are retired (their source, listeners and SSE clients end).
    /// Fallback chains are rebuilt and every listener is told to look again. Returns the
    /// retired mounts.
    pub(crate) fn apply(
        &self,
        cfg: &Config,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Vec<Arc<MountRuntime>> {
        let keys = &self.keys();
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        let mut by_path = HashMap::new();
        for m in &cfg.mounts {
            let rt = match table.by_path.get(&m.path) {
                Some(rt) => {
                    rt.reconfigure(m, env, keys);
                    rt.ring.set_limits(ring_limits(m));
                    Arc::clone(rt)
                }
                None => Arc::new(MountRuntime::new(
                    m,
                    env,
                    keys,
                    (self.first_seq)(),
                    &self.webhooks,
                )),
            };
            by_path.insert(m.path.clone(), rt);
        }
        let retired: Vec<Arc<MountRuntime>> = table
            .by_path
            .iter()
            .filter(|(p, _)| !by_path.contains_key(*p))
            .map(|(_, rt)| Arc::clone(rt))
            .collect();
        // Chains, and for each mount the counters of the chains that contain it.
        let chains: HashMap<String, Vec<Arc<MountRuntime>>> = cfg
            .mounts
            .iter()
            .map(|m| {
                let chain = chain_paths(cfg, &m.path)
                    .into_iter()
                    .filter_map(|p| by_path.get(p).cloned())
                    .collect();
                (m.path.clone(), chain)
            })
            .collect();
        for (path, rt) in &by_path {
            let dependents = chains
                .iter()
                .filter(|(_, chain)| chain.iter().any(|c| *c.path == **path))
                .filter_map(|(owner, chain)| {
                    by_path.get(owner).map(|o| Dependent {
                        counter: Arc::clone(&o.chain_changed),
                        rings: chain.iter().map(|c| c.ring.clone()).collect(),
                    })
                })
                .collect();
            *rt.dependents
                .write()
                .unwrap_or_else(PoisonError::into_inner) = dependents;
        }
        *table = Table { by_path, chains };
        drop(table);
        for rt in &retired {
            rt.retire();
        }
        // Chains may have changed: every listener re-checks where it should play. Counters
        // first, then the rings, so no listener checks too early and then sleeps.
        let table = self.table();
        for rt in table.by_path.values() {
            rt.chain_changed.send_modify(|n| *n = n.wrapping_add(1));
        }
        // The retired ones' rings too: listeners of a mount that stays may be playing one, and
        // `retire` nudged it before their own counter changed.
        for rt in table.by_path.values().chain(&retired) {
            rt.ring.nudge();
        }
        drop(table);
        retired
    }

    pub(crate) fn get(&self, path: &str) -> Option<Arc<MountRuntime>> {
        self.table().by_path.get(path).cloned()
    }

    /// The fallback chain of the mount at `path`: the mount itself, then its fallbacks in
    /// order. Empty for an unknown mount.
    pub(crate) fn chain(&self, path: &str) -> Vec<Arc<MountRuntime>> {
        self.table().chains.get(path).cloned().unwrap_or_default()
    }

    /// Sets the metadata of the mount at `path` now, bypassing the rate limit (for embedding
    /// and tests). Returns the assigned `seq`, or `None` for an unknown mount.
    pub fn update_metadata(&self, path: &str, metadata: Metadata) -> Option<u64> {
        self.get(path).map(|m| {
            if metadata.origin != Origin::Inband {
                m.note_explicit();
            }
            m.set_metadata(metadata)
        })
    }

    /// The display title (`Artist - Title`) currently set on the mount at `path`.
    pub fn current_title(&self, path: &str) -> Option<String> {
        self.get(path)?
            .metadata()
            .map(|m| m.metadata.display_title())
    }

    /// Every mount, sorted by path.
    pub(crate) fn sorted(&self) -> Vec<Arc<MountRuntime>> {
        let mut all: Vec<_> = self.table().by_path.values().cloned().collect();
        all.sort_by(|a, b| a.path.cmp(&b.path));
        all
    }

    /// Live state of the mount at `path`.
    pub fn stats(&self, path: &str) -> Option<MountStats> {
        self.get(path).map(|m| m.stats())
    }

    /// The mount's recent metadata events (at most the last 50), oldest first; `None` for an
    /// unknown mount.
    pub fn metadata_history(&self, path: &str) -> Option<Vec<Metadata>> {
        self.get(path)
            .map(|m| m.history().iter().map(|s| s.metadata.clone()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::turn::tests::dj;

    fn mounts() -> Mounts {
        let cfg = Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\nsource_password_env = \"PW\"\n[[mount]]\npath = \"/b\"\n",
        )
        .unwrap();
        Mounts::new(
            &cfg,
            &|v| (v == "PW").then(|| "a-long-password".to_owned()),
            || 0,
        )
    }

    #[test]
    fn one_source_slot_per_mount() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let slot = a.take_source_slot().unwrap();
        assert!(a.take_source_slot().is_none(), "busy");
        assert!(m.stats("/a").unwrap().source_connected);
        drop(slot);
        assert!(!m.stats("/a").unwrap().source_connected);
        assert!(a.take_source_slot().is_some(), "free again");
    }

    #[test]
    fn listener_limits_per_mount_and_global() {
        let cfg = Config::parse(
            "[limits]\nmax_listeners = 3\n[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\nmax_listeners = 2\n[[mount]]\npath = \"/b\"\n",
        )
        .unwrap();
        let m = Mounts::new(&cfg, &|_| None, || 0);
        let global = Arc::new(AtomicUsize::new(0));
        let (a, b) = (m.get("/a").unwrap(), m.get("/b").unwrap());
        let a1 = a.admit_listener(&global, 3).unwrap();
        let _a2 = a.admit_listener(&global, 3).unwrap();
        assert!(a.admit_listener(&global, 3).is_none(), "mount full");
        let _b1 = b.admit_listener(&global, 3).unwrap();
        assert!(b.admit_listener(&global, 3).is_none(), "global full");
        assert_eq!(global.load(Ordering::Acquire), 3);
        drop(a1);
        assert_eq!(m.stats("/a").unwrap().listeners, 1);
        assert!(b.admit_listener(&global, 3).is_some(), "room again");
    }

    #[test]
    fn live_info_is_set_by_the_source_and_cleared_when_it_leaves() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let mut live = a.live();
        assert!(live.borrow().is_none());
        let slot = a.take_source_slot().unwrap();
        assert!(
            live.borrow_and_update().is_none(),
            "not live until the codec is known"
        );
        slot.set_live(LiveInfo {
            content_type: "audio/aac".into(),
            header: None,
            icy: true,
            source: SourceInfo::default(),
            subtype: None,
            first_seq: 0,
        });
        assert_eq!(
            live.borrow_and_update().as_ref().unwrap().content_type,
            "audio/aac"
        );
        assert_eq!(
            m.stats("/a").unwrap().content_type.as_deref(),
            Some("audio/aac")
        );
        drop(slot);
        assert!(live.has_changed().unwrap());
        assert!(live.borrow_and_update().is_none());
        assert_eq!(m.stats("/a").unwrap().content_type, None);
    }

    #[test]
    fn metadata_gets_increasing_seqs_and_a_shared_icy_block() {
        let m = mounts();
        assert!(m.get("/a").unwrap().metadata().is_none());
        assert_eq!(
            m.update_metadata("/a", Metadata::from_song("A - B")),
            Some(1)
        );
        assert_eq!(
            m.update_metadata("/a", Metadata::from_song("C - D")),
            Some(2)
        );
        assert_eq!(m.update_metadata("/nope", Metadata::default()), None);
        let state = m.get("/a").unwrap().metadata().unwrap();
        assert_eq!((state.seq, state.metadata.seq), (2, 2));
        assert!(state.icy_block[1..].starts_with(b"StreamTitle='C - D';"));
    }

    fn seqs(v: &[Arc<MetaState>]) -> Vec<u64> {
        v.iter().map(|m| m.seq).collect()
    }

    #[test]
    fn history_keeps_the_last_50_in_order() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        assert!(a.history().is_empty());
        for i in 1..=60 {
            a.set_metadata(Metadata::from_song(&format!("Song {i}")));
        }
        let h = a.history();
        assert_eq!(h.len(), HISTORY_LEN);
        assert_eq!(seqs(&h), (11..=60).collect::<Vec<_>>(), "oldest dropped");
        assert_eq!(h[0].metadata.display_title(), "Song 11");
        let titles = m.metadata_history("/a").unwrap();
        assert_eq!(titles.len(), 50);
        assert_eq!(titles[49].seq, 60);
        assert_eq!(m.metadata_history("/nope"), None);
        assert!(m.metadata_history("/b").unwrap().is_empty(), "per mount");
    }

    #[test]
    fn replay_returns_what_a_client_missed() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let r = a.replay(None);
        assert!(r.missed.is_empty() && r.complete);
        let r = a.replay(Some(0));
        assert!(r.missed.is_empty() && r.complete);
        for _ in 0..60 {
            a.set_metadata(Metadata::from_song("x"));
        }
        // New client: just the current event.
        let r = a.replay(None);
        assert_eq!((seqs(&r.missed), r.complete), (vec![60], true));
        // Still in the history.
        let r = a.replay(Some(55));
        assert_eq!(
            (seqs(&r.missed), r.complete),
            (vec![56, 57, 58, 59, 60], true)
        );
        let r = a.replay(Some(10));
        assert_eq!((r.missed.len(), r.complete), (50, true), "11..=60 all kept");
        // Up to date.
        let r = a.replay(Some(60));
        assert_eq!((r.missed.len(), r.complete), (0, true));
        // Fell behind: 6..=10 are gone.
        let r = a.replay(Some(5));
        assert_eq!(
            (r.missed[0].seq, r.missed.len(), r.complete),
            (11, 50, false)
        );
        // From the future (a seq from before a restart): everything kept, not complete.
        let r = a.replay(Some(1000));
        assert_eq!((r.missed.len(), r.complete), (50, false));
    }

    #[test]
    fn history_survives_a_source_reconnect() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let slot = a.take_source_slot().unwrap();
        slot.set_live(live_mp3());
        a.set_metadata(Metadata::from_song("First session"));
        drop(slot);
        let slot = a.take_source_slot().unwrap();
        slot.set_live(live_mp3());
        // 2: the first session's title cleared when it ended.
        assert_eq!(a.set_metadata(Metadata::from_song("Second session")), 3);
        assert_eq!(seqs(&a.history()), vec![1, 2, 3]);
        assert_eq!(seqs(&a.replay(Some(0)).missed), vec![1, 2, 3]);
        assert_eq!(a.history()[1].metadata.origin, Origin::Server);
    }

    #[test]
    fn replay_and_live_updates_have_no_gap_or_overlap() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let writers: Vec<_> = (0..4)
            .map(|_| {
                let a = Arc::clone(&a);
                std::thread::spawn(move || {
                    for _ in 0..500 {
                        a.set_metadata(Metadata::from_song("x"));
                    }
                })
            })
            .collect();
        // Clients join while writers run. Each replay must end exactly where its receiver
        // starts: the next update it is woken for is newer (no overlap), and if none comes
        // the replay already holds the final event (no gap).
        let mut clients = Vec::new();
        while writers.iter().any(|w| !w.is_finished()) {
            let r = a.replay(Some(0));
            for w in r.missed.windows(2) {
                assert_eq!(w[1].seq, w[0].seq + 1, "replay is consecutive");
            }
            // Where the receiver starts: if nothing was sent since, the value it holds is
            // the one it was marked as having seen, and that must be the replay's last.
            let held = r.updates.borrow().as_ref().map(|m| m.seq);
            if !r.updates.has_changed().unwrap() {
                assert_eq!(
                    held,
                    r.missed.last().map(|m| m.seq),
                    "receiver starts elsewhere"
                );
            }
            clients.push(r);
        }
        for w in writers {
            w.join().unwrap();
        }
        assert_eq!(a.metadata().unwrap().seq, 2000);
        assert_eq!(seqs(&a.history()), (1951..=2000).collect::<Vec<_>>());
        assert!(!clients.is_empty());
        for mut r in clients {
            let last = r.missed.last().map_or(0, |m| m.seq);
            if r.updates.has_changed().unwrap() {
                let next = r.updates.borrow_and_update().as_ref().unwrap().seq;
                assert!(next > last, "live {next} repeats replay up to {last}");
            } else {
                assert_eq!(last, 2000, "missed events after {last} with no wake-up");
            }
        }
    }

    #[test]
    fn watch_order_matches_seq_order() {
        // Without the shared lock two writers could publish seq n+1 and then n.
        let m = mounts();
        let a = m.get("/a").unwrap();
        let mut rx = a.meta.subscribe();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writers: Vec<_> = (0..4)
            .map(|_| {
                let a = Arc::clone(&a);
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        a.set_metadata(Metadata::from_song("x"));
                    }
                })
            })
            .collect();
        let reader = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut last = 0;
                while !stop.load(Ordering::Acquire) {
                    if let Some(seq) = rx.borrow_and_update().as_ref().map(|m| m.seq) {
                        assert!(seq >= last, "watch went back from {last} to {seq}");
                        last = seq;
                    }
                }
            })
        };
        for w in writers {
            w.join().unwrap();
        }
        stop.store(true, Ordering::Release);
        reader.join().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limit_holds_updates_and_the_newest_wins() {
        let cfg = Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\nmetadata_rate_limit = \"1s\"\n",
        )
        .unwrap();
        let m = Mounts::new(&cfg, &|_| None, || 0);
        let a = m.get("/a").unwrap();
        assert_eq!(
            a.update_metadata(Metadata::from_song("One")),
            MetadataUpdate::Applied(1)
        );
        assert_eq!(
            a.update_metadata(Metadata::from_song("Two")),
            MetadataUpdate::Deferred
        );
        assert_eq!(
            a.update_metadata(Metadata::from_song("Three")),
            MetadataUpdate::Deferred
        );
        assert_eq!(m.current_title("/a").as_deref(), Some("One"));
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(
            m.current_title("/a").as_deref(),
            Some("Three"),
            "newest held update wins"
        );
        assert_eq!(
            a.metadata().unwrap().seq,
            2,
            "the skipped one never got a seq"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(
            a.update_metadata(Metadata::from_song("Four")),
            MetadataUpdate::Applied(3)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn try_update_refuses_within_the_interval_and_behind_a_held_update() {
        let cfg = Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\nmetadata_rate_limit = \"1s\"\n",
        )
        .unwrap();
        let m = Mounts::new(&cfg, &|_| None, || 0);
        let a = m.get("/a").unwrap();
        assert_eq!(
            a.try_update_metadata(Metadata::from_song("One"))
                .map(|r| r.0),
            Ok(1)
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            a.try_update_metadata(Metadata::from_song("Two")),
            Err(Duration::from_millis(600))
        );
        tokio::time::sleep(Duration::from_millis(600)).await;
        // updinfo holds one: the API must not overtake it.
        assert_eq!(
            a.update_metadata(Metadata::from_song("U1")),
            MetadataUpdate::Applied(2)
        );
        assert_eq!(
            a.update_metadata(Metadata::from_song("U2")),
            MetadataUpdate::Deferred
        );
        tokio::time::sleep(Duration::from_millis(999)).await;
        assert!(a.try_update_metadata(Metadata::from_song("Api")).is_err());
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(m.current_title("/a").as_deref(), Some("U2"));
        assert!(
            a.try_update_metadata(Metadata::from_song("Api")).is_err(),
            "U2 just applied"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            a.try_update_metadata(Metadata::from_song("Api"))
                .map(|r| r.0),
            Ok(4)
        );
    }

    fn from(origin: Origin, title: &str) -> Metadata {
        Metadata {
            title: Some(title.into()),
            origin,
            ..Metadata::default()
        }
    }

    /// Spec priority: the API, then `updinfo`, then the stream. A title in the stream used to
    /// replace an accepted (held) `updinfo` one, and to keep the API at `429`.
    #[tokio::test(start_paused = true)]
    async fn stream_titles_never_replace_or_delay_explicit_ones() {
        let mounts = mounts();
        let m = mounts.get("/a").unwrap();
        let title = |m: &MountRuntime| m.metadata().unwrap().metadata.display_title();
        assert!(matches!(
            m.update_metadata(from(Origin::Inband, "A")),
            MetadataUpdate::Applied(_)
        ));
        // Not held up by the in-band one.
        assert!(matches!(
            m.update_metadata(from(Origin::Updinfo, "B")),
            MetadataUpdate::Applied(_)
        ));
        assert_eq!(
            m.update_metadata(from(Origin::Updinfo, "C")),
            MetadataUpdate::Deferred
        );
        assert_eq!(
            m.update_metadata(from(Origin::Inband, "D")),
            MetadataUpdate::Deferred
        );
        assert_eq!(m.explicit_updates(), 2);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(title(&m), "C");
        // Waiting in-band titles don't keep the API out.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        m.update_metadata(from(Origin::Inband, "E"));
        assert_eq!(
            m.update_metadata(from(Origin::Inband, "F")),
            MetadataUpdate::Deferred
        );
        assert!(m.try_update_metadata(from(Origin::Api, "G")).is_ok());
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(title(&m), "G", "F was overtaken");
    }

    #[tokio::test(start_paused = true)]
    async fn a_scheduled_title_gives_way_to_a_newer_one_and_to_a_new_source() {
        let mounts = mounts();
        let m = mounts.get("/a").unwrap();
        let title = |m: &MountRuntime| m.metadata().unwrap().metadata.display_title();
        m.schedule_metadata(from(Origin::Api, "late"), Duration::from_secs(3));
        assert!(m.try_update_metadata(from(Origin::Api, "now")).is_ok());
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(title(&m), "now");
        let slot = m.take_source_slot().unwrap();
        m.schedule_metadata(from(Origin::Api, "old programme"), Duration::from_secs(3));
        drop(slot);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(title(&m), "", "cleared with the session, not replaced");
        m.schedule_metadata(from(Origin::Api, "due"), Duration::from_secs(3));
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(title(&m), "due");
    }

    /// A title belongs to its source session: the next source doesn't start with it. One set
    /// between sessions is kept for the next.
    #[tokio::test(start_paused = true)]
    async fn a_title_ends_with_its_source_session() {
        let mounts = mounts();
        let m = mounts.get("/a").unwrap();
        let state = |m: &MountRuntime| m.metadata().unwrap();
        // Nothing to clear: no event.
        drop(m.take_source_slot().unwrap());
        assert!(m.metadata().is_none());

        let slot = m.take_source_slot().unwrap();
        assert!(matches!(
            m.update_metadata(from(Origin::Updinfo, "Old show")),
            MetadataUpdate::Applied(_)
        ));
        // Held by the rate limit when the session ends: dropped with it.
        assert_eq!(
            m.update_metadata(from(Origin::Updinfo, "Old show, later")),
            MetadataUpdate::Deferred
        );
        let before = state(&m).seq;
        drop(slot);
        let cleared = state(&m);
        assert_eq!(
            cleared.seq,
            before + 1,
            "an event, so pages clear the title too"
        );
        assert_eq!(cleared.metadata.origin, Origin::Server);
        assert_eq!(cleared.metadata.display_title(), "");
        assert!(cleared.icy_block.len() > 1, "ICY gets an empty StreamTitle");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(state(&m).seq, cleared.seq, "the held title never comes");

        // Set while no source is connected: the next session starts with it.
        m.update_metadata(from(Origin::Updinfo, "Next show"));
        let slot = m.take_source_slot().unwrap();
        assert_eq!(state(&m).metadata.display_title(), "Next show");
        drop(slot);
        assert_eq!(state(&m).metadata.display_title(), "");
        // Already clear: a session without titles adds no event.
        let seq = state(&m).seq;
        drop(m.take_source_slot().unwrap());
        assert_eq!(state(&m).seq, seq);
    }

    /// In a takeover the old source's title goes with it, also if it was changed meanwhile, and
    /// the new source's stays.
    #[tokio::test(start_paused = true)]
    async fn a_changed_title_belongs_to_the_source_it_belonged_to() {
        let mounts = mounts();
        let a = mounts.get("/a").unwrap();
        let gap = Duration::from_secs(5); // longer than the rate limit
        for of_the_new in [false, true] {
            let old = a.take_source_slot().unwrap();
            a.update_metadata(from(Origin::Updinfo, "Old show"));
            tokio::time::sleep(gap).await;
            let next = tokio::spawn({
                let a = Arc::clone(&a);
                async move {
                    let how = Takeover::SameOrHigher;
                    a.take_over(Duration::from_secs(60), Holder::Password, how)
                        .await
                        .unwrap()
                }
            });
            tokio::time::sleep(Duration::from_millis(1)).await;
            if of_the_new {
                a.update_metadata(from(Origin::Updinfo, "New show"));
                tokio::time::sleep(gap).await;
            }
            let patch = Edit::Patch(PatchV1::parse(br#"{"album": "A"}"#).unwrap());
            assert!(a.edit_metadata(&patch, |_| true).unwrap().changed);
            drop(old);
            let new = next.await.unwrap();
            let now = a.metadata().unwrap();
            let expected = if of_the_new { "New show" } else { "" };
            assert_eq!(now.metadata.display_title(), expected);
            assert_eq!(now.metadata.album.is_some(), of_the_new);
            drop(new);
            tokio::time::sleep(gap).await;
        }
        let none = a.edit_metadata(&Edit::Clear, |_| true);
        assert_eq!(none.unwrap_err(), NotEdited::NoSource);
    }

    /// Titles sent while the old source is leaving are the new source's; older ones, applied or
    /// held, end with the old session.
    #[tokio::test(start_paused = true)]
    async fn a_takeover_keeps_only_titles_sent_after_it_began() {
        let mounts = mounts();
        let a = mounts.get("/a").unwrap();
        let title = |m: &MountRuntime| m.metadata().unwrap().metadata.display_title();
        let begin = |a: &Arc<MountRuntime>| {
            let a = Arc::clone(a);
            tokio::spawn(async move {
                a.take_over(
                    Duration::from_secs(60),
                    Holder::Password,
                    Takeover::SameOrHigher,
                )
                .await
                .unwrap()
            })
        };
        let gap = Duration::from_secs(5); // longer than the rate limit

        // Applied during the takeover.
        let old = a.take_source_slot().unwrap();
        a.update_metadata(from(Origin::Updinfo, "Old show"));
        tokio::time::sleep(gap).await;
        let next = begin(&a);
        tokio::time::sleep(Duration::from_millis(1)).await;
        a.update_metadata(from(Origin::Updinfo, "New show"));
        drop(old);
        let slot = next.await.unwrap();
        assert_eq!(title(&a), "New show");
        assert_eq!(a.explicit_updates(), slot.explicit_before() + 1, "its own");

        // Held by the rate limit during the takeover: the old title goes, the held one comes.
        tokio::time::sleep(gap).await;
        a.update_metadata(from(Origin::Updinfo, "Last of the old"));
        let next = begin(&a);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            a.update_metadata(from(Origin::Updinfo, "Newer show")),
            MetadataUpdate::Deferred
        );
        drop(slot);
        let slot = next.await.unwrap();
        assert_eq!(title(&a), "");
        tokio::time::sleep(gap).await;
        assert_eq!(title(&a), "Newer show");

        // Held before the takeover: the old session's, dropped with it.
        a.update_metadata(from(Origin::Updinfo, "X"));
        a.update_metadata(from(Origin::Updinfo, "Held for the old"));
        let next = begin(&a);
        tokio::time::sleep(Duration::from_millis(1)).await;
        drop(slot);
        let slot = next.await.unwrap();
        tokio::time::sleep(gap).await;
        assert_eq!(title(&a), "");
        assert_eq!(a.explicit_updates(), slot.explicit_before());
    }

    /// The slot is not free before the old session's title is cleared: a new source could set
    /// its first title in between, and lose it. The test holds the clearing up.
    #[test]
    fn the_slot_is_free_only_once_the_old_title_is_gone() {
        let mounts = mounts();
        let a = mounts.get("/a").unwrap();
        let slot = a.take_source_slot().unwrap();
        a.set_metadata(from(Origin::Updinfo, "old"));
        let rate = a.lock_rate();
        let leaving = std::thread::spawn(move || drop(slot));
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(1));
            if let Ok(state) = a.source.try_lock() {
                assert!(state.writer.is_none(), "free before the title is cleared");
            }
        }
        drop(rate);
        leaving.join().unwrap();
        assert_eq!(a.metadata().unwrap().metadata.display_title(), "");
        assert!(a.take_source_slot().is_some());
    }

    /// An update is booked and published under one lock: a session end can't clear the title
    /// in between and then see the old one published. The test holds the publishing up.
    #[test]
    fn an_update_is_booked_and_published_in_one_step() {
        let mounts = mounts();
        for api in [false, true] {
            let a = mounts.get(if api { "/a" } else { "/b" }).unwrap();
            let log = a.lock_meta_log();
            let a2 = Arc::clone(&a);
            let update = std::thread::spawn(move || {
                if api {
                    a2.try_update_metadata(from(Origin::Api, "x")).unwrap();
                } else {
                    a2.update_metadata(from(Origin::Updinfo, "x"));
                }
            });
            for _ in 0..100 {
                std::thread::sleep(Duration::from_millis(1));
                if let Ok(rate) = a.meta_rate.try_lock() {
                    assert!(rate.last_explicit.is_none(), "booked but not published");
                }
            }
            drop(log);
            update.join().unwrap();
            assert_eq!(a.metadata().unwrap().metadata.display_title(), "x");
        }
    }

    /// A listener playing a fallback that a reload removes looks again, even if nothing else
    /// ever happens on the removed mount's ring (here: its source never leaves). Many rounds,
    /// as the listener may check at any point of the reload.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn removing_a_playing_fallback_wakes_its_listeners() {
        let toml = |rest: &str| {
            Config::parse(&format!(
                "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/live\"\n{rest}"
            ))
            .unwrap()
        };
        let with = toml("fallback = \"/auto\"\n[[mount]]\npath = \"/auto\"\n");
        let without = toml("");
        for round in 0..1_000 {
            let m = Mounts::new(&with, &|_| None, || 0);
            let (live, auto) = (m.get("/live").unwrap(), m.get("/auto").unwrap());
            let _slot = auto.take_source_slot().unwrap();
            let waiters: Vec<_> = (0..4)
                .map(|_| {
                    let changed = live.chain_changed();
                    let mut reader = auto.ring().reader();
                    tokio::spawn(async move {
                        let mut out = Vec::new();
                        reader
                            .next_batch_or(&mut out, 8, || changed.has_changed().unwrap_or(true))
                            .await
                    })
                })
                .collect();
            tokio::task::yield_now().await;
            assert_eq!(m.apply(&without, &|_| None).len(), 1);
            for w in waiters {
                let batch = tokio::time::timeout(Duration::from_secs(2), w)
                    .await
                    .unwrap_or_else(|_| panic!("a listener sleeps on, round {round}"))
                    .unwrap();
                assert!(matches!(batch, cmx_core::ring::Batch::Interrupted));
            }
        }
    }

    /// `seq` goes on across a restart (a new mount), so what a client remembers from before
    /// never looks current.
    #[test]
    fn seq_goes_on_across_a_restart() {
        let cfg =
            Config::parse("[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\n")
                .unwrap();
        let run = || {
            let mounts = Mounts::new(&cfg, &|_| None, crate::clock_seq);
            let m = mounts.get("/live").unwrap();
            m.set_metadata(Metadata::from_song("a"));
            m.set_metadata(Metadata::from_song("b"));
            m
        };
        let before = run().metadata().unwrap().seq;
        std::thread::sleep(Duration::from_millis(5));
        let after = run();
        let now = after.metadata().unwrap().seq;
        assert!(now > before && now < 1 << 53, "{before} {now}");
        let r = after.replay(Some(before));
        assert_eq!(r.missed.len(), 2, "everything since the restart");
        assert!(!r.complete);
        assert_eq!(now, r.missed[0].seq + 1, "still one by one");
    }

    #[test]
    fn the_sse_frame_is_shared() {
        let mounts = mounts();
        let m = mounts.get("/a").unwrap();
        m.set_metadata(Metadata::from_song("a"));
        let (x, y) = (m.metadata().unwrap(), m.history().pop().unwrap());
        assert_eq!(x.sse_frame("/live").as_ptr(), y.sse_frame("/live").as_ptr());
    }

    #[tokio::test]
    async fn zero_rate_limit_applies_everything() {
        let cfg = Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\nmetadata_rate_limit = \"0s\"\n",
        )
        .unwrap();
        let m = Mounts::new(&cfg, &|_| None, || 0);
        let a = m.get("/a").unwrap();
        for i in 1..=5 {
            assert_eq!(
                a.update_metadata(Metadata::from_song("x")),
                MetadataUpdate::Applied(i)
            );
        }
    }

    #[tokio::test]
    async fn a_removed_mount_never_gets_a_source() {
        let cfg = Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\ntakeover = true\n[[mount]]\npath = \"/b\"\n",
        )
        .unwrap();
        let m = Mounts::new(&cfg, &|_| None, || 0);
        let a = m.get("/a").unwrap();
        // A source connected before the removal is kicked by it.
        let slot = a.take_source_slot().unwrap();
        let removed =
            Config::parse("[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/b\"\n")
                .unwrap();
        m.apply(&removed, &|_| None);
        tokio::time::timeout(Duration::from_secs(1), slot.kicked())
            .await
            .expect("kicked");
        drop(slot);
        // One that looked the mount up before the removal can't take it afterwards.
        assert!(a.is_removed());
        assert!(a.take_source_slot().is_none());
        assert!(
            a.take_over(
                Duration::from_millis(50),
                Holder::Password,
                Takeover::SameOrHigher
            )
            .await
            .is_err()
        );
        assert!(m.get("/a").is_none());
    }

    #[test]
    fn passwords_load_from_env_and_never_print() {
        let m = mounts();
        let pw = m.get("/a").unwrap().source_password().unwrap();
        assert!(pw.matches_fast(b"a-long-password"));
        assert!(!pw.matches_fast(b"a-long-passwore"));
        assert_eq!(format!("{pw:?}"), "Secret(<redacted>)");
        assert!(
            m.get("/b").unwrap().source_password().is_none(),
            "no var configured"
        );
    }

    fn live_mp3() -> LiveInfo {
        LiveInfo {
            content_type: "audio/mpeg".into(),
            header: None,
            icy: true,
            source: SourceInfo::default(),
            subtype: None,
            first_seq: 0,
        }
    }

    /// A source session that ends when kicked, like `source::serve`.
    fn session(slot: SourceSlot) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            slot.kicked().await;
            drop(slot);
        })
    }

    #[tokio::test]
    async fn takeover_keeps_the_mount_live_and_the_clock_running() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let slot = a
            .take_over(
                Duration::from_secs(1),
                Holder::Password,
                Takeover::SameOrHigher,
            )
            .await
            .unwrap();
        slot.writer()
            .unwrap()
            .push(Bytes::from_static(b"x"), Duration::from_millis(50));
        slot.set_live(live_mp3());
        let old = session(slot);
        let mut live = a.live();
        live.borrow_and_update();

        let new = a
            .take_over(
                Duration::from_secs(1),
                Holder::Password,
                Takeover::SameOrHigher,
            )
            .await
            .expect("took over");
        old.await.unwrap();
        assert!(
            !live.has_changed().unwrap(),
            "never off air during the handover"
        );
        assert!(a.is_live());
        assert_eq!(
            new.writer().unwrap().media_time(),
            Duration::from_millis(50)
        );
        assert!(a.take_source_slot().is_none(), "the new source holds it");
        drop(new);
        assert!(!a.is_live(), "a source leaving on its own goes off air");
    }

    #[tokio::test]
    async fn a_failed_new_source_takes_the_mount_off_air() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let slot = a.take_source_slot().unwrap();
        slot.set_live(live_mp3());
        let old = session(slot);
        let new = a
            .take_over(
                Duration::from_secs(1),
                Holder::Password,
                Takeover::SameOrHigher,
            )
            .await
            .unwrap();
        old.await.unwrap();
        assert!(a.is_live());
        drop(new); // e.g. it never sent a known codec
        assert!(!a.is_live());
    }

    #[tokio::test]
    async fn only_one_takeover_at_a_time() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        // A source that ignores the kick for a while.
        let slot = a.take_source_slot().unwrap();
        let a2 = Arc::clone(&a);
        let first = tokio::spawn(async move {
            a2.take_over(
                Duration::from_secs(2),
                Holder::Password,
                Takeover::SameOrHigher,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            a.take_over(
                Duration::from_secs(1),
                Holder::Password,
                Takeover::SameOrHigher
            )
            .await
            .is_err(),
            "busy"
        );
        assert!(a.take_source_slot().is_none(), "busy");
        drop(slot);
        assert!(first.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_higher_source_waits_for_the_takeover_under_way() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let wait = Duration::from_secs(2);
        // Ignores the kick for a while.
        let old = a.take_over(wait, dj(10), Takeover::Higher).await.unwrap();
        let start = |p| {
            let a = Arc::clone(&a);
            tokio::spawn(async move { a.take_over(wait, dj(p), Takeover::Higher).await })
        };
        let mid = start(50);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let high = start(90);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let e = start(50).await.unwrap().err().expect("not higher");
        assert!(matches!(e, Busy::Stays(h) if h.priority() == 50));
        assert!(!high.is_finished());
        drop(old);
        let mid = mid.await.unwrap().unwrap();
        assert_eq!(mid.replaced().unwrap().priority(), 10);
        tokio::time::timeout(Duration::from_secs(1), mid.kicked())
            .await
            .expect("told to leave by the higher one");
        drop(mid);
        let high = high.await.unwrap().unwrap();
        assert_eq!(high.replaced().unwrap().priority(), 50);
        assert!(a.take_over(wait, dj(90), Takeover::Higher).await.is_err());
    }

    /// Whatever the order in which they arrive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn of_many_at_once_the_highest_gets_the_mount() {
        for setting in [Takeover::Higher, Takeover::SameOrHigher] {
            for round in 0..100 {
                let m = mounts();
                let a = m.get("/a").unwrap();
                let all: Vec<_> = (1..=20u8)
                    .map(|i| {
                        let a = Arc::clone(&a);
                        // Another order each round.
                        let priority = (i * 7 + round) % 20 + 1;
                        tokio::spawn(async move {
                            let slot = a
                                .take_over(Duration::from_secs(3), dj(priority), setting)
                                .await
                                .ok()?;
                            let left =
                                tokio::time::timeout(Duration::from_millis(100), slot.kicked());
                            left.await.is_err().then_some((priority, slot))
                        })
                    })
                    .collect();
                let mut stayed = Vec::new();
                for one in all {
                    stayed.extend(one.await.unwrap());
                }
                let [(priority, _slot)] = &stayed[..] else {
                    panic!("{round}: {} sources", stayed.len())
                };
                assert_eq!(*priority, 20, "round {round}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_replaces_its_own_silent_connection() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let me = dj(50);
        let wait = Duration::from_secs(1);
        let old = a
            .take_over(wait, me.clone(), Takeover::Never)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_millis(2_500)).await;
        old.heard();
        tokio::time::advance(Duration::from_millis(2_500)).await;
        let two = a.take_over(wait, me.clone(), Takeover::Never).await;
        assert!(two.is_err(), "the other one is still sending");
        tokio::time::advance(Duration::from_millis(600)).await;
        assert!(a.take_over(wait, dj(99), Takeover::Never).await.is_err());
        let old = session(old);
        let new = a.take_over(wait, me, Takeover::Never).await.unwrap();
        assert_eq!(new.replaced().unwrap().priority(), 50);
        old.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn takeover_gives_up_if_the_source_does_not_leave() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let slot = a.take_source_slot().unwrap();
        slot.set_live(live_mp3());
        assert!(
            a.take_over(
                Duration::from_secs(1),
                Holder::Password,
                Takeover::SameOrHigher
            )
            .await
            .is_err()
        );
        assert!(a.is_live(), "the old source keeps the mount");
        // The kick it never waited for is not held against it later.
        assert!(
            tokio::time::timeout(Duration::from_secs(5), slot.kicked())
                .await
                .is_err(),
            "a given-up takeover does not end the session"
        );
        // A later takeover still kicks it.
        let a2 = Arc::clone(&a);
        let next = tokio::spawn(async move {
            a2.take_over(
                Duration::from_secs(1),
                Holder::Password,
                Takeover::SameOrHigher,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(1), slot.kicked())
            .await
            .expect("kicked by the new takeover");
        drop(slot);
        // The new source took it, then left without sending audio: off air.
        assert!(next.await.unwrap().is_ok());
        assert!(!a.is_live());
    }

    #[test]
    fn ring_caps_follow_the_buffer() {
        let cap = |buffer: &str| {
            let cfg = Config::parse(&format!(
                "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\nbuffer = \"{buffer}\"\nburst = \"0s\"\n"
            ))
            .unwrap();
            ring_limits(&cfg.mounts[0]).max_bytes
        };
        assert_eq!(cap("10s"), 12_500_000, "10 Mbit/s: hi-res FLAC fits");
        assert_eq!(
            cap("1999ms"),
            2_498_750,
            "rounded to the millisecond, not down to 1 s"
        );
        assert_eq!(cap("500ms"), 1_250_000, "at least 1 s worth");
    }

    fn chained() -> Mounts {
        let cfg = Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n\
             [[mount]]\npath = \"/a\"\nfallback = \"/b\"\n\
             [[mount]]\npath = \"/b\"\nfallback = \"/c\"\n\
             [[mount]]\npath = \"/c\"\n\
             [[mount]]\npath = \"/d\"\n",
        )
        .unwrap();
        Mounts::new(&cfg, &|_| None, || 0)
    }

    #[test]
    fn chains_follow_the_fallbacks_in_order() {
        let m = chained();
        let paths =
            |p: &str| -> Vec<String> { m.chain(p).iter().map(|r| r.path.to_string()).collect() };
        assert_eq!(paths("/a"), ["/a", "/b", "/c"]);
        assert_eq!(paths("/b"), ["/b", "/c"]);
        assert_eq!(paths("/d"), ["/d"]);
        assert!(m.chain("/nope").is_empty());
    }

    #[test]
    fn a_change_wakes_only_the_chains_that_contain_the_mount() {
        let m = chained();
        let mut rx: Vec<_> = ["/a", "/b", "/c", "/d"]
            .iter()
            .map(|p| m.get(p).unwrap().chain_changed())
            .collect();
        let woken = |rx: &mut Vec<watch::Receiver<u64>>| -> Vec<bool> {
            rx.iter_mut()
                .map(|r| {
                    let changed = r.has_changed().unwrap();
                    r.borrow_and_update();
                    changed
                })
                .collect()
        };
        let slot = m.get("/c").unwrap().take_source_slot().unwrap();
        slot.set_live(live_mp3());
        assert_eq!(
            woken(&mut rx),
            [true, true, true, false],
            "/c is in /a's and /b's chains"
        );
        drop(slot);
        assert_eq!(
            woken(&mut rx),
            [true, true, true, false],
            "going off air too"
        );
        let slot = m.get("/a").unwrap().take_source_slot().unwrap();
        slot.set_live(live_mp3());
        assert_eq!(
            woken(&mut rx),
            [true, false, false, false],
            "/a is only in its own"
        );
    }

    #[test]
    fn mount_clock_continues_across_sources() {
        let m = mounts();
        let a = m.get("/a").unwrap();
        let slot = a.take_source_slot().unwrap();
        slot.writer().unwrap().push(
            bytes::Bytes::from_static(b"x"),
            std::time::Duration::from_millis(50),
        );
        drop(slot);
        let slot = a.take_source_slot().unwrap();
        assert_eq!(
            slot.writer().unwrap().media_time(),
            std::time::Duration::from_millis(50)
        );
    }
}
