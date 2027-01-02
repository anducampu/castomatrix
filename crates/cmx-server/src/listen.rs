//! Listener connections: `GET`/`HEAD` on a mount (spec "Delivery outputs").
//!
//! The data loop is the hot path (spec "Data path"): wait on the ring, collect every pending
//! chunk as shared `Bytes` handles, send them with vectored writes, repeat. Nothing is copied
//! per listener and no lock is held while writing. A listener that is up to date is served by
//! [`group`], which does the same for many at once.

use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use cmx_core::ring::{Batch, RingReader};
use cmx_icy::interleave::IcyCursor;
use cmx_icy::request::{Method, RequestHead};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout};

pub(crate) mod group;

use group::{Member, SendNow};

use crate::admission::User;
use crate::conn::{Ctx, Listener, Peer};
use crate::denied::{Instead, Why};
use crate::metrics::Lane;
use crate::mounts::{Announced, ListenerSlot, LiveInfo, MountRuntime};
use crate::records::Stay;
use crate::relays::{Relay, Relays};
use crate::response::{self, IcyHeaders};
use crate::sessions::{Joined, Over, SessionGuard};
use crate::sockopt::{ListenerTuning, Tune};
use crate::wire::{Wire, write_all, write_all_vectored};

/// Most chunks taken per wake-up.
const MAX_BATCH: usize = 64;
/// How long a listener may take to read what is left when its source has gone.
const TAIL_WAIT: Duration = Duration::from_secs(5);
// `TCP_USER_TIMEOUT`: the kernel drops a peer that hasn't acknowledged data for this long.
const USER_TIMEOUT: Duration = Duration::from_secs(20);
/// Slow-client skips count towards `max_lag_skips` while each comes within this long of the
/// previous one: a listener that "lags repeatedly" (spec) is cut, one with a rare hiccup is not.
const LAG_WINDOW: Duration = Duration::from_secs(600);

const SAMPLE_EVERY: Duration = Duration::from_secs(1);

/// How long the first listener of a relay that runs on demand waits for its stream.
const DEMAND_WAIT: Duration = Duration::from_secs(10);

/// Why a listener session ended, for the log.
#[derive(Debug, Clone, Copy)]
pub(crate) enum End {
    SourceGone,
    SourceChanged,
    FallbackFormat,
    TooSlow,
    ClientClosed,
    WriteStalled,
    WriteError,
    MountRemoved,
    /// Through the API.
    Disconnected,
    LoggedOut,
    /// `session_ttl`, or its token has expired (`enforce_expiry`).
    TimeUp,
    /// `max_streams`.
    Replaced,
    /// `preview`, and `on_denied` can't go on on this connection.
    PreviewOver,
}

impl End {
    /// For programs.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::SourceGone => "source_gone",
            Self::SourceChanged => "source_changed",
            Self::FallbackFormat => "fallback_format",
            Self::TooSlow => "too_slow",
            Self::ClientClosed => "closed",
            Self::WriteStalled => "stalled",
            Self::WriteError => "write_error",
            Self::MountRemoved => "mount_removed",
            Self::Disconnected => "disconnected",
            Self::LoggedOut => "logged_out",
            Self::TimeUp => "time_up",
            Self::Replaced => "replaced",
            Self::PreviewOver => "preview_over",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::SourceGone => "source disconnected and no fallback is live",
            Self::SourceChanged => {
                "new source sends a stream this connection can't continue (reconnect)"
            }
            Self::FallbackFormat => "fallback sends another format (reconnect)",
            Self::TooSlow => "listener too slow (max_lag_skips reached)",
            Self::ClientClosed => "listener closed the connection",
            Self::WriteStalled => "write stalled (peer gone?)",
            Self::WriteError => "write error",
            Self::MountRemoved => "mount removed",
            Self::Disconnected => "disconnected by an operator",
            Self::LoggedOut => "its login is not valid any more",
            Self::TimeUp => "its time is up (session_ttl, or its token has expired)",
            Self::PreviewOver => "its preview is over",
            Self::Replaced => "its user started another stream (max_streams)",
        }
    }
}

/// A listener that has its response head and the start of its burst: from here it is served by
/// [`play`], on a shard.
pub(crate) struct Playing<S> {
    pub(crate) stream: S,
    ctx: Arc<Ctx>,
    /// The mount it asked for.
    mount: Arc<MountRuntime>,
    /// The mount it hears: `mount` or a fallback.
    playing_mount: Arc<MountRuntime>,
    /// What this connection is playing, to check a new source or a fallback against.
    playing: Arc<LiveInfo>,
    chain_changed: tokio::sync::watch::Receiver<u64>,
    /// The next chunk of `playing_mount` it needs.
    cursor: u64,
    icy: Option<IcyCursor>,
    fallback_override: bool,
    max_lag_skips: u32,
    /// Slow-client skips within `LAG_WINDOW` of each other; a calm spell starts the count again.
    skips: u32,
    /// [`seconds`], whole ones: this is memory per listener.
    last_skip: u32,
    /// Distance from live is sampled at most once per second (`/metrics`).
    next_sample: Instant,
    /// Taken from the ring (before `cursor`) but not written yet, ready for the wire: goes out
    /// before anything else. Nearly always empty.
    unwritten: Vec<Bytes>,
    slot: ListenerSlot,
    /// Who it is, and what will be known about its stay.
    pub(crate) stay: Stay,
}

impl<S> Playing<S> {
    /// The same listener on another kind of stream.
    pub(crate) fn try_map_stream<T, E>(
        self,
        f: impl FnOnce(S) -> Result<T, E>,
    ) -> Result<Playing<T>, E> {
        Ok(Playing {
            stream: f(self.stream)?,
            ctx: self.ctx,
            mount: self.mount,
            playing_mount: self.playing_mount,
            playing: self.playing,
            chain_changed: self.chain_changed,
            cursor: self.cursor,
            icy: self.icy,
            fallback_override: self.fallback_override,
            max_lag_skips: self.max_lag_skips,
            skips: self.skips,
            last_skip: self.last_skip,
            next_sample: self.next_sample,
            unwritten: self.unwritten,
            slot: self.slot,
            stay: self.stay,
        })
    }
}

/// Admits a listener and sends the response head and the first batch of its burst. Runs on the
/// control runtime, so that starting to play never queues behind a shard's work for the
/// listeners it has. `None`: refused, a `HEAD` request, or gone.
pub(crate) async fn begin<S>(mut request: Listener<S>) -> Option<Playing<S>>
where
    S: AsyncRead + Wire + Tune,
{
    loop {
        match begin_on(request).await {
            Ok(playing) => return Some(playing),
            // At most once: the other mount is public, and refuses nobody like this.
            Err(instead) => request = *instead?,
        }
    }
}

/// What is left of a request: stream, client, head, `hsts`, `https`, server.
type Back<S> = (S, Peer, RequestHead, Option<String>, bool, Arc<Ctx>);

/// For a listener whom `mount` refuses: its request for the mount that plays instead, or `None` after it
/// got the `refusal`.
async fn play_instead<S>(
    (mut stream, peer, head, hsts, https, ctx): Back<S>,
    mount: &Arc<MountRuntime>,
    why: Why,
    refusal: Vec<u8>,
) -> Option<Box<Listener<S>>>
where
    S: AsyncRead + Wire + Tune,
{
    match crate::denied::other(&ctx, mount, why, refusal, (peer, https)) {
        Ok((mount, why)) => Some(Box::new(Listener {
            stream,
            peer,
            head,
            mount,
            hsts,
            https,
            instead: Some(why),
            ctx,
        })),
        Err(r) => {
            reply(&mut stream, &r).await;
            None
        }
    }
}

/// The answer `r`, or what the mount said that it asked for first.
async fn refuse<S: AsyncWrite + Unpin>(
    stream: &mut S,
    instead: Option<Instead>,
    mut r: Vec<u8>,
    hsts: Option<&str>,
) {
    if let Some(instead) = instead {
        r = instead.refusal();
        if let Some(value) = hsts {
            r = crate::transport::with_header(r, "Strict-Transport-Security", value);
        }
    }
    reply(stream, &r).await;
}

/// [`begin`] on the mount that the request names. `Err`: not there; perhaps on another one.
async fn begin_on<S>(request: Listener<S>) -> Result<Playing<S>, Option<Box<Listener<S>>>>
where
    S: AsyncRead + Wire + Tune,
{
    let Listener {
        mut stream,
        peer,
        head,
        mount,
        hsts,
        https,
        instead,
        ctx,
    } = request;
    let (mount, user) = mount.into_parts();
    let version = head.version;
    let head_only = head.method == Method::Head;
    let path = &mount.path;
    // The listener's own settings come from the mount it asked for, whatever it plays. Only
    // what is needed later is kept past the handshake: the config would pin an old one after
    // a reload, and the request head is whatever size the client made it.
    let config = mount.config();
    let settings = &config.settings;
    let (fallback_override, max_lag_skips) = (settings.fallback_override, settings.max_lag_skips);
    // Subscribed before looking, so a change in between is not missed.
    let mut chain_changed = mount.chain_changed();
    chain_changed.borrow_and_update();
    let chain = ctx.mounts.chain(path);
    // Removed by a reload between the lookup and the subscription: the bump that would have
    // told us is already marked seen, so look.
    if mount.is_removed() {
        let r = response::simple(version, 404, "Not Found", &[], "not found\n", head_only);
        refuse(&mut stream, instead, r, hsts.as_deref()).await;
        return Err(None);
    }
    // It counts as a listener while it waits: that is what starts the relay.
    let global = (&ctx.listeners, ctx.cfg().limits.max_listeners);
    let on_demand = config.relay.as_ref().is_some_and(|r| r.on_demand);
    let mut slot = None;
    if on_demand && mount.live_info().is_none() {
        // Before a relay is started for nothing. What counts is the look below.
        let joined = Joined {
            address: peer.address(),
            player: head.header_str("user-agent"),
            counted: user.as_ref().and_then(|u| u.counted(&config)),
            ..Joined::default()
        };
        if !head_only && ctx.sessions.has_room(&joined).is_err() {
            let r = too_many(&head, &mount, peer, user.as_deref());
            let back = (stream, peer, head, hsts, https, ctx);
            return Err(play_instead(back, &mount, Why::TooMany, r).await);
        }
        slot = mount.admit_listener(global.0, global.1);
        if slot.is_some() {
            let mut live = mount.live();
            let _ = timeout(DEMAND_WAIT, live.wait_for(Option::is_some)).await;
        }
    }
    // A reload since it logged in, which may be as long ago as the wait.
    if mount.admits(user.as_ref()).is_none() {
        let r = crate::admission::Denied::Login.answer(&head, &config, false, https);
        let back = (stream, peer, head, hsts, https, ctx);
        return Err(play_instead(back, &mount, Why::Login, r).await);
    }
    let Some((at, info)) = pick(&chain, None, true) else {
        let r = response::simple(
            version,
            404,
            "Not Found",
            &[],
            "mount is not live\n",
            head_only,
        );
        refuse(&mut stream, instead, r, hsts.as_deref()).await;
        return Err(None);
    };
    let Some(slot) = slot.or_else(|| mount.admit_listener(global.0, global.1)) else {
        tracing::debug!(mount = %path, %peer, "listener refused: full");
        let r = response::simple(
            version,
            503,
            "Service Unavailable",
            &[("Retry-After", "30")],
            "too many listeners\n",
            head_only,
        );
        refuse(&mut stream, instead, r, hsts.as_deref()).await;
        return Err(None);
    };

    stream.tune_listener(&ListenerTuning {
        send_buffer: usize::try_from(settings.send_buffer.as_bytes()).unwrap_or(usize::MAX),
        notsent_lowat: u32::try_from(settings.notsent_lowat.as_bytes()).unwrap_or(u32::MAX),
        user_timeout: USER_TIMEOUT,
    });

    // ICY in-band metadata only when asked for and only on MP3/AAC (observed: never on Ogg).
    let wants_icy = head.header_str("icy-metadata") == Some("1");
    let icy_metaint = (wants_icy && info.icy).then_some(settings.metaint);
    // Mount config overrides what the source announced, which overrides the station name.
    let src = &info.source;
    let cfg = ctx.cfg();
    let announced = Announced::new(settings, src, &cfg.server.name);
    // Observed: VLC 3.0.20 opens a stream with an `icy-name` a second time, for its titles, and leaves the
    // login out. Over HTTPS it doesn't.
    let forgets_login = !https && !wants_icy && head.header("authorization").is_some();
    let icy = IcyHeaders {
        name: Some(announced.name).filter(|_| !forgets_login),
        genre: announced.genre,
        description: announced.description,
        url: announced.url,
        public: src.public,
        bitrate: src.bitrate,
        metaint: icy_metaint,
    };
    // The burst may not reach back into a previous source's audio. With a codec header (Ogg,
    // native FLAC) it also may not reach back before the current chain's first audio chunk,
    // and the header goes out first; otherwise a listener joining mid-stream could not decode
    // anything (spec "Metadata → Opus specifics"). Worked out
    // before the response head, which carries the stream position of the first audio byte.
    let playing_mount = Arc::clone(&chain[at]);
    let burst_start = playing_mount.ring().burst_start(settings.burst.as_std());
    let mut reader = playing_mount
        .ring()
        .reader_at(burst_start.max(info.earliest()));
    // Timed titles (spec "Metadata → Timing"): where this listener starts, and its session.
    let start_ms = reader
        .cursor_media_time()
        .unwrap_or_else(|| playing_mount.ring().stats().media_time)
        .as_millis();
    let start_ms = u64::try_from(start_ms).unwrap_or(u64::MAX);
    let session = head
        .query
        .as_deref()
        .map(cmx_icy::query::parse)
        .and_then(|pairs| {
            cmx_icy::query::get(&pairs, "session")
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(str::to_owned)
        })
        .filter(|id| crate::sessions::valid_id(id))
        .or_else(|| user.as_ref()?.session().map(str::to_owned))
        .unwrap_or_else(crate::sessions::new_id);
    // Timed titles hold on the mount the listener asked for: its events carry that mount's
    // clock. Starting on a fallback (another clock), the player gets no start time and shows
    // events as they arrive.
    let on_requested = Arc::ptr_eq(&playing_mount, &mount);
    let start = start_ms.to_string();
    let mut extra = vec![("Castomatrix-Session", session.as_str())];
    if on_requested {
        extra.insert(0, ("Castomatrix-Start-Time", start.as_str()));
    }
    extra.extend(hsts.as_deref().map(|v| ("Strict-Transport-Security", v)));
    let preview = user.as_ref().and_then(|u| u.preview());
    let why = instead.as_ref().map(|i| i.why().as_str());
    // A relay that forgot its login must not pass on the minute, and the message after it.
    let why = why.or(preview.map(|_| "preview"));
    extra.extend(why.map(|why| (crate::denied::HEADER, why)));
    let head_bytes = response::listener_head(
        version,
        &info.content_type,
        &icy,
        &response::http_date(std::time::SystemTime::now()),
        &extra,
    );
    if head_only {
        reply(&mut stream, head_bytes.as_bytes()).await;
        return Err(None);
    }
    let mut limit = user.as_ref().and_then(|u| u.time_left(&config));
    if let Some(p) = preview {
        let times = config.preview();
        let started = times.and_then(|(length, every)| ctx.previews.start(p, length, every));
        let Some((left, new)) = started else {
            let r = crate::admission::Denied::Login.answer(&head, &config, false, https);
            drop((slot, reader));
            let back = (stream, peer, head, hsts, https, ctx);
            return Err(play_instead(back, &mount, Why::Login, r).await);
        };
        let begun = &mount.metrics().previews;
        begun.fetch_add(u64::from(new), Ordering::Relaxed);
        limit = Some(left);
    }
    let joined = Joined {
        start_ms: on_requested.then_some(start_ms),
        address: peer.address(),
        player: head.header_str("user-agent"),
        user: user.as_ref().and_then(|u| u.name()),
        listen_key: user.as_ref().and_then(|u| u.listen_key()),
        limit,
        client: user.as_ref().and_then(|u| u.client()),
        counted: user.as_ref().and_then(|u| u.counted(&config)),
        https,
        preview: preview.is_some(),
    };
    let Ok((guard, nudge)) = ctx.sessions.enter(&session, path, &joined) else {
        let r = too_many(&head, &mount, peer, user.as_deref());
        // Its place is free before it takes one on the other mount: there is a limit for all together.
        drop((slot, reader));
        let back = (stream, peer, head, hsts, https, ctx);
        return Err(play_instead(back, &mount, Why::TooMany, r).await);
    };
    if !nudge.is_empty() {
        let replaced = &mount.metrics().streams_replaced;
        replaced.fetch_add(nudge.len() as u64, Ordering::Relaxed);
    }
    // From here on there will be a record of it. Until it plays, it can only go away.
    let mut stay = Stay {
        session: guard,
        sent: 0,
        preview: user.as_ref().is_some_and(|u| u.preview().is_some()),
        user,
        peer,
        end: Some(End::ClientClosed),
        told: None,
    };
    for path in nudge {
        ctx.mounts.nudge_chain(&path);
    }
    if let Some(instead) = instead {
        instead.played();
    }
    drop((head, start, cfg, config, hsts, session));
    if write_all(&mut stream, head_bytes.as_bytes(), &stay.session)
        .await
        .is_err()
    {
        return Err(None);
    }
    drop(head_bytes);
    if let Some(h) = &info.header {
        if write_all(&mut stream, &h.bytes, &stay.session)
            .await
            .is_err()
        {
            return Err(None);
        }
        stay.sent += h.bytes.len() as u64;
        mount
            .metrics()
            .add_egress(Lane::CONTROL, h.bytes.len() as u64);
    }
    let mut icy = icy_metaint.map(IcyCursor::new);
    let mut cursor = reader.cursor();
    let from = reader.cursor_media_time();
    let mut out: Vec<Bytes> = Vec::new();
    // Anything but chunks (nothing buffered yet, or skipped already) is left to `play`, which
    // looks at the same place again.
    if let Some(Batch::Chunks(_)) = reader.try_batch(&mut out, MAX_BATCH) {
        cursor = reader.cursor();
        if let Some(from) = from {
            let live = playing_mount.ring().stats().media_time;
            mount.metrics().distance.observe(live.saturating_sub(from));
        }
        let mut wire = Vec::new();
        let to_write = on_the_wire(&mut out, &mut wire, icy.as_mut(), &playing_mount);
        let before = stay.sent;
        let written =
            write_all_vectored(&mut stream, to_write, &stay.session, &mut stay.sent).await;
        mount
            .metrics()
            .add_egress(Lane::CONTROL, stay.sent - before);
        if written.is_err() {
            return Err(None);
        }
    }
    let name = stay.user.as_ref().and_then(|u| u.name());
    tracing::debug!(mount = %path, playing = %playing_mount.path, %peer, user = name, "listener connected");
    stay.end = None;
    stay.began(ctx.mounts.webhooks(), path);
    Ok(Playing {
        stream,
        ctx,
        playing_mount,
        playing: info,
        chain_changed,
        cursor,
        icy,
        fallback_override,
        max_lag_skips,
        skips: 0,
        last_skip: 0,
        next_sample: Instant::now() + SAMPLE_EVERY,
        unwritten: Vec::new(),
        slot,
        stay,
        mount,
    })
}

/// A listener and what its connection holds until it is closed. In an allocation of its own, so
/// that whoever serves it can pass it on as a pointer.
pub(crate) struct Seated<S, H> {
    // In this order: the connection is closed first.
    pub(crate) listener: Playing<S>,
    pub(crate) _held: H,
}

/// Why a listener's own task is done with it.
enum Done {
    Ended(End),
    /// It has everything the relay's ring holds: the group goes on with it.
    InStep(Arc<Relay>),
}

impl From<End> for Done {
    fn from(end: End) -> Self {
        Self::Ended(end)
    }
}

fn log_end<S>(l: &mut Playing<S>, end: End) {
    l.stay.end = Some(end);
    let user = l.stay.user.as_ref().and_then(|u| u.name());
    tracing::debug!(mount = %l.mount.path, peer = %l.stay.peer, user, reason = end.as_str(),
        bytes = l.stay.sent, "listener disconnected");
}

/// Serves a listener that [`begin`] started, or that left its group, until it is in step with
/// its mount or ends. `relays` are the shard's.
///
/// Every listener on a task keeps this future, so its size is memory per listener. Not an
/// `async fn`, which would store its arguments twice.
#[allow(clippy::manual_async_fn)]
pub(crate) fn play<S, H>(
    mut seated: Box<Seated<S, H>>,
    relays: Arc<Relays>,
) -> impl Future<Output = ()>
where
    Seated<S, H>: Member + 'static,
    S: Wire + SendNow,
{
    async move {
        let l = &mut seated.listener;
        match play_alone(l, &relays).await {
            // No await in between: see `group::join`.
            Done::InStep(relay) => group::join(&relay, seated),
            Done::Ended(end) => close(l, end).await,
        }
    }
}

async fn close<S: Wire>(l: &mut Playing<S>, end: End) {
    log_end(l, end);
    let wait = match end {
        // It may be one that takes nothing.
        End::Disconnected | End::LoggedOut | End::TimeUp | End::Replaced | End::PreviewOver => {
            Duration::from_millis(300)
        }
        _ => Duration::from_secs(1),
    };
    let _ = timeout(wait, l.stream.shutdown()).await;
}

/// Why a listener that was told to leave has to.
fn told<S>(l: &Playing<S>) -> End {
    match l.stay.session.over() {
        Some(Over::Time) => End::TimeUp,
        Some(Over::Replaced) => End::Replaced,
        Some(Over::Preview) => End::PreviewOver,
        None => End::Disconnected,
    }
}

/// Takes note of what changed, and looks whether the listener may still be here. Together, so that a
/// change that shut it out can't be taken note of and forgotten.
fn may_stay<S: Wire>(l: &mut Playing<S>) -> bool {
    l.chain_changed.borrow_and_update();
    match l.mount.admits(l.stay.user.as_ref()) {
        Some(user) => {
            l.stay.user = user;
            true
        }
        None => false,
    }
}

/// Until it ends, or is in step and can go on in a group.
async fn play_alone<S>(l: &mut Playing<S>, relays: &Arc<Relays>) -> Done
where
    S: Wire,
{
    let mut relay = relays.get(&l.playing_mount);
    let mut reader = relay.ring.reader_at(l.cursor);
    // What the group could not send. In a group nothing may be waiting.
    if !l.unwritten.is_empty() || l.stream.has_unsent() {
        let mut rest = std::mem::take(&mut l.unwritten);
        let before = l.stay.sent;
        // Boxed: rare, and in place it would make every listener's future bigger.
        let written = Box::pin(async {
            write_all_vectored(&mut l.stream, &mut rest, &l.stay.session, &mut l.stay.sent).await
        })
        .await;
        drop(rest);
        if let Err(end) = after_write(l, before, written, relays) {
            return end.into();
        }
    }

    loop {
        if l.stay.session.is_cut() {
            return told(l).into();
        }
        // Up to date, nothing to look into, and the mount is there: nothing left to do alone.
        if reader.lag() == 0
            && reader.is_open()
            && matches!(l.chain_changed.has_changed(), Ok(false))
            && !l.stay.session.is_called()
        {
            l.cursor = reader.cursor();
            return Done::InStep(relay);
        }
        let before = reader.cursor();
        // Due for a sample: where this listener is, before the next batch is sent.
        let sample_from = if Instant::now() >= l.next_sample {
            reader.cursor_media_time()
        } else {
            None
        };
        // One wait: the shard ring's, which passes on the mount ring's nudges. A change in the
        // fallback chain (a source arriving or leaving, a reload) nudges every ring of the
        // chain, and the check below sees it first. Not also awaiting the chain's channel saves
        // a registration under a lock every listener shares, on every chunk (`BENCHMARKS.md`
        // 2026-11-23).
        let next = reader.next_with(|reader, open| {
            if open && (l.chain_changed.has_changed().unwrap_or(true) || l.stay.session.is_called())
            {
                return Some((Batch::Interrupted, Vec::new()));
            }
            if open && reader.lag() == 0 {
                return None;
            }
            let mut out = relays.buffer();
            let batch = reader.try_batch(&mut out, MAX_BATCH);
            if let Some(batch @ Batch::Chunks(_)) = batch {
                return Some((batch, out));
            }
            relays.put_buffer(out);
            batch.map(|b| (b, Vec::new()))
        });
        let (batch, mut out) = next.await.unwrap_or((Batch::Closed, Vec::new()));
        match batch {
            Batch::Interrupted => {
                if l.stay.session.is_cut() {
                    return told(l).into();
                }
                if l.chain_changed.has_changed().is_err() {
                    return End::MountRemoved.into();
                }
                if !may_stay(l) {
                    return End::LoggedOut.into();
                }
                // The change can be seen before the relay has copied what the source pushed
                // just before it.
                relay.ring.refresh();
                if l.mount.is_removed() {
                    return End::MountRemoved.into();
                }
                let mut chain = l.ctx.mounts.chain(&l.mount.path);
                // The source is gone and another mount goes on: its last audio first, with the page
                // that ends an Ogg stream. No time limit but that of each write, and only what
                // is there now: a new source may be adding to it.
                if reader.lag() > 0
                    && l.playing_mount.live_info().is_none()
                    && pick(&chain, None, true).is_some()
                {
                    let before = l.stay.sent;
                    let end = relay.ring.stats().head;
                    // Boxed: rare, and in place it would make every listener's future bigger.
                    let written = Box::pin(send_tail(
                        &mut l.stream,
                        &mut reader,
                        end,
                        l.icy.as_mut(),
                        &l.stay.session,
                        &mut l.stay.sent,
                    ))
                    .await;
                    if let Err(end) = after_write(l, before, written, relays) {
                        return end.into();
                    }
                    // That can have taken a while: may it still be here, and what plays now?
                    if !may_stay(l) {
                        return End::LoggedOut.into();
                    }
                    relay.ring.refresh();
                    if l.mount.is_removed() {
                        return End::MountRemoved.into();
                    }
                    chain = l.ctx.mounts.chain(&l.mount.path);
                }
                // Where the playing mount is in the (possibly rebuilt) chain, if still in it.
                let mut at = chain.iter().position(|m| Arc::ptr_eq(m, &l.playing_mount));
                // Not earlier: kept across a wait, this would be memory for every listener.
                let moved = match relocate(l) {
                    Ok(moved) => moved,
                    Err(end) => return end.into(),
                };
                if moved {
                    chain = l.ctx.mounts.chain(&l.mount.path);
                    // The first that is live, not the fallback it may hear. If it hears that one
                    // already, it goes on where it is.
                    at = pick(&chain, None, true)
                        .map(|(i, _)| i)
                        .filter(|&i| Arc::ptr_eq(&chain[i], &l.playing_mount));
                }
                let Some((next_at, next)) = pick(&chain, at, l.fallback_override) else {
                    // The source's last audio is in the ring already: send it first.
                    let before = l.stay.sent;
                    // Boxed: rare, and in place it would make every listener's future bigger.
                    let _ = Box::pin(timeout(
                        TAIL_WAIT,
                        send_tail(
                            &mut l.stream,
                            &mut reader,
                            u64::MAX,
                            l.icy.as_mut(),
                            &l.stay.session,
                            &mut l.stay.sent,
                        ),
                    ))
                    .await;
                    l.mount
                        .metrics()
                        .add_egress(relays.lane, l.stay.sent - before);
                    return End::SourceGone.into();
                };
                if Some(next_at) == at {
                    // Same mount: a takeover or a new Ogg chain (its header is in the ring).
                    if !Arc::ptr_eq(&l.playing, &next) && !can_continue(&l.playing, &next) {
                        return End::SourceChanged.into();
                    }
                    l.playing = next;
                    continue;
                }
                if !can_continue(&l.playing, &next) {
                    tracing::info!(mount = %l.mount.path, from = %l.playing_mount.path,
                        to = %chain[next_at].path, peer = %l.stay.peer,
                        "fallback sends another format; closing the listener so it reconnects");
                    return End::FallbackFormat.into();
                }
                // Switch at the new mount's live edge: the player still has buffered audio,
                // and replaying older audio would only add delay. A stream header goes first.
                tracing::debug!(mount = %l.mount.path, from = %l.playing_mount.path,
                    to = %chain[next_at].path, peer = %l.stay.peer, "listener moved");
                let closing = closing(&relay, reader.cursor(), &l.playing);
                if let Some(h) = &l.playing.header {
                    l.playing_mount.left_chain(h.audio_start);
                }
                l.playing_mount = Arc::clone(&chain[next_at]);
                l.playing = next;
                relay = relays.get(&l.playing_mount);
                let live_edge = relay.ring.reader().cursor();
                reader = relay.ring.reader_at(live_edge.max(l.playing.earliest()));
                let header = l.playing.header.as_ref().map(|h| h.bytes.clone());
                let mut first: Vec<Bytes> = closing.into_iter().chain(header).collect();
                if !first.is_empty() {
                    let before = l.stay.sent;
                    // Boxed: rare, and in place it would make every listener's future bigger.
                    let written = Box::pin(async {
                        write_all_vectored(
                            &mut l.stream,
                            &mut first,
                            &l.stay.session,
                            &mut l.stay.sent,
                        )
                        .await
                    })
                    .await;
                    if let Err(end) = after_write(l, before, written, relays) {
                        return end.into();
                    }
                }
                if let Some(cursor) = l.icy.as_mut() {
                    cursor.switch_stream();
                }
            }
            Batch::Chunks(_) => {
                // Distance from live: audio the mount has that this listener had not been
                // sent yet when the batch was taken (the burst, or a slow client's backlog).
                if let Some(at) = sample_from {
                    l.next_sample = Instant::now() + SAMPLE_EVERY;
                    let live = relay.ring.stats().media_time;
                    l.mount.metrics().distance.observe(live.saturating_sub(at));
                }
                // With ICY, the chunks cut around metadata blocks go into this second buffer.
                let mut wire = if l.icy.is_some() {
                    relays.buffer()
                } else {
                    Vec::new()
                };
                let to_write = on_the_wire(&mut out, &mut wire, l.icy.as_mut(), &l.playing_mount);
                let before = l.stay.sent;
                let written =
                    write_all_vectored(&mut l.stream, to_write, &l.stay.session, &mut l.stay.sent)
                        .await;
                relays.put_buffer(out);
                relays.put_buffer(wire);
                if let Err(end) = after_write(l, before, written, relays) {
                    return end.into();
                }
            }
            Batch::Lagged { skipped, resume_at } => {
                let now = seconds();
                l.skips = skip_count(l.skips, l.last_skip, now);
                l.last_skip = now;
                l.mount.metrics().add_skip(relays.lane);
                tracing::debug!(mount = %l.mount.path, peer = %l.stay.peer, skipped, skips = l.skips, "slow listener skipped forward");
                if l.skips > l.max_lag_skips {
                    return End::TooSlow.into();
                }
                // If the skip jumped over a chain's header chunk (at `audio_start - 1`),
                // the listener never got that chain's headers: send them now.
                let current = l.playing_mount.live_info();
                if let Some(h) = current.as_ref().and_then(|i| i.header.as_ref())
                    && before < h.audio_start
                    && resume_at >= h.audio_start
                {
                    if write_all(&mut l.stream, &h.bytes, &l.stay.session)
                        .await
                        .is_err()
                    {
                        return End::WriteStalled.into();
                    }
                    l.stay.sent += h.bytes.len() as u64;
                    l.mount
                        .metrics()
                        .add_egress(relays.lane, h.bytes.len() as u64);
                }
            }
            Batch::Closed => return End::MountRemoved.into(),
        }
    }
}

/// Counts what a write of audio sent (`before`: the listener's total until then) and says how
/// the session ended if it failed. Not part of an `async fn` with the write: that would keep its
/// arguments in every listener's task once more.
fn after_write<S>(
    l: &Playing<S>,
    before: u64,
    written: io::Result<()>,
    relays: &Relays,
) -> Result<(), End> {
    l.mount
        .metrics()
        .add_egress(relays.lane, l.stay.sent - before);
    written.map_err(|e| match write_error(&e) {
        End::Disconnected => told(l),
        end => end,
    })
}

fn write_error(e: &io::Error) -> End {
    match e.kind() {
        io::ErrorKind::TimedOut => End::WriteStalled,
        // From `Patience`.
        io::ErrorKind::ConnectionAborted => End::Disconnected,
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => End::ClientClosed,
        _ => End::WriteError,
    }
}

/// The buffers to write for the chunks in `out`: `out` itself, or with ICY `wire`, filled with
/// the chunks cut around metadata blocks. One title per batch: its block is shared, nothing is
/// encoded here.
fn on_the_wire<'a>(
    out: &'a mut Vec<Bytes>,
    wire: &'a mut Vec<Bytes>,
    icy: Option<&mut IcyCursor>,
    playing: &MountRuntime,
) -> &'a mut Vec<Bytes> {
    let Some(cursor) = icy else {
        return out;
    };
    let meta = playing.metadata();
    let current = meta.as_ref().map(|m| (m.seq, &m.icy_block));
    for chunk in out.iter() {
        cursor.push(chunk, current, wire);
    }
    wire
}

/// Whether the listener can go on with the mount `to` on this connection, and may. If there is room is seen
/// when it takes a place.
fn can_go<S>(l: &Playing<S>, to: &MountRuntime, https: bool) -> bool {
    let config = to.config();
    let preview = l.stay.user.as_ref().is_some_and(|u| u.preview().is_some());
    crate::transport::admits(&config.settings, l.stay.peer.address())
        && crate::transport::carries(&config, https)
        && !(preview && config.is_private())
        && to.admits(l.stay.user.as_ref()).is_some()
        && pick(&l.ctx.mounts.chain(&to.path), None, true)
            .is_some_and(|(_, next)| can_continue(&l.playing, &next))
}

/// Makes the listener one of another mount, if it was asked to go there and can: that one sends what
/// this connection can go on with, has room, and is for this client. Else it stays where it is. After a
/// preview it goes to the `on_denied` mount like that, or has to leave.
fn relocate<S>(l: &mut Playing<S>) -> Result<bool, End> {
    if l.stay.session.preview_is_over() && l.stay.user.is_some() {
        return after_preview(l).map(|()| true);
    }
    if l.stay.session.preview_is_over() {
        // A reload has made the mount public, and it is a listener like any other.
        l.stay.session.after_preview(None);
    }
    let Some((to, https)) = l.stay.session.destination() else {
        return Ok(false);
    };
    let to = l.ctx.mounts.get(&to);
    let Some(to) = to.filter(|to| can_go(l, to, https) && l.slot.go_to(to)) else {
        l.stay.session.stays();
        return Ok(false);
    };
    let was = l.stay.record("moved");
    if !l.stay.session.goes_to(&to.path) {
        l.slot.go_back(&l.mount);
        return Ok(false);
    }
    tracing::debug!(from = %l.mount.path, to = %to.path, peer = %l.stay.peer, "listener moved by an operator");
    l.stay.moved(was, l.ctx.mounts.webhooks(), &to.path);
    settle(l, to);
    Ok(true)
}

fn after_preview<S>(l: &mut Playing<S>) -> Result<(), End> {
    let https = l.stay.session.https();
    let config = l.mount.config();
    let to = config.denied_mount().and_then(|to| l.ctx.mounts.get(to));
    let to = to
        .filter(|to| can_go(l, to, https) && l.slot.go_to(to))
        .ok_or(End::PreviewOver)?;
    let was = l.stay.record("moved");
    if !l.stay.session.after_preview(Some(&to.path)) {
        l.slot.go_back(&l.mount);
        return Err(told(l));
    }
    let played = &l.mount.metrics().denied_played[Why::Login as usize];
    played.fetch_add(1, Ordering::Relaxed);
    tracing::debug!(from = %l.mount.path, to = %to.path, peer = %l.stay.peer, "preview over, listener moved");
    l.stay.moved(was, l.ctx.mounts.webhooks(), &to.path);
    settle(l, to);
    Ok(())
}

/// The listener has a place on the mount `to` and is one of its listeners from now on.
fn settle<S>(l: &mut Playing<S>, to: Arc<MountRuntime>) {
    let config = to.config();
    l.fallback_override = config.settings.fallback_override;
    l.max_lag_skips = config.settings.max_lag_skips;
    l.chain_changed = to.chain_changed();
    // Once more: a reload may have come between looking and subscribing.
    l.chain_changed.mark_changed();
    if let Some(user) = to.admits(l.stay.user.as_ref()) {
        l.stay.user = user;
    }
    l.mount = to;
}

/// The mount of `chain` a listener should play: the first live one. With `fallback_override`
/// off, a listener already on a live mount (`current`) stays there instead of moving back up.
/// `None`: nothing in the chain is live.
fn pick(
    chain: &[Arc<MountRuntime>],
    current: Option<usize>,
    fallback_override: bool,
) -> Option<(usize, Arc<LiveInfo>)> {
    if !fallback_override
        && let Some(i) = current
        && let Some(info) = chain.get(i).and_then(|m| m.live_info())
    {
        return Some((i, info));
    }
    chain
        .iter()
        .enumerate()
        .find_map(|(i, m)| m.live_info().map(|info| (i, info)))
}

/// True if a connected listener can go on from `from` to `to` on the same connection: same
/// `Content-Type` and ICY framing, and either no codec header (MP3, AAC, opaque) or Ogg, where
/// a new chain's header pages are valid mid-stream. A second native FLAC `fLaC` header is not,
/// and neither is a codec change: those listeners reconnect and start cleanly.
fn can_continue(from: &LiveInfo, to: &LiveInfo) -> bool {
    from.content_type == to.content_type
        && from.icy == to.icy
        && from.subtype == to.subtype
        && match (&from.header, &to.header) {
            (None, None) => true,
            (Some(_), Some(h)) => h.bytes.starts_with(b"OggS"),
            _ => false,
        }
}

/// The page that ends the Ogg stream of a listener who leaves a mount, unless it has ended: its source may be on air still.
/// `cursor`: the next chunk the listener would get.
fn closing(relay: &Relay, cursor: u64, playing: &LiveInfo) -> Option<Bytes> {
    let header = playing.header.as_ref()?;
    let last = cursor.checked_sub(1)?;
    let mut sent = Vec::new();
    let got = relay.ring.reader_at(last).try_batch(&mut sent, 1);
    if last >= header.audio_start
        && let (Some(Batch::Chunks(_)), Some(chunk)) = (got, sent.first())
    {
        return cmx_ogg::closing_page(chunk, true);
    }
    // It has only the headers, or is so late that its last chunk is gone from the ring.
    cmx_ogg::closing_page(&header.bytes, false)
}

/// Sends the chunks before `end` that the listener has not had yet, with no change of title: the
/// mount has cleared its own by then, and what plays next has another.
async fn send_tail<S: Wire>(
    stream: &mut S,
    reader: &mut RingReader,
    end: u64,
    mut icy: Option<&mut IcyCursor>,
    session: &SessionGuard,
    sent: &mut u64,
) -> io::Result<()> {
    loop {
        let left = end.saturating_sub(reader.cursor());
        let max = usize::try_from(left).map_or(MAX_BATCH, |n| n.min(MAX_BATCH));
        let mut out = Vec::new();
        if max == 0 {
            return Ok(());
        }
        let Some(Batch::Chunks(_)) = reader.try_batch(&mut out, max) else {
            return Ok(());
        };
        if let Some(cursor) = icy.as_mut() {
            let mut wire = Vec::new();
            for chunk in &out {
                cursor.push(chunk, None, &mut wire);
            }
            out = wire;
        }
        write_all_vectored(stream, &mut out, session, sent).await?;
    }
}

/// The time in seconds, from the first time this is asked.
fn seconds() -> u32 {
    static BEGAN: LazyLock<Instant> = LazyLock::new(Instant::now);
    let passed = Instant::now().saturating_duration_since(*BEGAN);
    u32::try_from(passed.as_secs()).unwrap_or(u32::MAX)
}

/// The skip count after a skip at `now`, the previous one having been at `last` ([`seconds`]).
fn skip_count(skips: u32, last: u32, now: u32) -> u32 {
    let calm = u64::from(now.saturating_sub(last)) > LAG_WINDOW.as_secs();
    if calm { 1 } else { skips.saturating_add(1) }
}

/// `429` for a user who has as many streams as they may. Not `401`: the login was right, and a browser would
/// ask for the password again.
fn too_many(head: &RequestHead, mount: &MountRuntime, peer: Peer, user: Option<&User>) -> Vec<u8> {
    tracing::debug!(mount = %mount.path, user = user.and_then(User::name), key = user.and_then(User::listen_key),
        %peer, "listener refused: too many streams of this user");
    let refused = &mount.metrics().streams_refused;
    refused.fetch_add(1, Ordering::Relaxed);
    response::simple(
        head.version,
        429,
        "Too Many Requests",
        &[("Retry-After", &crate::streams::QUIET.to_string())],
        "this login plays on as many devices as it may\n",
        false,
    )
}

async fn reply<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) {
    let _ = timeout(Duration::from_secs(5), async {
        stream.write_all(bytes).await?;
        stream.shutdown().await
    })
    .await;
}

#[cfg(test)]
impl<S> Playing<S> {
    /// As if it came from elsewhere with `unwritten` still to send and `skips` just counted.
    pub(crate) fn coming_with(mut self, unwritten: Vec<Bytes>, skips: u32) -> Self {
        self.unwritten = unwritten;
        self.skips = skips;
        self.last_skip = seconds();
        self
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;
    use crate::wire::LISTENER_STALL;

    /// A writer that accepts at most `max` bytes per call, to exercise partial writes.
    struct Trickle {
        got: Vec<u8>,
        max: usize,
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = buf.len().min(self.max);
            self.got.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut budget = self.max;
            let mut n = 0;
            for b in bufs {
                let take = b.len().min(budget);
                self.got.extend_from_slice(&b[..take]);
                n += take;
                budget -= take;
                if budget == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(n))
        }
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Wire for Trickle {}

    #[tokio::test]
    async fn vectored_writes_survive_partial_writes() {
        let parts: Vec<Bytes> = (0..100u8)
            .map(|i| Bytes::from(vec![i; 37 + usize::from(i)]))
            .collect();
        let expected: Vec<u8> = parts.iter().flat_map(|b| b.to_vec()).collect();
        for max in [1, 7, 64, 1000, 100_000] {
            let mut bufs = parts.clone();
            let mut w = Trickle {
                got: Vec::new(),
                max,
            };
            write_all_vectored(&mut w, &mut bufs, LISTENER_STALL, &mut 0)
                .await
                .unwrap();
            assert_eq!(w.got, expected, "max {max}");
        }
    }

    #[test]
    fn skips_count_only_close_together() {
        assert_eq!(skip_count(0, 0, 5000), 1);
        assert_eq!(skip_count(1, 5000, 5060), 2);
        assert_eq!(skip_count(2, 5060, 5120), 3);
        // A calm spell longer than the window starts again.
        assert_eq!(skip_count(3, 5000, 5660), 1);
        assert_eq!(
            skip_count(3, 5000, 5600),
            4,
            "the window's edge still counts"
        );
    }

    /// Empty chunks (anywhere, or only empty ones) are not a dead peer.
    #[tokio::test]
    async fn empty_buffers_are_skipped() {
        let e = Bytes::new;
        for (parts, want) in [
            (vec![e()], &b""[..]),
            (vec![e(), e()], b""),
            (vec![Bytes::from_static(b"ab"), e()], b"ab"),
            (
                vec![
                    e(),
                    Bytes::from_static(b"ab"),
                    e(),
                    Bytes::from_static(b"c"),
                    e(),
                ],
                b"abc",
            ),
        ] {
            for max in [1, 2, 100] {
                let mut bufs = parts.clone();
                let mut w = Trickle {
                    got: Vec::new(),
                    max,
                };
                write_all_vectored(&mut w, &mut bufs, LISTENER_STALL, &mut 0)
                    .await
                    .unwrap();
                assert_eq!(w.got, want, "max {max}");
            }
        }
    }
}
