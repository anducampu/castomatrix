//! Relay pull (`[mount.relay]`): mounts that take their stream from another
//! server. One task per such mount, on the control runtime like encoders' connections.
//!
//! The task connects as a listener, reads the answer's head, and from there the stream goes
//! through the same [`Session`] as an encoder's. When the connection breaks, it keeps the
//! mount's source slot for `reconnect_grace`, so that the mount stays on air and nobody is
//! disconnected; and it tries again for ever.
//!
//! With `on_demand` it connects when the first listener comes, and disconnects some time after
//! the last one left.
//!
//! An encoder that publishes to the mount always gets it. The relay then waits, and takes the
//! mount back, still on air, once the encoder leaves.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use cmx_audit::{self as audit, Record};
use cmx_core::config::{Config, RelayConfig, RelayUrl};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

mod dial;

pub(crate) use dial::{Authorities, fetch};
use dial::{Failure, Settings, Upstream, dial};

use crate::conn::Ctx;
use crate::mounts::{Kicked, MountRuntime, SourceSlot};
use crate::session::{End, Session};

/// First wait before a retry; doubled each time, up to [`MAX_RETRY`].
const MIN_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);
/// After this long on air, the next retry is a first one again: soon enough for a second break
/// right after an outage to stay within `reconnect_grace`.
const STEADY: Duration = Duration::from_secs(10);
/// How long a relay that runs on demand goes on without listeners.
pub(crate) const LINGER: Duration = Duration::from_secs(30);

/// The running relays, by mount path. Dropping it ends them.
pub(crate) struct Pulls {
    linger: Duration,
    authorities: Arc<Authorities>,
    running: HashMap<String, Pull>,
    tasks: JoinSet<()>,
}

struct Pull {
    mount: Arc<MountRuntime>,
    /// The task ends when this is dropped.
    settings: watch::Sender<Settings>,
}

impl Pulls {
    /// `linger`: [`LINGER`], less in tests.
    pub(crate) fn new(authorities: Authorities, linger: Duration) -> Self {
        Self {
            linger,
            authorities: Arc::new(authorities),
            running: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    /// Brings the relays in line with `cfg` (at the start and on a reload), after the mounts. One
    /// whose own settings are the same goes on undisturbed. `env` looks up passwords.
    pub(crate) fn apply(
        &mut self,
        ctx: &Arc<Ctx>,
        cfg: &Config,
        env: &dyn Fn(&str) -> Option<String>,
    ) {
        self.authorities.forget();
        while self.tasks.try_join_next().is_some() {}
        let mut before = std::mem::take(&mut self.running);
        for m in &cfg.mounts {
            let (Some(relay), Some(mount)) = (&m.relay, ctx.mounts.get(&m.path)) else {
                continue;
            };
            let relay = Settings::new(relay, env);
            // The same path can be a new mount.
            let same = before
                .remove(&m.path)
                .filter(|p| Arc::ptr_eq(&p.mount, &mount));
            let pull = match same {
                Some(pull) => {
                    pull.settings.send_if_modified(|s| {
                        let changed = *s != relay;
                        if changed {
                            *s = relay;
                        }
                        changed
                    });
                    pull
                }
                None => {
                    let (settings, rx) = watch::channel(relay);
                    let task = Task {
                        linger: self.linger,
                        authorities: Arc::clone(&self.authorities),
                        ctx: Arc::clone(ctx),
                        mount: Arc::clone(&mount),
                        settings: rx,
                        held: None,
                        until: None,
                        retry: MIN_RETRY,
                        trouble: None,
                        recorded: None,
                    };
                    self.tasks.spawn(task.run());
                    Pull { mount, settings }
                }
            };
            self.running.insert(m.path.clone(), pull);
        }
    }
}

impl Pulls {
    /// Ends every relay, and waits until their ends are in the audit log.
    pub(crate) async fn stop(mut self) {
        self.tasks.shutdown().await;
    }
}

struct Task {
    linger: Duration,
    authorities: Arc<Authorities>,
    ctx: Arc<Ctx>,
    mount: Arc<MountRuntime>,
    settings: watch::Receiver<Settings>,
    /// The mount's source slot: while the stream plays, and for the grace after it.
    held: Option<SourceSlot>,
    /// When the grace ends; `None` while there is none.
    until: Option<Instant>,
    /// The next wait.
    retry: Duration,
    /// Since when there is no stream.
    trouble: Option<Instant>,
    /// For the audit log, from its first audio until it gives the mount up.
    recorded: Option<crate::audit::OnAir>,
}

/// How a wait of the relay ended.
enum Event<T> {
    Done(T),
    /// An encoder took the mount.
    Encoder,
    /// A reload changed the relay's settings.
    Settings,
    /// The relay or its mount was removed.
    Stop,
    /// It runs on demand, and nobody listens.
    Unwanted,
}

async fn at(when: Option<Instant>) {
    match when {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

async fn kicked(slot: &Option<SourceSlot>) -> Kicked {
    match slot {
        Some(s) => s.kicked().await,
        None => std::future::pending().await,
    }
}

impl Task {
    async fn run(mut self) {
        let mount = Arc::clone(&self.mount);
        let _claim = mount.claim_for_relay();
        loop {
            let settings = self.settings.borrow_and_update().clone();
            let relay = &settings.relay;
            let authorities = Arc::clone(&self.authorities);
            if self.held.is_none() {
                // Not while an encoder has the mount.
                let turn = tokio::select! {
                    turn = mount.relay_turn() => turn,
                    changed = self.settings.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        continue;
                    }
                };
                if let Some(slot) = turn {
                    // An encoder just left. Its listeners wait for us.
                    self.keep(slot, relay);
                }
            }
            if relay.on_demand && mount.listeners() == 0 {
                self.release();
                self.start_over();
                tokio::select! {
                    () = mount.wanted() => {}
                    changed = self.settings.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        // `changed` marks them as seen: from here they would go unread.
                        continue;
                    }
                }
                // An encoder may have come meanwhile.
                if mount.is_source_connected() {
                    continue;
                }
            }
            let event = match self.meanwhile(dial(&settings, &authorities)).await {
                Event::Done(Ok(upstream)) => self.play(relay, upstream).await,
                Event::Done(Err(failure)) => Event::Done(failure),
                Event::Encoder => Event::Encoder,
                Event::Settings => Event::Settings,
                Event::Stop => Event::Stop,
                Event::Unwanted => Event::Unwanted,
            };
            let event = match event {
                Event::Done(failure) => {
                    let wait = self.failed(&relay.url, &failure);
                    self.meanwhile(sleep(wait)).await
                }
                Event::Encoder => Event::Encoder,
                Event::Settings => Event::Settings,
                Event::Stop => Event::Stop,
                Event::Unwanted => Event::Unwanted,
            };
            match event {
                Event::Done(()) => {}
                Event::Stop => return,
                Event::Settings => self.start_over(),
                Event::Unwanted => {
                    tracing::info!(mount = %mount.path, "relay stopped: nobody listens");
                }
                Event::Encoder => {
                    self.start_over();
                    tracing::info!(mount = %mount.path, "relay paused: an encoder has the mount");
                }
            }
        }
    }

    fn start_over(&mut self) {
        self.retry = MIN_RETRY;
        self.trouble = None;
    }

    /// Runs `work`, with the mount kept on air until the grace ends.
    async fn meanwhile<T>(&mut self, work: impl Future<Output = T>) -> Event<T> {
        let mut work = std::pin::pin!(work);
        loop {
            tokio::select! {
                biased;
                changed = self.settings.changed() => {
                    return if changed.is_ok() { Event::Settings } else { Event::Stop };
                }
                why = kicked(&self.held) => {
                    self.release();
                    return if why == Kicked::MountRemoved { Event::Stop } else { Event::Encoder };
                }
                () = at(self.until) => {
                    tracing::info!(mount = %self.mount.path, "relay not back within reconnect_grace: the mount goes off air");
                    self.release();
                }
                done = &mut work => return Event::Done(done),
            }
        }
    }

    /// Keeps the mount on air for the grace.
    fn keep(&mut self, slot: SourceSlot, relay: &RelayConfig) {
        if !relay.reconnect_grace.is_zero() {
            self.held = Some(slot);
            self.until = Some(Instant::now() + relay.reconnect_grace.as_std());
        } else {
            self.recorded = None;
        }
    }

    /// Gives the mount up: it goes off air, unless an encoder is taking it.
    fn release(&mut self) {
        self.held = None;
        self.until = None;
        self.recorded = None;
    }

    /// Notes a failure and returns how long to wait. Only the first one in a row is a warning.
    fn failed(&mut self, url: &RelayUrl, failure: &Failure) -> Duration {
        self.mount.metrics().relay.failed(failure.kind());
        // Not all at once, when the server they all pull from comes back.
        let half = self.retry / 2;
        let ms = u64::try_from(half.as_millis()).unwrap_or(u64::MAX);
        let wait = half + Duration::from_millis(crate::sse::jitter_ms(ms));
        self.retry = (self.retry * 2).min(MAX_RETRY);
        let retry_ms = wait.as_millis() as u64;
        let mount = &self.mount.path;
        if self.trouble.is_none() {
            self.trouble = Some(Instant::now());
            tracing::warn!(%mount, %url, reason = %failure, retry_ms, "relay has no stream; it keeps trying");
        } else {
            tracing::debug!(%mount, %url, reason = %failure, retry_ms, "relay still has no stream");
        }
        wait
    }

    fn on_air(&mut self, url: &RelayUrl) {
        self.until = None;
        self.mount.metrics().relay.on_air(true);
        if self.recorded.is_none() {
            let mut started = Record::new(audit::Event::RelayStarted)
                .on(&self.mount.path)
                .by(audit::Who::new(audit::Kind::Relay));
            started.url = Some(url.to_string());
            let audit = &self.ctx.audit;
            self.recorded = Some(audit.on_air(started, audit::Event::RelayStopped));
        }
        let mount = &self.mount.path;
        match self.trouble.take() {
            Some(since) => {
                let down_ms = since.elapsed().as_millis() as u64;
                tracing::info!(%mount, %url, down_ms, "relay has its stream again");
            }
            None => tracing::info!(%mount, %url, "relay on air"),
        }
    }

    /// Plays `upstream` on the mount until it ends. `Done`: why it did.
    async fn play(&mut self, relay: &RelayConfig, mut upstream: Upstream) -> Event<Failure> {
        // A title set through the API holds until the relay connects again: a session of a relay
        // can last for months.
        let (slot, explicit_before) = match self.held.take() {
            Some(slot) => (slot, self.mount.explicit_updates()),
            None => {
                let Some(slot) = self.mount.take_relay_slot() else {
                    // An encoder came meanwhile.
                    return Event::Encoder;
                };
                let before = slot.explicit_before();
                (slot, before)
            }
        };
        let Some(writer) = slot.writer() else {
            return Event::Stop;
        };
        self.ctx.metrics.relays.fetch_add(1, Ordering::Relaxed);
        let head = &upstream.head;
        let mut session = Session::of_relay(&self.mount, head, upstream.metaint, explicit_before);
        let mut live = self.mount.live();
        live.borrow_and_update();
        // Since when its audio is on air.
        let mut since = None;
        let ctx = Arc::clone(&self.ctx);
        let event = {
            let (stream, pending) = (&mut upstream.stream, &mut upstream.pending);
            let run = session.run(stream, pending, None, &slot, writer, &ctx);
            let mut run = std::pin::pin!(run);
            loop {
                tokio::select! {
                    biased;
                    // First: `run` can go on air and end in one go.
                    _ = live.changed(), if since.is_none() => {
                        since = Some(Instant::now());
                        self.on_air(&relay.url);
                    }
                    end = &mut run => break match end {
                        End::MountRemoved => Event::Stop,
                        End::TakenOver => Event::Encoder,
                        end => Event::Done(Failure::Ended(end)),
                    },
                    changed = self.settings.changed() => {
                        break if changed.is_ok() { Event::Settings } else { Event::Stop };
                    }
                    () = self.mount.unwanted(self.linger), if relay.on_demand => {
                        break Event::Unwanted;
                    }
                    () = at(self.until), if since.is_none() => {
                        break Event::Done(Failure::NoAudio);
                    }
                }
            }
        };
        if since.is_none() && live.has_changed().unwrap_or(false) {
            since = Some(Instant::now());
            self.on_air(&relay.url);
        }
        self.mount.metrics().relay.on_air(false);
        session.finish(writer);
        let s = session.summary();
        tracing::debug!(
            mount = %self.mount.path,
            codec = s.codec,
            bytes = s.bytes,
            frames = s.frames,
            audio_ms = s.audio_ms,
            junk = s.dropped.junk,
            tag_bytes = s.dropped.tags,
            bad_pages = s.dropped.bad_pages,
            "relay connection ended"
        );
        if since.is_some_and(|t| t.elapsed() >= STEADY) {
            self.retry = MIN_RETRY;
        }
        match (&event, since) {
            (Event::Stop | Event::Encoder | Event::Unwanted, _)
            | (Event::Done(Failure::NoAudio), _) => {
                drop(slot);
                self.release();
            }
            (_, Some(_)) => self.keep(slot, relay),
            // Nothing was heard, and what was on air before may still have some grace.
            (_, None) if self.until.is_some() => self.held = Some(slot),
            (_, None) => {}
        }
        event
    }
}
