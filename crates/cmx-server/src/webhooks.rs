//! Webhooks (`[[webhook]]`): a station's website is told what happens on its mounts, with signed requests
//! (docs/SPEC.md "Receiving metadata").
//!
//! - Nothing waits for a website: what happens goes into a queue of limited length, and a task of its own sends
//!   it. Over the limit the oldest go, and the next request says how many.
//! - One request at a time for each [`Lane`]: one for listeners, one for everything else.
//!   What happens meanwhile goes together into the next one.
//! - At least once, in order: a request is repeated until it is answered, with the same event IDs.
//! - Neither the secret nor the query of an address is ever logged.

mod signature;
mod stays;

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use cmx_audit::{Session, time};
use cmx_core::config::{Config, WebhookConfig, WebhookEvent};
use serde_json::json;
use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, timeout};

use crate::http_client::{Authorities, Client, Failure};
use crate::mounts::{LiveInfo, MetaState};
use stays::{Counted, Flood, Verdict};

/// Titles and mounts going on and off air that wait, for one webhook.
const TITLES: usize = 1000;
/// Listeners who came or left, at least. There is room for all of them leaving at once.
const STAYS: usize = 20_000;
/// Events in one request, and bytes.
const BATCH: usize = 500;
const MAX_BODY: usize = 1024 * 1024;
/// For a request and the status of its answer.
const LIMIT: Duration = Duration::from_secs(10);
/// The waits after a failure; the last one again and again.
const WAITS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(300),
];
/// How often events are sent that the website doesn't want.
const UNWANTED: u32 = 5;
/// How long events are sent to a website that isn't there.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// The same trouble is logged at most this often.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// What happened.
#[derive(Debug)]
enum What {
    Title(Arc<str>, Arc<MetaState>),
    OnAir(Arc<str>, Arc<LiveInfo>),
    OffAir(Arc<str>),
    Started(Box<Session>),
    Ended(Box<Session>),
    Counted(Counted),
}

impl What {
    fn name(&self) -> &'static str {
        match self {
            Self::Title(..) => "metadata",
            Self::OnAir(..) => "on_air",
            Self::OffAir(_) => "off_air",
            Self::Started(_) => "session_started",
            Self::Ended(_) => "session_ended",
            Self::Counted(_) => "sessions_counted",
        }
    }

    fn is_of_listeners(&self) -> bool {
        matches!(self, Self::Started(_) | Self::Ended(_) | Self::Counted(_))
    }

    /// As JSON.
    fn data(&self) -> String {
        match self {
            Self::Title(mount, t) => t.event_v1(mount, &t.at_rfc3339()).to_json(),
            Self::OnAir(mount, live) => {
                let mut data = json!({"mount": **mount, "content_type": live.content_type});
                if let Some(codec) = live.subtype {
                    data["codec"] = codec.into();
                }
                if let Some(kbps) = live.source.bitrate {
                    data["bitrate_kbps"] = kbps.into();
                }
                data.to_string()
            }
            Self::OffAir(mount) => json!({"mount": **mount}).to_string(),
            Self::Started(s) => stays::json(s, false),
            Self::Ended(s) => stays::json(s, true),
            Self::Counted(c) => {
                let since = time::format(c.since);
                json!({"mount": *c.mount, "since": since, "count": c.count}).to_string()
            }
        }
    }
}

#[derive(Debug)]
struct Event {
    /// No other event has it, on any server.
    id: String,
    /// Unix milliseconds.
    at: u64,
    since: Instant,
    what: What,
}

impl Event {
    fn new(what: What) -> Self {
        Self {
            id: crate::sessions::new_id(),
            at: time::now(),
            since: Instant::now(),
            what,
        }
    }

    fn json(&self) -> String {
        json_event(&self.id, self.what.name(), self.at, &self.what.data())
    }
}

/// `data` is JSON, and nothing else needs escaping.
fn json_event(id: &str, name: &str, at: u64, data: &str) -> String {
    let at = time::format(at);
    format!(r#"{{"id":"{id}","event":"{name}","at":"{at}","data":{data}}}"#)
}

/// Events thrown away, by name.
type Lost = BTreeMap<&'static str, u64>;

/// What goes in one request.
struct Batch {
    body: String,
    events: usize,
    /// What the website misses without this request.
    lost: Lost,
    /// When the youngest of them happened.
    since: Instant,
}

/// Events that wait for each other, and for no others.
#[derive(Debug, Default)]
struct Lane {
    queue: Mutex<Queue>,
    /// In the request on its way.
    sending: AtomicUsize,
    wake: Notify,
    /// When trouble was last logged; `None`: the last request was fine.
    trouble: Mutex<Option<Instant>>,
}

#[derive(Debug, Default)]
struct Queue {
    events: VecDeque<Arc<Event>>,
    lost: Lost,
}

impl Lane {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns how many had to go for it.
    fn push(&self, event: Arc<Event>, most: usize) -> u64 {
        let mut queue = self.lock();
        queue.events.push_back(event);
        let mut gone = 0;
        while queue.events.len() > most {
            let Some(old) = queue.events.pop_front() else {
                break;
            };
            *queue.lost.entry(old.what.name()).or_default() += 1;
            gone += 1;
        }
        drop(queue);
        self.wake.notify_one();
        gone
    }

    fn waiting(&self) -> usize {
        // In this order: what moves from one to the other is counted.
        let queued = self.lock().events.len();
        queued + self.sending.load(Ordering::Acquire)
    }

    /// The next request, if anything waits.
    fn take(&self, webhook: &str) -> Option<Batch> {
        let mut batch = {
            let mut queue = self.lock();
            let since = queue.events.front()?.since;
            // One at least. Before it has left the queue: see `waiting`.
            self.sending.store(1, Ordering::Release);
            Batch {
                body: format!(r#"{{"v":1,"webhook":"{webhook}","events":["#),
                events: 0,
                lost: std::mem::take(&mut queue.lost),
                since,
            }
        };
        if !batch.lost.is_empty() {
            let count: u64 = batch.lost.values().sum();
            let data = json!({"count": count, "events": batch.lost}).to_string();
            let id = crate::sessions::new_id();
            batch.body += &json_event(&id, "events_lost", time::now(), &data);
        }
        while batch.events < BATCH {
            let Some(event) = self.lock().events.pop_front() else {
                break;
            };
            // Written without the lock: who tells us something waits for that.
            let json = event.json();
            if batch.events > 0 && batch.body.len() + json.len() > MAX_BODY {
                self.lock().events.push_front(event);
                break;
            }
            if !batch.body.ends_with('[') {
                batch.body.push(',');
            }
            batch.body += &json;
            batch.events += 1;
            batch.since = event.since;
            *batch.lost.entry(event.what.name()).or_default() += 1;
            self.sending.store(batch.events, Ordering::Release);
        }
        batch.body += "]}";
        Some(batch)
    }

    async fn next(&self, webhook: &str) -> Batch {
        loop {
            if let Some(batch) = self.take(webhook) {
                return batch;
            }
            self.wake.notified().await;
        }
    }

    fn fine(&self, webhook: &str) {
        let mut trouble = self.trouble.lock().unwrap_or_else(PoisonError::into_inner);
        if trouble.take().is_some() {
            tracing::info!(webhook, "the webhook takes events again");
        }
    }

    fn give_up(&self, batch: Batch) {
        let mut queue = self.lock();
        for (name, n) in batch.lost {
            *queue.lost.entry(name).or_default() += n;
        }
    }
}

/// How a webhook is set up now.
struct Settings {
    config: WebhookConfig,
    secret: String,
    client: Client,
}

/// One `[[webhook]]`.
pub(crate) struct Hook {
    settings: RwLock<Arc<Settings>>,
    titles: Lane,
    stays: Lane,
    pub(crate) sent: AtomicU64,
    pub(crate) lost: AtomicU64,
    tasks: Mutex<Vec<AbortHandle>>,
}

impl Hook {
    fn settings(&self) -> Arc<Settings> {
        Arc::clone(&self.settings.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Events that wait, also those in a request on its way.
    pub(crate) fn waiting(&self) -> usize {
        self.titles.waiting() + self.stays.waiting()
    }

    /// `stays`: how many events of listeners may wait.
    fn push(&self, event: &Arc<Event>, stays: usize) {
        let (lane, most) = if event.what.is_of_listeners() {
            (&self.stays, stays)
        } else {
            (&self.titles, TITLES)
        };
        let gone = lane.push(Arc::clone(event), most);
        if gone > 0 {
            self.lost.fetch_add(gone, Ordering::Relaxed);
        }
    }

    fn stop(&self) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        for t in tasks.drain(..) {
            t.abort();
        }
    }

    /// Sends a request until it is taken, or not worth it any more.
    async fn deliver(&self, lane: &Lane, batch: Batch, pace: &Pace) {
        let (mut failed, mut unwanted) = (0, 0);
        loop {
            // Looked up each time: a reload may have brought another address.
            let settings = self.settings();
            let (error, after) = match attempt(&settings, &batch.body, pace.limit()).await {
                Ok(_) => {
                    self.sent.fetch_add(batch.events as u64, Ordering::Relaxed);
                    lane.fine(&settings.config.name);
                    return;
                }
                Err(r) => {
                    unwanted += u32::from(r.unwanted);
                    (r.error, r.after)
                }
            };
            failed += 1;
            let wait = next_try(failed, unwanted, batch.since.elapsed(), after);
            self.say(lane, &settings, &error, batch.events, wait.is_none());
            let Some(wait) = wait else {
                self.lost.fetch_add(batch.events as u64, Ordering::Relaxed);
                lane.give_up(batch);
                return;
            };
            pace.wait(wait).await;
        }
    }

    fn say(&self, lane: &Lane, settings: &Settings, error: &str, events: usize, lost: bool) {
        let now = Instant::now();
        let mut trouble = lane.trouble.lock().unwrap_or_else(PoisonError::into_inner);
        if !lost && trouble.is_some_and(|t| now - t < LOG_EVERY) {
            return;
        }
        *trouble = Some(now);
        let (webhook, url) = (&settings.config.name, &settings.config.url);
        if lost {
            tracing::warn!(%webhook, %url, error, events, "the webhook didn't take events; they are thrown away");
        } else {
            let waiting = self.waiting();
            tracing::warn!(%webhook, %url, error, waiting, "the webhook didn't take events; trying again");
        }
    }
}

/// Why events were not taken.
struct Refusal {
    error: String,
    status: Option<u16>,
    /// The website answers, and doesn't want them. Else it may work later.
    unwanted: bool,
    /// When, as the website says.
    after: Option<Duration>,
}

/// What came of a test.
pub(crate) struct Tested {
    pub(crate) status: Option<u16>,
    pub(crate) error: Option<String>,
    pub(crate) took: Duration,
}

async fn attempt(settings: &Settings, body: &str, limit: Duration) -> Result<u16, Refusal> {
    let signature = signature::header(&settings.secret, time::now() / 1000, body);
    let headers = format!("Content-Type: application/json\r\n{signature}");
    let answer = settings.client.tell(&headers, body.as_bytes());
    let trouble = |error: String| Refusal {
        error,
        status: None,
        unwanted: false,
        after: None,
    };
    let head = match timeout(limit, answer).await {
        Ok(Ok(head)) => head,
        Ok(Err(e)) => return Err(trouble(e.to_string())),
        Err(_) => return Err(trouble(Failure::Timeout.to_string())),
    };
    if (200..300).contains(&head.status) {
        return Ok(head.status);
    }
    let unwanted = !matches!(head.status, 408 | 429 | 500..);
    let after = head.header_str("retry-after").filter(|_| !unwanted);
    let after = after.and_then(|s| s.trim().parse().ok());
    Err(Refusal {
        error: format!("status {}", head.status),
        status: Some(head.status),
        unwanted,
        after: after.map(Duration::from_secs),
    })
}

/// How long to wait after failure number `failed`, of which `unwanted` were a clear no, with events that are
/// `age` old. `None`: no more.
fn next_try(
    failed: usize,
    unwanted: u32,
    age: Duration,
    after: Option<Duration>,
) -> Option<Duration> {
    let [first, .., last] = WAITS;
    if unwanted >= UNWANTED || age >= KEEP {
        return None;
    }
    let own = WAITS.get(failed.saturating_sub(1)).copied().unwrap_or(last);
    Some(after.map_or(own, |a| a.clamp(first, last)))
}

/// How fast everything goes: faster in tests, and when the server stops.
#[derive(Clone)]
struct Pace {
    faster: u32,
    stopping: watch::Receiver<bool>,
}

impl Pace {
    fn limit(&self) -> Duration {
        if self.faster > 1 {
            Duration::from_secs(1)
        } else {
            LIMIT
        }
    }

    async fn wait(&self, wait: Duration) {
        // Not all at the same moment.
        let chance = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0);
        let permille = 900 + u32::try_from(chance % 200).unwrap_or(0);
        let wait = wait * permille / 1000 / self.faster;
        let mut stopping = self.stopping.clone();
        if *stopping.borrow() {
            return sleep(wait.min(Duration::from_secs(1))).await;
        }
        // Once more, then, while there is time.
        let _ = timeout(wait, stopping.wait_for(|s| *s)).await;
    }
}

const OF_LISTENERS: &[WebhookEvent] = &[WebhookEvent::SessionStarted, WebhookEvent::SessionEnded];

/// A stay that webhooks are told of. In an allocation of its own: most listeners have none.
pub(crate) struct Told(Box<Telling>);

struct Telling {
    id: String,
    webhooks: Arc<Webhooks>,
}

impl Told {
    /// Of the stay, in all events and in its record.
    pub(crate) fn id(&self) -> &str {
        &self.0.id
    }

    pub(crate) fn started(&self, session: Session) {
        let mount = session.mount.clone();
        let what = || What::Started(Box::new(session));
        let kinds = &[WebhookEvent::SessionStarted];
        self.0.webhooks.tell(&mount, kinds, what);
    }

    pub(crate) fn ended(&self, session: &Session) {
        let what = || What::Ended(Box::new(session.clone()));
        let kinds = &[WebhookEvent::SessionEnded];
        self.0.webhooks.tell(&session.mount, kinds, what);
    }
}

impl std::fmt::Debug for Told {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Told({})", self.id())
    }
}

/// All webhooks.
pub(crate) struct Webhooks {
    hooks: RwLock<Vec<Arc<Hook>>>,
    authorities: OnceLock<Arc<Authorities>>,
    faster: AtomicU32,
    stopping: watch::Sender<bool>,
    /// Events of listeners that may wait, for each.
    most_stays: AtomicUsize,
    flood: Flood,
}

impl Default for Webhooks {
    fn default() -> Self {
        Self {
            hooks: RwLock::default(),
            authorities: OnceLock::new(),
            faster: AtomicU32::new(1),
            stopping: watch::Sender::new(false),
            most_stays: AtomicUsize::new(STAYS),
            flood: Flood::default(),
        }
    }
}

impl std::fmt::Debug for Webhooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Webhooks({})", self.all().len())
    }
}

impl Webhooks {
    /// What `https://` addresses are checked against. Before the first [`Self::apply`].
    pub(crate) fn trust(&self, authorities: &Arc<Authorities>) {
        let _ = self.authorities.set(Arc::clone(authorities));
    }

    /// Waits so many times shorter (for tests).
    pub(crate) fn hurry(&self, faster: u32) {
        self.faster.store(faster.max(1), Ordering::Relaxed);
    }

    /// Takes over the settings in `cfg`, at the start and on a reload. What waits for a webhook whose name is
    /// still there is sent to where it is now. `env` looks up secrets.
    pub(crate) fn apply(&self, cfg: &Config, env: &dyn Fn(&str) -> Option<String>) {
        let Some(authorities) = self.authorities.get() else {
            return;
        };
        let stays = STAYS.max(cfg.limits.max_listeners.saturating_add(1000));
        self.most_stays.store(stays, Ordering::Relaxed);
        let mut hooks = self.hooks.write().unwrap_or_else(PoisonError::into_inner);
        let mut before = std::mem::take(&mut *hooks);
        for config in &cfg.webhooks {
            let Some(secret) = env(&config.secret_env).filter(|s| !s.is_empty()) else {
                tracing::warn!(webhook = %config.name, "the webhook is off: its secret is not set");
                continue;
            };
            let old = before
                .iter()
                .position(|h| h.settings().config.name == config.name);
            let old = old.map(|i| before.swap_remove(i));
            if let Some(h) = &old
                && let s = h.settings()
                && s.config == *config
                && s.secret == secret
            {
                hooks.extend(old);
                continue;
            }
            let settings = Arc::new(Settings {
                config: config.clone(),
                secret,
                client: Client::new(config.url.clone(), Arc::clone(authorities)),
            });
            if let Some(h) = old {
                *h.settings.write().unwrap_or_else(PoisonError::into_inner) = settings;
                hooks.push(h);
            } else {
                hooks.push(self.start(settings));
            }
        }
        for gone in before {
            gone.stop();
            let (webhook, events) = (&gone.settings().config.name, gone.waiting());
            tracing::info!(%webhook, events, "webhook removed, with the events that waited for it");
        }
    }

    fn start(&self, settings: Arc<Settings>) -> Arc<Hook> {
        let hook = Arc::new(Hook {
            settings: RwLock::new(settings),
            titles: Lane::default(),
            stays: Lane::default(),
            sent: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            tasks: Mutex::default(),
        });
        let pace = Pace {
            faster: self.faster.load(Ordering::Relaxed),
            stopping: self.stopping.subscribe(),
        };
        let lanes: [fn(&Hook) -> &Lane; 2] = [|h| &h.titles, |h| &h.stays];
        let tasks = lanes.map(|lane| {
            let (h, pace) = (Arc::clone(&hook), pace.clone());
            let send = async move {
                let (name, lane) = (h.settings().config.name.clone(), lane(&h));
                loop {
                    let batch = lane.next(&name).await;
                    h.deliver(lane, batch, &pace).await;
                    lane.sending.store(0, Ordering::Release);
                }
            };
            tokio::spawn(send).abort_handle()
        });
        *hook.tasks.lock().unwrap_or_else(PoisonError::into_inner) = tasks.into();
        hook
    }

    /// Sends an event to this webhook at once, past all that waits, and only once. `None`: it is off.
    pub(crate) async fn test(&self, name: &str) -> Option<Tested> {
        let (_, hook) = self.all().into_iter().find(|(n, _)| n == name)?;
        let settings = hook.settings();
        let WebhookConfig { events, mounts, .. } = &settings.config;
        let data = json!({"events": events, "mounts": mounts}).to_string();
        let event = json_event(&crate::sessions::new_id(), "test", time::now(), &data);
        let body = format!(r#"{{"v":1,"webhook":"{name}","events":[{event}]}}"#);
        let began = Instant::now();
        let answer = attempt(&settings, &body, LIMIT).await;
        let (status, error) = match answer {
            Ok(status) => (Some(status), None),
            Err(r) => (r.status, Some(r.error)),
        };
        let took = began.elapsed();
        Some(Tested {
            status,
            error,
            took,
        })
    }

    /// Each with its name, as in the config.
    pub(crate) fn all(&self) -> Vec<(String, Arc<Hook>)> {
        let hooks = self.hooks.read().unwrap_or_else(PoisonError::into_inner);
        let named = |h: &Arc<Hook>| (h.settings().config.name.clone(), Arc::clone(h));
        hooks.iter().map(named).collect()
    }

    fn wants(hook: &Hook, mount: &str, kinds: &[WebhookEvent]) -> bool {
        let c = &hook.settings().config;
        kinds.iter().any(|k| c.events.contains(k)) && c.mounts.iter().any(|m| m.contains(mount))
    }

    /// `what` is only made if anybody wants to know of one of `kinds`.
    fn tell(&self, mount: &str, kinds: &[WebhookEvent], what: impl FnOnce() -> What) {
        let hooks = self.hooks.read().unwrap_or_else(PoisonError::into_inner);
        let mut wanted = hooks.iter().filter(|h| Self::wants(h, mount, kinds));
        let Some(first) = wanted.next() else { return };
        let event = Arc::new(Event::new(what()));
        for hook in std::iter::once(first).chain(wanted) {
            hook.push(&event, self.most_stays.load(Ordering::Relaxed));
        }
    }

    /// A new title, or the end of one.
    pub(crate) fn title(&self, mount: &Arc<str>, state: &Arc<MetaState>) {
        self.tell(mount, &[WebhookEvent::Metadata], || {
            What::Title(Arc::clone(mount), Arc::clone(state))
        });
    }

    /// The mount sends something else now: `None`, nothing. `before`: what it sent until now.
    pub(crate) fn live(
        &self,
        mount: &Arc<str>,
        before: Option<&Arc<LiveInfo>>,
        now: Option<&Arc<LiveInfo>>,
    ) {
        match (before, now) {
            (None, Some(live)) => self.tell(mount, &[WebhookEvent::OnAir], || {
                What::OnAir(Arc::clone(mount), Arc::clone(live))
            }),
            (Some(_), None) => self.tell(mount, &[WebhookEvent::OffAir], || {
                What::OffAir(Arc::clone(mount))
            }),
            _ => {}
        }
    }

    /// A listener from `ip` began to listen to `mount`. `None`: nobody is told of it, also not when they leave.
    pub(crate) fn began(self: &Arc<Self>, mount: &Arc<str>, ip: Option<IpAddr>) -> Option<Told> {
        {
            let hooks = self.hooks.read().unwrap_or_else(PoisonError::into_inner);
            if !hooks.iter().any(|h| Self::wants(h, mount, OF_LISTENERS)) {
                return None;
            }
        }
        self.tell_counted(self.minute());
        match self.flood.look(ip, mount) {
            Verdict::Tell => {
                return Some(Told(Box::new(Telling {
                    id: crate::sessions::new_id(),
                    webhooks: Arc::clone(self),
                })));
            }
            Verdict::Count => {}
            Verdict::CountFirst => {
                let (all, minute) = (Arc::clone(self), self.minute());
                tokio::spawn(async move {
                    sleep(minute).await;
                    all.tell_counted(minute);
                });
            }
        }
        None
    }

    fn minute(&self) -> Duration {
        stays::MINUTE / self.faster.load(Ordering::Relaxed)
    }

    /// Says how many stays were only counted, if `minute` is over.
    fn tell_counted(&self, minute: Duration) {
        for counted in self.flood.over(minute) {
            let mount = Arc::clone(&counted.mount);
            self.tell(&mount, OF_LISTENERS, || What::Counted(counted));
        }
    }

    /// The server stops: sends what waits, for `limit` at most.
    pub(crate) async fn settle(&self, limit: Duration) {
        self.tell_counted(Duration::ZERO);
        self.stopping.send_replace(true);
        let hooks = self.all();
        let waiting = || hooks.iter().map(|(_, h)| h.waiting()).sum::<usize>();
        let all = async {
            while waiting() > 0 {
                sleep(Duration::from_millis(10)).await;
            }
        };
        if timeout(limit, all).await.is_err() {
            let events = waiting();
            tracing::warn!(
                events,
                "stopping before the webhooks took all events; they are lost"
            );
        }
        for (_, hook) in &hooks {
            hook.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn off_air(mount: &str) -> Arc<Event> {
        Arc::new(Event::new(What::OffAir(mount.into())))
    }

    fn read(batch: &Batch) -> Vec<serde_json::Value> {
        let all: serde_json::Value = serde_json::from_str(&batch.body).unwrap();
        assert_eq!((&all["v"], &all["webhook"]), (&1.into(), &"w".into()));
        all["events"].as_array().unwrap().clone()
    }

    #[test]
    fn the_oldest_go_and_the_next_request_says_so() {
        let lane = Lane::default();
        assert!(lane.take("w").is_none());
        let gone: u64 = (0..1203)
            .map(|i| lane.push(off_air(&format!("/{i}")), 1000))
            .sum();
        assert_eq!((gone, lane.waiting()), (203, 1000));
        let first = lane.take("w").unwrap();
        let events = read(&first);
        assert_eq!((first.events, events.len()), (500, 501));
        assert_eq!(events[0]["event"], "events_lost");
        assert_eq!(
            events[0]["data"],
            json!({"count": 203, "events": {"off_air": 203}})
        );
        assert_eq!(events[1]["data"]["mount"], "/203");
        assert_eq!(events[500]["data"]["mount"], "/702");
        assert_eq!(lane.waiting(), 1000, "also those on their way");

        // Given up: then these are missing too, and the ones that they told of.
        lane.give_up(first);
        let second = read(&lane.take("w").unwrap());
        assert_eq!(second[0]["data"]["count"], 703);
        assert_eq!(second[1]["data"]["mount"], "/703");
        assert_eq!(second.len(), 501);
        assert!(lane.take("w").is_none(), "a loss alone is no request");
    }

    #[test]
    fn a_request_has_a_limited_size() {
        let lane = Lane::default();
        for _ in 0..3 {
            lane.push(off_air(&format!("/{}", "x".repeat(MAX_BODY / 2))), 1000);
        }
        for left in [2, 1, 0] {
            let batch = lane.take("w").unwrap();
            assert_eq!((batch.events, lane.lock().events.len()), (1, left));
            read(&batch);
        }
    }

    #[test]
    fn how_long_it_is_tried() {
        let s = Duration::from_secs;
        let waits: Vec<_> = (1..=7)
            .map(|n| next_try(n, 0, s(60), None).unwrap().as_secs())
            .collect();
        assert_eq!(waits, [1, 5, 30, 120, 300, 300, 300]);
        assert_eq!(next_try(9, 4, s(60), None), Some(s(300)));
        assert_eq!(next_try(5, 5, s(60), None), None);
        assert_eq!(next_try(300, 0, s(24 * 3600), None), None);
        // The website's own wish, within limits.
        for (says, waits) in [(0, 1), (77, 77), (86_400, 300)] {
            assert_eq!(next_try(1, 0, s(60), Some(s(says))), Some(s(waits)));
        }
    }
}
