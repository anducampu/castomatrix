//! The audit log in the running server ([`cmx_audit`]): one call at each place where something
//! worth a line happens.
//!
//! - Nobody waits for the disk: lines go through a bounded queue to a thread that writes them. What
//!   doesn't fit is counted, and the next line that can be written says how many are missing.
//! - What can come often is counted here and written once per period: refused logins per minute, uses
//!   of a token per hour. A dashboard doesn't fill the log.
//! - Files go when there are too many, so whoever can write lines at will could push out older ones.
//!   Everything that others than an admin can cause has a limit, after which it is only counted.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use cmx_audit::{Event, Files, Kind, Limits, Page, Query, Record, TokenRef, Who, time};
use cmx_auth::{ListenKey, Token};
use cmx_core::config::{Addresses, AuditConfig};
use tokio::sync::{Semaphore, oneshot};

use crate::conn::Peer;
use crate::turn::Holder;

/// Lines waiting for the disk.
const QUEUE: usize = 1000;
/// Lines about refused logins in one period; the rest share one more.
const REFUSED_LINES: usize = 100;
/// Such lines in one day (UTC). After that there is one line per period, with the number.
const REFUSED_LINES_A_DAY: usize = 2000;
/// Different refused logins counted apart in one period.
const REFUSED_KEYS: usize = 1000;
/// Different uses counted apart in one period.
const USED_KEYS: usize = 10_000;
/// Of these, for one holder. After that their addresses are no longer told apart.
const USED_KEYS_EACH: usize = 100;
/// Lines of one kind that one holder causes on one mount in one period; the rest is counted.
const LINES_EACH: u32 = 30;
/// A source that was on air this long has a line for its end in any case.
const LONG: Duration = Duration::from_secs(60);
/// Reading for one request ends after this, with what was found.
const READ_BUDGET: Duration = Duration::from_secs(2);
/// How long the server waits for the last lines when it stops.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// How often counted things are written.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Periods {
    pub(crate) refused: Duration,
    pub(crate) used: Duration,
}

impl Default for Periods {
    fn default() -> Self {
        Self {
            refused: Duration::from_secs(60),
            used: Duration::from_secs(3600),
        }
    }
}

enum Message {
    Line(Box<Record>),
    /// Counted things are written this often from now on (tests).
    Periods(Periods),
    /// The last one; answered when everything is written.
    Close(oneshot::Sender<()>),
}

/// The audit log. Does nothing until [`Self::open`].
#[derive(Debug)]
pub(crate) struct Audit {
    open: OnceLock<Open>,
    shared: Arc<Shared>,
    /// Turned off by the reload that is about to be recorded.
    last_word: AtomicBool,
    stopping: AtomicBool,
    reading: Arc<Semaphore>,
}

#[derive(Debug)]
struct Open {
    dir: PathBuf,
    queue: SyncSender<Message>,
}

#[derive(Debug)]
struct Shared {
    config: RwLock<AuditConfig>,
    refused: Mutex<Tally>,
    used: Mutex<Tally>,
    /// Not written, and no line says so yet.
    lost: AtomicU64,
    /// For `/metrics`.
    lost_total: AtomicU64,
    written_total: AtomicU64,
}

/// What is counted together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    event: Event,
    mount: Option<String>,
    by: Option<Who>,
    address: Option<String>,
    source: Option<Who>,
    listen_key: Option<TokenRef>,
    /// `used_for` of a use, `reason` of everything else.
    what: Option<&'static str>,
}

impl Key {
    fn new(event: Event) -> Self {
        Self {
            event,
            mount: None,
            by: None,
            address: None,
            source: None,
            listen_key: None,
            what: None,
        }
    }

    /// Without the address, which a client can change.
    fn of(record: &Record) -> Self {
        Self {
            mount: record.mount.clone(),
            by: record.by.clone(),
            ..Self::new(record.event)
        }
    }

    fn record(self, count: &Count) -> Record {
        let used = self.event == Event::TokenUsed;
        Record {
            at: count.last,
            since: Some(count.first),
            mount: self.mount,
            by: self.by,
            address: self.address,
            source: self.source,
            listen_key: self.listen_key,
            used_for: self.what.filter(|_| used),
            reason: self.what.filter(|_| !used),
            count: Some(count.n),
            ..Record::new(self.event)
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Count {
    n: u64,
    first: u64,
    last: u64,
}

impl Count {
    fn add(&mut self, now: u64) {
        if self.n == 0 {
            self.first = now;
        }
        self.n += 1;
        self.last = now;
    }

    fn join(&mut self, other: &Self) {
        if other.n == 0 {
            return;
        }
        if self.n == 0 {
            self.first = other.first;
        }
        self.first = self.first.min(other.first);
        self.last = self.last.max(other.last);
        self.n += other.n;
    }
}

#[derive(Debug, Default)]
struct Tally {
    counts: HashMap<Key, Count>,
    /// Keys of each holder.
    held: HashMap<Option<Who>, usize>,
    /// Lines written at once in this period, by event, mount and holder.
    spent: HashMap<Key, u32>,
    /// Those that got no place, and how many of them were [`Event::LockedOut`].
    others: Count,
    lockouts: u64,
}

impl Tally {
    /// Counts it. True if `key` is new in this period.
    fn add(&mut self, key: Key, most: usize) -> bool {
        let now = time::now();
        if let Some(count) = self.counts.get_mut(&key) {
            count.add(now);
            return false;
        }
        if self.counts.len() >= most {
            self.leave(key.event, &{
                let mut one = Count::default();
                one.add(now);
                one
            });
            return false;
        }
        let mut count = Count::default();
        count.add(now);
        self.counts.insert(key, count);
        true
    }

    /// Counts what somebody with a login did. The count, if it is new in this period.
    fn add_held(&mut self, mut key: Key) -> Option<&mut Count> {
        if !self.counts.contains_key(&key) {
            let held = self.held.entry(key.by.clone()).or_default();
            if *held < USED_KEYS_EACH {
                *held += 1;
            } else {
                (key.address, key.source) = (None, None);
            }
        }
        let new = self.add(key.clone(), USED_KEYS);
        self.counts.get_mut(&key).filter(|_| new)
    }

    /// Whether there may be one more line of this kind, by this holder on this mount.
    fn spend(&mut self, record: &Record) -> bool {
        let spent = self.spent.entry(Key::of(record)).or_default();
        let may = *spent < LINES_EACH;
        *spent += u32::from(may);
        may
    }

    /// Counts it with the others.
    fn leave(&mut self, event: Event, count: &Count) {
        if event == Event::LockedOut {
            self.lockouts += count.n;
        } else {
            self.others.join(count);
        }
    }

    /// The lines of this period: at most `most`, and one for all the others.
    fn lines(mut self, event: Event, most: usize) -> Vec<Record> {
        let mut counts: Vec<_> = self.counts.drain().filter(|(_, c)| c.n > 0).collect();
        // Lockouts first, then what came most often.
        counts.sort_unstable_by_key(|(k, c)| {
            (k.event != Event::LockedOut, std::cmp::Reverse(c.n), c.first)
        });
        for (key, count) in counts.split_off(most.min(counts.len())) {
            self.leave(key.event, &count);
        }
        let mut lines: Vec<Record> = counts.into_iter().map(|(k, c)| k.record(&c)).collect();
        lines.sort_by_key(|r| r.at);
        if self.others.n > 0 || self.lockouts > 0 {
            let mut key = Key::new(event);
            key.what = Some("others");
            let mut line = key.record(&self.others);
            if self.others.n == 0 {
                (line.at, line.since) = (time::now(), None);
            }
            if event == Event::TokenUsed {
                (line.used_for, line.reason) = (None, Some("others"));
            } else {
                line.lockouts = Some(self.lockouts);
            }
            lines.push(line);
        }
        lines
    }
}

fn lock(tally: &Mutex<Tally>) -> std::sync::MutexGuard<'_, Tally> {
    tally.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Who a source is.
pub(crate) fn holder(h: &Holder) -> Who {
    match h {
        Holder::Relay => Who::new(Kind::Relay),
        Holder::Password => Who::new(Kind::Password),
        Holder::Token(t) => who(t),
    }
}

/// The holder of a token.
pub(crate) fn who(t: &Token) -> Who {
    Who::token(&t.id, &t.name)
}

pub(crate) fn token(t: &Token) -> TokenRef {
    TokenRef::new(&t.id, &t.name)
}

pub(crate) fn listen_key(k: &ListenKey) -> TokenRef {
    TokenRef::new(&k.id, &k.name)
}

/// An address as the setting wants it.
pub(crate) fn shown(ip: IpAddr, setting: Addresses) -> Option<String> {
    match (setting, ip.to_canonical()) {
        (Addresses::Off, _) => None,
        (Addresses::Full, ip) => Some(ip.to_string()),
        (Addresses::Short, IpAddr::V4(a)) => {
            let net = Ipv4Addr::from(u32::from(a) & 0xffff_ff00);
            Some(format!("{net}/24"))
        }
        (Addresses::Short, IpAddr::V6(a)) => {
            let net = Ipv6Addr::from(u128::from(a) & (u128::MAX << 80));
            Some(format!("{net}/48"))
        }
    }
}

impl Audit {
    pub(crate) fn new(config: AuditConfig) -> Self {
        Self {
            open: OnceLock::new(),
            shared: Arc::new(Shared {
                config: RwLock::new(config),
                refused: Mutex::default(),
                used: Mutex::default(),
                lost: AtomicU64::new(0),
                lost_total: AtomicU64::new(0),
                written_total: AtomicU64::new(0),
            }),
            last_word: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            reading: Arc::new(Semaphore::new(1)),
        }
    }

    /// Starts writing to `state_dir`. `configured`: the config names it, so what is wrong with it is an
    /// error, not just a server without that directory.
    pub(crate) fn open(&self, state_dir: &Path, configured: bool) {
        let dir = state_dir.join(cmx_audit::DIR);
        if !configured {
            let made = if self.shared.config().enabled {
                cmx_audit::create_dir(&dir)
            } else {
                std::fs::metadata(state_dir).map(|_| ())
            };
            if let Err(e) = made {
                tracing::info!(dir = %dir.display(), "no audit log: {e} (server.state_dir sets another directory)");
                return;
            }
        }
        let (queue, messages) = sync_channel(QUEUE);
        let writer = Writer {
            files: Files::new(dir.clone(), self.shared.limits()),
            shared: Arc::clone(&self.shared),
            trouble: false,
            refused_today: (0, 0),
        };
        let started = std::thread::Builder::new()
            .name("audit".to_owned())
            .spawn(move || writer.run(&messages, Periods::default()));
        match started {
            Ok(_) => {
                tracing::info!(dir = %dir.display(), on = self.shared.config().enabled, "audit log ready");
                let _ = self.open.set(Open { dir, queue });
            }
            Err(e) => tracing::error!(error = %e, "no audit log: cannot start its thread"),
        }
    }

    /// Writes counted things this often.
    pub(crate) fn set_periods(&self, periods: Periods) {
        if let Some(open) = self.open.get() {
            let _ = open.queue.try_send(Message::Periods(periods));
        }
    }

    /// Applies new settings (reload).
    pub(crate) fn set_config(&self, config: AuditConfig) {
        let mut current = self
            .shared
            .config
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if current.enabled && !config.enabled {
            self.last_word.store(true, Ordering::Release);
        }
        *current = config;
    }

    fn is_on(&self) -> bool {
        self.open.get().is_some() && self.shared.config().enabled
    }

    /// The client's address, as far as it is to be kept.
    pub(crate) fn address(&self, peer: Peer) -> Option<String> {
        shown(peer.address()?, self.shared.config().addresses)
    }

    /// Writes a line, soon.
    pub(crate) fn record(&self, record: Record) {
        let Some(open) = self.open.get() else {
            return;
        };
        // That it was turned off is its last line.
        let last =
            || record.event == Event::Reloaded && self.last_word.swap(false, Ordering::AcqRel);
        if !self.shared.config().enabled && !last() {
            return;
        }
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            open.queue.try_send(Message::Line(Box::new(record)))
        {
            self.shared.lose(1);
        }
    }

    /// Counts a login that was refused. `token`: the one that it showed, if it was the right one but not
    /// good for this.
    pub(crate) fn refused(
        &self,
        peer: Peer,
        mount: Option<&str>,
        reason: &'static str,
        token: Option<&Token>,
    ) {
        if !self.is_on() {
            return;
        }
        let key = Key {
            mount: mount.map(str::to_owned),
            by: token.map(who),
            address: self.address(peer),
            what: Some(reason),
            ..Key::new(Event::LoginRefused)
        };
        lock(&self.shared.refused).add(key, REFUSED_KEYS);
    }

    /// Counts a listen key that was refused. `key`: if the client showed all of it.
    pub(crate) fn refused_key(
        &self,
        peer: Peer,
        mount: &str,
        reason: &'static str,
        key: Option<&ListenKey>,
    ) {
        if !self.is_on() {
            return;
        }
        let key = Key {
            mount: Some(mount.to_owned()),
            listen_key: key.map(listen_key),
            address: self.address(peer),
            what: Some(reason),
            ..Key::new(Event::LoginRefused)
        };
        lock(&self.shared.refused).add(key, REFUSED_KEYS);
    }

    /// Counts a lockout.
    pub(crate) fn locked_out(&self, peer: Peer) {
        if !self.is_on() {
            return;
        }
        let key = Key {
            address: self.address(peer),
            ..Key::new(Event::LockedOut)
        };
        lock(&self.shared.refused).add(key, REFUSED_KEYS);
    }

    /// Counts a use of a token that has no line of its own.
    pub(crate) fn used(
        &self,
        peer: Peer,
        token: &Token,
        used_for: &'static str,
        mount: Option<&str>,
    ) {
        if !self.is_on() {
            return;
        }
        let key = Key {
            mount: mount.map(str::to_owned),
            by: Some(who(token)),
            address: self.address(peer),
            what: Some(used_for),
            ..Key::new(Event::TokenUsed)
        };
        lock(&self.shared.used).add_held(key);
    }

    /// A source that may not have the mount now. An encoder tries again every few seconds, for as long
    /// as a show lasts: the first time is a line, the others are counted.
    pub(crate) fn source_refused(
        &self,
        peer: Peer,
        mount: &str,
        source: &Holder,
        on_air: Option<&Holder>,
        reason: &'static str,
    ) {
        if !self.is_on() {
            return;
        }
        let key = Key {
            mount: Some(mount.to_owned()),
            by: Some(holder(source)),
            address: self.address(peer),
            source: on_air.map(holder),
            what: Some(reason),
            ..Key::new(Event::SourceRefused)
        };
        let first = {
            let mut used = lock(&self.shared.used);
            let mut record = key.clone().record(&Count::default());
            (record.at, record.since, record.count) = (time::now(), None, None);
            let may = !used.counts.contains_key(&key) && used.spend(&record);
            match used.add_held(key) {
                Some(count) if may => {
                    count.n = 0;
                    Some(record)
                }
                _ => None,
            }
        };
        if let Some(record) = first {
            self.record(record);
        }
    }

    /// Writes a line about something that its holder can do again and again; after [`LINES_EACH`] in a
    /// period it is only counted. True if it was written.
    pub(crate) fn often(&self, record: Record) -> bool {
        if !self.is_on() {
            return false;
        }
        {
            let mut used = lock(&self.shared.used);
            if !used.spend(&record) {
                used.add(Key::of(&record), USED_KEYS);
                return false;
            }
        }
        self.record(record);
        true
    }

    /// Writes `started`, and `event` when the returned value is ended or dropped. Of a source that comes
    /// back too often only long sessions have that second line.
    pub(crate) fn on_air(self: &Arc<Self>, started: Record, event: Event) -> OnAir {
        OnAir {
            written: self.often(started.clone()),
            audit: Arc::clone(self),
            end: Some(Record { event, ..started }),
            since: Instant::now(),
        }
    }

    /// What there is in the log. `None`: there is no log, or another request is reading it.
    pub(crate) async fn read(&self, query: Query) -> Result<Page, NotRead> {
        let open = self.open.get().ok_or(NotRead::Off)?;
        let turn = Arc::clone(&self.reading).try_acquire_owned();
        let turn = turn.map_err(|_| NotRead::Busy)?;
        let dir = open.dir.clone();
        let read = move || {
            let _turn = turn;
            cmx_audit::read(&dir, &query, READ_BUDGET)
        };
        match tokio::task::spawn_blocking(read).await {
            Ok(Ok(page)) => Ok(page),
            Ok(Err(e)) => {
                tracing::error!(error = %e, "the audit log can't be read");
                Err(NotRead::Failed)
            }
            Err(_) => Err(NotRead::Failed),
        }
    }

    /// What is cut off from now on was cut off by the server's end.
    pub(crate) fn stopping(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    /// Writes what is left. Not longer than [`CLOSE_WAIT`], whatever the disk does.
    pub(crate) async fn close(&self) {
        let Some(open) = self.open.get() else {
            return;
        };
        let (done, written) = oneshot::channel();
        let mut message = Message::Close(done);
        let close = async {
            while let Err(TrySendError::Full(m)) = open.queue.try_send(message) {
                message = m;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = written.await;
        };
        if tokio::time::timeout(CLOSE_WAIT, close).await.is_err() {
            tracing::error!("the audit log's last lines are not written: the disk doesn't answer");
        }
    }

    /// Lines written, for `/metrics`.
    pub(crate) fn written(&self) -> u64 {
        self.shared.written_total.load(Ordering::Relaxed)
    }

    /// Lines lost, for `/metrics`.
    pub(crate) fn lost(&self) -> u64 {
        self.shared.lost_total.load(Ordering::Relaxed)
    }
}

/// Why the log was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotRead {
    Off,
    Busy,
    Failed,
}

/// A source or relay on air, until its end is written.
#[derive(Debug)]
pub(crate) struct OnAir {
    audit: Arc<Audit>,
    end: Option<Record>,
    /// Its start has a line.
    written: bool,
    since: Instant,
}

impl OnAir {
    /// It ended by itself or was ended.
    pub(crate) fn end(mut self, reason: &'static str, bytes: u64, codec: String) {
        if let Some(mut r) = self.end.take() {
            (r.reason, r.bytes, r.codec) = (Some(reason), Some(bytes), Some(codec));
            self.write(r);
        }
    }

    fn write(&self, mut r: Record) {
        if !self.written && self.since.elapsed() < LONG {
            return;
        }
        r.at = time::now();
        r.duration_ms = u64::try_from(self.since.elapsed().as_millis()).ok();
        r.priority = None;
        self.audit.record(r);
    }
}

impl Drop for OnAir {
    fn drop(&mut self) {
        if let Some(mut r) = self.end.take() {
            if self.audit.stopping.load(Ordering::Acquire) {
                r.reason = Some("server_stopped");
            } else if r.event == Event::SourceDisconnected {
                r.reason = Some("failed");
            }
            self.write(r);
        }
    }
}

impl Shared {
    fn config(&self) -> AuditConfig {
        *self.config.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn limits(&self) -> Limits {
        let config = self.config();
        Limits {
            keep_days: config.keep_days,
            max_size: config.max_size.as_bytes(),
        }
    }

    fn lose(&self, lines: u64) {
        self.lost.fetch_add(lines, Ordering::Relaxed);
        self.lost_total.fetch_add(lines, Ordering::Relaxed);
    }
}

/// The thread.
struct Writer {
    files: Files,
    shared: Arc<Shared>,
    /// The last try failed.
    trouble: bool,
    /// Day since 1970, and its lines about refused logins.
    refused_today: (u64, usize),
}

impl Writer {
    fn run(mut self, messages: &Receiver<Message>, mut periods: Periods) {
        let start = Instant::now();
        let (mut refused, mut used) = (start + periods.refused, start + periods.used);
        // Old files go also if nothing happens.
        self.tidy();
        loop {
            let mut lines = Vec::new();
            let mut close = None;
            let mut gone = false;
            let wait = refused.min(used).saturating_duration_since(Instant::now());
            let mut next = messages.recv_timeout(wait);
            // Everything that waits, in one go.
            loop {
                match next {
                    Ok(Message::Line(r)) => lines.push(*r),
                    Ok(Message::Periods(p)) => {
                        periods = p;
                        let now = Instant::now();
                        (refused, used) = (now + p.refused, now + p.used);
                    }
                    Ok(Message::Close(done)) => close = Some(done),
                    Err(RecvTimeoutError::Disconnected) => gone = true,
                    Err(RecvTimeoutError::Timeout) => {}
                }
                if close.is_some() || gone || lines.len() >= QUEUE {
                    break;
                }
                next = match messages.try_recv() {
                    Ok(m) => Ok(m),
                    Err(_) => break,
                };
            }
            let last = close.is_some() || gone;
            let now = Instant::now();
            let mut counted = Vec::new();
            if last || now >= refused {
                refused = now + periods.refused;
                let tally = std::mem::take(&mut *lock(&self.shared.refused));
                counted.extend(self.refused_lines(tally));
                self.tidy();
            }
            if last || now >= used {
                used = now + periods.used;
                let tally = std::mem::take(&mut *lock(&self.shared.used));
                counted.extend(tally.lines(Event::TokenUsed, USED_KEYS));
            }
            counted.append(&mut lines);
            self.write(counted);
            if let Some(done) = close {
                let _ = done.send(());
            }
            if last {
                return;
            }
        }
    }

    fn refused_lines(&mut self, tally: Tally) -> Vec<Record> {
        let today = time::now() / time::DAY_MS;
        if self.refused_today.0 != today {
            self.refused_today = (today, 0);
        }
        let left = REFUSED_LINES_A_DAY.saturating_sub(self.refused_today.1);
        let lines = tally.lines(Event::LoginRefused, REFUSED_LINES.min(left));
        self.refused_today.1 += lines.len();
        lines
    }

    fn tidy(&mut self) {
        self.files.set_limits(self.shared.limits());
        if let Err(e) = self.files.tidy(time::now()) {
            tracing::warn!(error = %e, "audit log: old files can't be deleted");
        }
    }

    fn write(&mut self, mut lines: Vec<Record>) {
        let missing = self.shared.lost.swap(0, Ordering::Relaxed);
        if missing > 0 {
            let mut r = Record::new(Event::LinesLost);
            r.count = Some(missing);
            lines.insert(0, r);
        }
        if lines.is_empty() {
            return;
        }
        self.files.set_limits(self.shared.limits());
        let (written, error) = match self.files.write(&lines) {
            Ok(()) => (lines.len(), None),
            Err(failed) => (failed.written, Some(failed.error)),
        };
        self.shared
            .written_total
            .fetch_add(written as u64, Ordering::Relaxed);
        let mut left = (lines.len() - written) as u64;
        if missing > 0 && written == 0 {
            // Counted before: still to be said.
            left -= 1;
            self.shared.lost.fetch_add(missing, Ordering::Relaxed);
        }
        self.shared.lose(left);
        match error {
            Some(e) if !self.trouble => {
                self.trouble = true;
                tracing::error!(error = %e, lost = left, "the audit log can't be written; it keeps trying (castomatrix_audit_lost_total counts what is lost)");
            }
            None if self.trouble => {
                self.trouble = false;
                tracing::info!(missing, "the audit log is written again");
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
