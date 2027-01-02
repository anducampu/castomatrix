//! Session records (docs/SPEC.md "Accounting"): a line for each listener who left, if the station wants them.
//!
//! - A listener's record is made when its [`Stay`] is dropped. So there is one however it ends, also when the
//!   server stops or a write panics.
//! - Nobody waits for the disk: records go through a bounded queue to a thread that writes them, at most a
//!   second later. What doesn't fit is counted, and the next line that can be written says how many are missing.
//! - Whoever connects again and again can't push out the records of the others: after [`EACH`] in a minute
//!   those of one address on one mount are only counted.
//! - Addresses are hashed with a key that is another one every day. The old key is deleted, and then nobody can
//!   find out whose address it was, not even by trying them all.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use cmx_audit::{
    Files, Limits, Login, Page, SESSIONS_DIR, Session, SessionLine, SessionQuery, time,
};
use cmx_core::config::{Addresses, ListenerAddresses, SessionsConfig};
use tokio::sync::{Semaphore, oneshot};

use crate::admission::User;
use crate::audit::NotRead;
use crate::conn::Peer;
use crate::listen::End;
use crate::lockout::Key;
use crate::sessions::{SessionGuard, Sessions};
use crate::webhooks::{Told, Webhooks};

/// Records waiting for the disk, at least. There is room for all listeners leaving at once.
const QUEUE: usize = 20_000;
/// Records of one address on one mount in a [`MINUTE`]; the rest is counted.
const EACH: u64 = 60;
const MINUTE: Duration = Duration::from_secs(60);
/// Different addresses and mounts told apart in a minute. The others are only counted.
const MAX_SEEN: usize = 100_000;
/// How long records are gathered, to be written in one go.
const GATHER: Duration = Duration::from_secs(1);
const BATCH: usize = 5000;
/// How long the server waits for the last records when it stops.
const CLOSE_WAIT: Duration = Duration::from_secs(5);
/// How long a request waits for the last records.
const FLUSH_WAIT: Duration = Duration::from_secs(1);
/// How long a request may read; then it answers with what it has.
const READ_BUDGET: Duration = Duration::from_secs(2);
/// The key for the addresses of today, beside the records.
const KEY_FILE: &str = "address-key";

/// A listener on a mount, from its start to its end.
#[derive(Debug)]
pub(crate) struct Stay {
    /// Its place in the list of listeners, through which it can be told to leave.
    pub(crate) session: SessionGuard,
    /// Bytes of sound, since it came to this mount.
    pub(crate) sent: u64,
    /// On a private mount.
    pub(crate) user: Option<Arc<User>>,
    pub(crate) peer: Peer,
    /// It hears a preview. Nobody goes from there to another private mount, so after a move it is over.
    pub(crate) preview: bool,
    /// Why it ended, once it has.
    pub(crate) end: Option<End>,
    /// Webhooks know of it.
    pub(crate) told: Option<Told>,
}

impl Stay {
    /// It plays. Whoever wants to know is told.
    pub(crate) fn began(&mut self, webhooks: &Arc<Webhooks>, mount: &Arc<str>) {
        self.told = webhooks.began(mount, self.peer.address());
        if let Some(told) = &self.told {
            told.started(self.so_far(""));
        }
    }

    /// What is known about it so far. `None`: nobody wants to know.
    pub(crate) fn record(&self, reason: &'static str) -> Option<Ended> {
        (self.told.is_some() || self.session.records().is_on()).then(|| Ended {
            address: self.peer.address(),
            session: self.so_far(reason),
        })
    }

    fn so_far(&self, reason: &'static str) -> Session {
        let about = self.session.about();
        let user = self.user.as_deref();
        let login = user.and_then(|u| match u {
            User::Named(_) => Some(Login::Password),
            User::Token(_) => Some(Login::Token),
            User::Key(_) => Some(Login::Key),
            User::Asked(_) => Some(Login::Backend),
            User::Preview(_) => None,
        });
        // The name of one with a password is not the platform's.
        let sub = user.filter(|_| login != Some(Login::Password));
        let id = self.told.as_ref().map(|t| t.id().to_owned());
        Session {
            at: time::now(),
            id: id.unwrap_or_else(crate::sessions::new_id),
            session: about.id,
            mount: about.mount.to_string(),
            duration_ms: about.stayed,
            bytes: self.sent,
            sub: sub.and_then(|u| u.name()).map(str::to_owned),
            login,
            listen_key: user.and_then(|u| u.listen_key()).map(str::to_owned),
            player: about.player,
            address: None,
            address_hash: None,
            https: about.https,
            preview: self.preview,
            reason,
        }
    }

    /// It is on the mount `to` now. `was`: its [`Self::record`] on the old one.
    pub(crate) fn moved(&mut self, was: Option<Ended>, webhooks: &Arc<Webhooks>, to: &Arc<str>) {
        self.sent = 0;
        self.preview = false;
        self.over(was);
        self.began(webhooks, to);
    }

    fn over(&self, record: Option<Ended>) {
        let Some(record) = record else { return };
        if let Some(told) = &self.told {
            told.ended(&record.session);
        }
        let records = self.session.records();
        if records.is_on() {
            records.push(record);
        }
    }
}

impl Drop for Stay {
    fn drop(&mut self) {
        let records = self.session.records();
        let stopping = records.stopping.load(Ordering::Acquire);
        let reason = match self.end {
            // The sources are cut too, some of them before their listeners.
            None | Some(End::SourceGone | End::Disconnected) if stopping => "server_stopped",
            Some(end) => end.word(),
            None => "failed",
        };
        self.over(self.record(reason));
    }
}

/// A record whose address is still as it came.
#[derive(Debug)]
pub(crate) struct Ended {
    session: Session,
    address: Option<IpAddr>,
}

enum Message {
    Ended(Box<Ended>),
    /// Answered when everything before it is written.
    Flush(oneshot::Sender<()>),
    /// The last one; answered when everything is written.
    Close(oneshot::Sender<()>),
}

/// The records. Does nothing until [`Self::open`].
#[derive(Debug)]
pub(crate) struct Records {
    open: OnceLock<Open>,
    /// One request at a time reads the files.
    reading: Arc<Semaphore>,
    shared: Arc<Shared>,
    stopping: AtomicBool,
}

impl Default for Records {
    fn default() -> Self {
        Self {
            open: OnceLock::new(),
            reading: Arc::new(Semaphore::new(1)),
            shared: Arc::default(),
            stopping: AtomicBool::new(false),
        }
    }
}

#[derive(Debug)]
struct Open {
    queue: SyncSender<Message>,
    dir: PathBuf,
}

#[derive(Debug, Default)]
struct Shared {
    config: RwLock<SessionsConfig>,
    /// Not written, and no line says so yet.
    lost: AtomicU64,
    /// For `/metrics`.
    lost_total: AtomicU64,
    written_total: AtomicU64,
}

impl Shared {
    fn config(&self) -> SessionsConfig {
        *self.config.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn lose(&self, records: u64) {
        self.lost.fetch_add(records, Ordering::Relaxed);
        self.lost_total.fetch_add(records, Ordering::Relaxed);
    }
}

impl Records {
    /// Gets ready to write into `state_dir`. `listeners`: the most there can be.
    pub(crate) fn open(&self, state_dir: &Path, listeners: usize) {
        let (queue, messages) = sync_channel(QUEUE.max(listeners.saturating_add(1000)));
        let dir = state_dir.join(SESSIONS_DIR);
        let config = self.shared.config();
        let writer = Writer {
            files: Files::new(dir.clone(), limits(config)),
            key: None,
            dir: dir.clone(),
            shared: Arc::clone(&self.shared),
            trouble: false,
            seen: HashMap::new(),
            uncounted: 0,
        };
        let started = std::thread::Builder::new()
            .name("sessions".to_owned())
            .spawn(move || writer.run(&messages));
        match started {
            Ok(_) => {
                let _ = self.open.set(Open { queue, dir });
            }
            Err(e) => tracing::error!(error = %e, "no session records: cannot start their thread"),
        }
    }

    /// Applies new settings.
    pub(crate) fn set_config(&self, config: SessionsConfig) {
        let current = self.shared.config.write();
        *current.unwrap_or_else(PoisonError::into_inner) = config;
    }

    pub(crate) fn is_on(&self) -> bool {
        self.open.get().is_some() && self.shared.config().enabled
    }

    fn push(&self, record: Ended) {
        let Some(Open { queue, .. }) = self.open.get() else {
            return;
        };
        if queue.try_send(Message::Ended(Box::new(record))).is_err() {
            self.shared.lose(1);
        }
    }

    /// What there is in the files, with everybody who left until now.
    pub(crate) async fn read(&self, query: SessionQuery) -> Result<Page, NotRead> {
        let open = self.open.get().ok_or(NotRead::Off)?;
        let turn = Arc::clone(&self.reading).try_acquire_owned();
        let turn = turn.map_err(|_| NotRead::Busy)?;
        let (done, written) = oneshot::channel();
        // Too much to do, or a slow disk: then without the last ones.
        if open.queue.try_send(Message::Flush(done)).is_ok() {
            let _ = tokio::time::timeout(FLUSH_WAIT, written).await;
        }
        let dir = open.dir.clone();
        let read = move || {
            let _turn = turn;
            cmx_audit::read(&dir, &query, READ_BUDGET)
        };
        match tokio::task::spawn_blocking(read).await {
            Ok(Ok(page)) => Ok(page),
            Ok(Err(e)) => {
                tracing::error!(error = %e, "the session records can't be read");
                Err(NotRead::Failed)
            }
            Err(_) => Err(NotRead::Failed),
        }
    }

    /// Who goes from now on goes because the server stops.
    pub(crate) fn stopping(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    /// Writes what is left. Not longer than [`CLOSE_WAIT`], whatever the disk does.
    pub(crate) async fn close(&self) {
        let Some(Open { queue, .. }) = self.open.get() else {
            return;
        };
        let (done, written) = oneshot::channel();
        let mut message = Message::Close(done);
        let close = async {
            while let Err(TrySendError::Full(m)) = queue.try_send(message) {
                message = m;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = written.await;
        };
        if tokio::time::timeout(CLOSE_WAIT, close).await.is_err() {
            tracing::error!("the last session records are not written: the disk doesn't answer");
        }
    }

    /// Records written, for `/metrics`.
    pub(crate) fn written(&self) -> u64 {
        self.shared.written_total.load(Ordering::Relaxed)
    }

    /// Records lost, for `/metrics`.
    pub(crate) fn lost(&self) -> u64 {
        self.shared.lost_total.load(Ordering::Relaxed)
    }
}

fn limits(config: SessionsConfig) -> Limits {
    Limits {
        keep_days: config.keep_days,
        max_size: config.max_size.as_bytes(),
    }
}

/// How many records there were of one address on one mount in this minute.
#[derive(Debug)]
struct Seen {
    count: u64,
    /// Those that were only counted: the first and the last, and the address as it is written.
    since: u64,
    at: u64,
    address: Option<String>,
    address_hash: Option<String>,
}

/// The thread.
struct Writer {
    files: Files,
    dir: PathBuf,
    shared: Arc<Shared>,
    /// The last try failed.
    trouble: bool,
    /// For the addresses of this day, a number since 1970.
    key: Option<(u64, hmac::Key)>,
    seen: HashMap<(Key, String), Seen>,
    /// Of addresses for which there was no room.
    uncounted: u64,
}

impl Writer {
    fn run(mut self, messages: &Receiver<Message>) {
        let mut minute = Instant::now();
        self.tidy();
        loop {
            let mut lines = Vec::new();
            let mut close = None;
            let mut flushed = None;
            let mut gone = false;
            let mut until = minute + MINUTE;
            loop {
                let wait = until.saturating_duration_since(Instant::now());
                match messages.recv_timeout(wait) {
                    Ok(Message::Ended(r)) => {
                        if lines.is_empty() {
                            until = until.min(Instant::now() + GATHER);
                        }
                        lines.extend(self.line(*r));
                    }
                    Ok(Message::Flush(done)) => flushed = Some(done),
                    Ok(Message::Close(done)) => close = Some(done),
                    Err(RecvTimeoutError::Disconnected) => gone = true,
                    Err(RecvTimeoutError::Timeout) => break,
                }
                if close.is_some() || flushed.is_some() || gone || lines.len() >= BATCH {
                    break;
                }
            }
            let last = close.is_some() || gone;
            if last || minute.elapsed() >= MINUTE {
                minute = Instant::now();
                lines.extend(self.counted());
                self.tidy();
            }
            self.write(lines);
            if let Some(done) = close.or(flushed) {
                let _ = done.send(());
            }
            if last {
                return;
            }
        }
    }

    /// The line for a record, unless there were too many of that address.
    fn line(&mut self, r: Ended) -> Option<SessionLine> {
        let mut s = r.session;
        // A client without an address came through a socket of this machine.
        let Some(ip) = r.address else {
            return Some(SessionLine::Ended(Box::new(s)));
        };
        let key = (Key::ip(ip), s.mount.clone());
        if self.seen.len() >= MAX_SEEN && !self.seen.contains_key(&key) {
            self.uncounted += 1;
            return None;
        }
        (s.address, s.address_hash) = self.address(ip, s.at);
        let seen = self.seen.entry(key).or_insert_with(|| Seen {
            count: 0,
            since: 0,
            at: 0,
            address: s.address.clone(),
            address_hash: s.address_hash.clone(),
        });
        seen.count += 1;
        if seen.count > EACH {
            if seen.count == EACH + 1 {
                seen.since = s.at;
            }
            seen.at = s.at;
            return None;
        }
        Some(SessionLine::Ended(Box::new(s)))
    }

    /// An address as it is written: itself, or its hash.
    fn address(&mut self, ip: IpAddr, at: u64) -> (Option<String>, Option<String>) {
        let shown = match self.shared.config().addresses {
            ListenerAddresses::Off => return (None, None),
            ListenerAddresses::Full => Addresses::Full,
            ListenerAddresses::Short => Addresses::Short,
            ListenerAddresses::Hashed => {
                let hash = hmac::sign(
                    self.key(at / time::DAY_MS),
                    Key::ip(ip).to_string().as_bytes(),
                );
                let hash = hash.as_ref().iter().take(8);
                return (None, Some(hash.map(|b| format!("{b:02x}")).collect()));
            }
        };
        (crate::audit::shown(ip, shown), None)
    }

    /// The key for this day. Once there is one for a later day, that one.
    fn key(&mut self, day: u64) -> &hmac::Key {
        let old = self.key.take().filter(|(d, _)| *d >= day);
        let (day, key) = old
            .or_else(|| self.stored_key(day))
            .unwrap_or_else(|| (day, self.new_key(day)));
        &self.key.insert((day, key)).1
    }

    /// The one that this server had before it was started again.
    fn stored_key(&self, day: u64) -> Option<(u64, hmac::Key)> {
        let text = std::fs::read_to_string(self.dir.join(KEY_FILE)).ok()?;
        let (of, key) = text.trim_end().split_once(' ')?;
        let of = of.parse().ok().filter(|of| *of == day)?;
        let key = u128::from_str_radix(key, 16).ok()?;
        Some((of, hmac::Key::new(hmac::HMAC_SHA256, &key.to_be_bytes())))
    }

    fn new_key(&self, day: u64) -> hmac::Key {
        let mut key = [0; 16];
        if aws_lc_rs::rand::fill(&mut key).is_err() {
            // The system always has random numbers. If not: one that nobody knows either.
            let id = crate::sessions::new_id();
            key = u128::from_str_radix(&id, 16)
                .unwrap_or_default()
                .to_be_bytes();
        }
        // In place of the old one, which is gone with that.
        let text = format!("{day} {:032x}\n", u128::from_be_bytes(key));
        if let Err(e) = self.store_key(&text) {
            tracing::warn!(error = %e, "the key for the addresses in session records can't be kept: after a restart the same address looks like another one");
        }
        hmac::Key::new(hmac::HMAC_SHA256, &key)
    }

    fn store_key(&self, text: &str) -> std::io::Result<()> {
        use std::io::Write;
        cmx_audit::create_dir(&self.dir)?;
        let new = self.dir.join(format!("{KEY_FILE}.new"));
        let _ = std::fs::remove_file(&new);
        let mut options = std::fs::OpenOptions::new();
        let mut file = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?;
        file.write_all(text.as_bytes())?;
        std::fs::rename(&new, self.dir.join(KEY_FILE))
    }

    /// Deletes what is too old: files, and the key of another day.
    fn tidy(&mut self) {
        let config = self.shared.config();
        self.files.set_limits(limits(config));
        let now = time::now();
        let today = now / time::DAY_MS;
        if let Err(e) = self.files.tidy(now) {
            self.say(&e);
        }
        if self.key.as_ref().is_some_and(|(day, _)| *day < today) {
            self.key = None;
        }
        if self.key.is_none() && self.stored_key(today).is_none() {
            let _ = std::fs::remove_file(self.dir.join(KEY_FILE));
        }
    }

    /// The lines for those that were only counted.
    fn counted(&mut self) -> Vec<SessionLine> {
        // What there was no room to tell apart is as good as lost.
        self.shared.lose(std::mem::take(&mut self.uncounted));
        let many = std::mem::take(&mut self.seen).into_iter();
        let many = many.filter(|(_, s)| s.count > EACH);
        many.map(|((_, mount), s)| SessionLine::Counted {
            at: s.at,
            since: s.since,
            mount,
            address: s.address,
            address_hash: s.address_hash,
            count: s.count - EACH,
        })
        .collect()
    }

    fn write(&mut self, mut lines: Vec<SessionLine>) {
        if lines.is_empty() {
            return;
        }
        let lost = self.shared.lost.load(Ordering::Relaxed);
        if lost > 0 {
            let line = SessionLine::Lost {
                at: time::now(),
                count: lost,
            };
            lines.insert(0, line);
        }
        let of_sessions = |l: &[SessionLine]| {
            let ended = l.iter().filter(|l| matches!(l, SessionLine::Ended(_)));
            ended.count() as u64
        };
        let written = match self.files.write(&lines) {
            Ok(()) => lines.len(),
            Err(e) => {
                self.say(&e.error);
                e.written
            }
        };
        let (done, left) = lines.split_at(written);
        if lost > 0 && written > 0 {
            self.shared.lost.fetch_sub(lost, Ordering::Relaxed);
        }
        let done = of_sessions(done);
        self.shared.written_total.fetch_add(done, Ordering::Relaxed);
        self.shared.lose(of_sessions(left));
        if left.is_empty() && std::mem::take(&mut self.trouble) {
            tracing::info!("session records are written again");
        }
    }

    fn say(&mut self, e: &std::io::Error) {
        if !std::mem::replace(&mut self.trouble, true) {
            tracing::error!(dir = %self.dir.display(), error = %e, "session records can't be written");
        }
    }
}

impl Sessions {
    /// Where the records of those who leave go.
    pub(crate) fn records(&self) -> &Records {
        &self.records
    }
}

#[cfg(test)]
mod tests;
