//! Writes down how long people listened ([`crate::accounts`]), once a minute, in `stats.redb`.
//!
//! A file that can't be used stops nothing and refuses nobody: it is said in the log, the hours stay in memory
//! meanwhile, and a reload tries the file again.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use cmx_auth::StoreError;
use cmx_auth::stats::{HOUR, Hour, Stats, Totals};
use cmx_auth::unix_now;

use crate::audit::NotRead;
use crate::conn::Ctx;
use crate::mounts::MountRuntime;

/// How often it is written.
const EVERY: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
enum File {
    /// There is no directory for it.
    #[default]
    None,
    /// There should be one, but it can't be used.
    Unusable,
    Open(Stats),
}

#[derive(Debug, Default)]
struct Inner {
    file: File,
    /// Names the batches of this run.
    run: String,
    batches: u64,
    /// The last one, if it is not certain that it was written.
    pending: Option<(String, Vec<Hour>)>,
    /// How much each mount had sent when that was last looked at, and when that was.
    sent: HashMap<Arc<str>, (Weak<MountRuntime>, u64)>,
    looked: u64,
    /// Said in the log already.
    failing: bool,
}

/// The statistics of the running server.
#[derive(Debug, Default)]
pub(crate) struct Statistics {
    inner: Mutex<Inner>,
    /// A request is reading the file.
    reading: AtomicBool,
    failures: AtomicU64,
}

impl Statistics {
    /// Opens the file in `dir`, unless it is open. `configured`: the config names the directory, so what is
    /// wrong with it is an error. Waits for the disk.
    pub(crate) fn open(&self, dir: &Path, configured: bool) {
        let mut inner = self.lock();
        if matches!(inner.file, File::Open(_)) {
            return;
        }
        if inner.run.is_empty() {
            inner.run = crate::sessions::new_id();
            inner.looked = unix_now();
        }
        inner.file = match Stats::open(dir) {
            Ok(stats) => File::Open(stats),
            Err(e) if !configured && !dir.exists() => {
                tracing::info!(dir = %dir.display(), "listening hours are not kept: {e} (server.state_dir sets another directory)");
                File::None
            }
            Err(e) => {
                tracing::error!(dir = %dir.display(), "the file with the listening hours can't be used. Solve this, then reload: {e}");
                File::Unusable
            }
        };
    }

    /// [`Self::open`] if it could not be used before. Waits for the disk.
    pub(crate) fn open_again(&self, dir: &Path) {
        let unusable = matches!(self.lock().file, File::Unusable);
        if unusable {
            self.open(dir, true);
        }
    }

    /// Times that it could not be written.
    pub(crate) fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes down everything until now. Waits for the disk.
    fn save(&self, ctx: &Ctx) -> Result<(), StoreError> {
        let config = ctx.cfg().statistics;
        let mut guard = self.lock();
        let inner = &mut *guard;
        let sent = inner.sent_since(ctx);
        if !config.enabled || matches!(inner.file, File::None) {
            ctx.sessions.take_hours();
            return Ok(());
        }
        // While the file can't be used, they stay where they are added up; only the bytes get lost.
        let File::Open(stats) = &inner.file else {
            return Ok(());
        };
        let keep = u64::from(config.hours_keep_days) * 24 * HOUR;
        let keep_from = unix_now().saturating_sub(keep);
        if let Some((batch, hours)) = &inner.pending {
            stats.add(batch, hours, keep_from)?;
            inner.pending = None;
        }
        let mut new: HashMap<(u64, Arc<str>), Totals> = HashMap::new();
        for (mount, start, totals) in ctx.sessions.take_hours().into_iter().chain(sent) {
            new.entry((start, mount)).or_default().add(&totals);
        }
        if new.is_empty() {
            return Ok(());
        }
        let hours = new.into_iter().map(|((start, mount), totals)| Hour {
            start,
            mount: mount.to_string(),
            totals,
        });
        inner.batches += 1;
        let batch = format!("{}-{}", inner.run, inner.batches);
        let (batch, hours) = inner.pending.insert((batch, hours.collect()));
        stats.add(batch, hours, keep_from)?;
        inner.pending = None;
        Ok(())
    }

    fn save_or_say(&self, ctx: &Ctx) {
        let result = self.save(ctx);
        let mut inner = self.lock();
        match result {
            Ok(()) => {
                if std::mem::take(&mut inner.failing) {
                    tracing::info!("the listening hours are written down again");
                }
            }
            Err(e) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                if !std::mem::replace(&mut inner.failing, true) {
                    tracing::warn!(
                        "could not write down the listening hours, and will try again every minute: {e}"
                    );
                }
            }
        }
    }
}

impl Inner {
    /// The bytes that each mount sent since the last call, in the hour that most of that time was in.
    fn sent_since(&mut self, ctx: &Ctx) -> Vec<(Arc<str>, u64, Totals)> {
        let now = unix_now();
        let middle = self.looked.midpoint(now);
        self.looked = now;
        let mut out = Vec::new();
        let mut add = |m: &MountRuntime, before: u64| {
            let all = m.metrics().egress_bytes();
            let bytes = all.saturating_sub(before);
            if bytes > 0 {
                let totals = Totals {
                    bytes,
                    ..Totals::default()
                };
                out.push((Arc::clone(&m.path), middle - middle % HOUR, totals));
            }
            all
        };
        let mounts = ctx.mounts.sorted();
        let mut before = std::mem::take(&mut self.sent);
        for m in mounts {
            let old = before.remove(&m.path);
            let same = old.filter(|(old, _)| old.as_ptr() == Arc::as_ptr(&m));
            let all = add(&m, same.map_or(0, |(_, n)| n));
            self.sent
                .insert(Arc::clone(&m.path), (Arc::downgrade(&m), all));
        }
        // Gone from the config since, but not quite gone yet.
        for (old, n) in before.into_values() {
            if let Some(m) = old.upgrade() {
                add(&m, n);
            }
        }
        out
    }
}

/// What `f` finds in the file, with everything until now. One request at a time.
pub(crate) async fn read<T: Send + 'static>(
    ctx: &Arc<Ctx>,
    f: impl FnOnce(&Stats) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, NotRead> {
    if ctx.statistics.reading.swap(true, Ordering::Acquire) {
        return Err(NotRead::Busy);
    }
    let held = Arc::clone(ctx);
    let read = move || {
        // Also if it panics, or the client goes.
        let _turn = Turn(&held.statistics.reading);
        held.statistics.save_or_say(&held);
        let inner = held.statistics.lock();
        let File::Open(stats) = &inner.file else {
            return Err(NotRead::Off);
        };
        f(stats).map_err(|e| {
            tracing::error!("the listening hours can't be read: {e}");
            NotRead::Failed
        })
    };
    let found = tokio::task::spawn_blocking(read).await;
    found.unwrap_or(Err(NotRead::Failed))
}

struct Turn<'a>(&'a AtomicBool);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Writes them down now.
pub(crate) async fn save(ctx: &Arc<Ctx>) {
    let ctx = Arc::clone(ctx);
    let save = move || ctx.statistics.save_or_say(&ctx);
    if let Err(e) = tokio::task::spawn_blocking(save).await {
        tracing::error!(error = %e, "writing down the listening hours failed");
    }
}

/// Writes them down once a minute, and when an hour ends.
pub(crate) async fn run(ctx: Arc<Ctx>) {
    loop {
        // A second later, so that what belongs to the hour is in it.
        let left = HOUR - unix_now() % HOUR + 1;
        tokio::time::sleep(EVERY.min(Duration::from_secs(left))).await;
        save(&ctx).await;
    }
}
