//! The statistics file: how long people listened, by mount and hour (docs/SPEC.md "Accounting"). Nothing in it
//! is about a person.

use std::path::Path;

use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::db::{Db, Kind, META, StoreError, Table, damaged, failed};

/// The file's name inside the state directory.
pub const FILE: &str = "stats.redb";

/// Seconds in an hour.
pub const HOUR: u64 = 3600;

const HOURS: Table = TableDefinition::new("hours");
/// In [`META`]: the last batch that was added.
const BATCH: &str = "batch";

/// What is known about one hour, or a part of it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    /// Milliseconds listened, by all together.
    pub ms: u64,
    /// Connections that started.
    pub starts: u64,
    /// Of these, how many ended within a minute.
    pub short: u64,
    /// The most at once.
    pub peak: u64,
    /// Bytes of sound sent.
    pub bytes: u64,
}

impl Totals {
    /// Together with what is known about another part of the same mount's time.
    pub fn add(&mut self, other: &Self) {
        self.ms = self.ms.saturating_add(other.ms);
        self.starts = self.starts.saturating_add(other.starts);
        self.short = self.short.saturating_add(other.short);
        self.peak = self.peak.max(other.peak);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }

    /// True if there is nothing to write down.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// An hour of a mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hour {
    /// When it began: seconds since 1970.
    pub start: u64,
    pub mount: String,
    pub totals: Totals,
}

/// As it is in the file.
#[derive(Serialize, Deserialize)]
struct Record {
    v: u32,
    #[serde(flatten)]
    totals: Totals,
}

/// Sorted by time, so that a time can be read or deleted without looking at the others.
fn key(start: u64, mount: &str) -> String {
    format!("{start:012} {mount}")
}

fn parse(key: &str, record: &[u8]) -> Result<Hour, StoreError> {
    let bad = || StoreError::Damaged(format!("hour {key:?}"));
    let (start, mount) = key.split_once(' ').ok_or_else(bad)?;
    let r: Record = serde_json::from_slice(record).map_err(|_| bad())?;
    if r.v != 1 {
        return Err(bad());
    }
    Ok(Hour {
        start: start.parse().map_err(|_| bad())?,
        mount: mount.to_owned(),
        totals: r.totals,
    })
}

/// The statistics file, open. Calls wait for the disk: never use one on a thread that streams.
#[derive(Debug)]
pub struct Stats(Db);

impl Stats {
    /// Opens `stats.redb` in `dir`, or makes it if there is none.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        let kind = Kind {
            file: FILE,
            first: |tx| tx.open_table(HOURS).map(drop).map_err(failed),
            upgrades: &[],
        };
        Db::open(dir, &kind).map(Self)
    }

    /// Adds `new` to what is there, and forgets the hours before `keep_from`. On disk when this returns.
    ///
    /// `batch` is the name of this call. After an error nobody knows whether it was written: called again
    /// with the same name, before any other, it counts once.
    pub fn add(&self, batch: &str, new: &[Hour], keep_from: u64) -> Result<(), StoreError> {
        self.0.write(|tx| {
            let mut meta = tx.open_table(META).map_err(failed)?;
            let last = meta.insert(BATCH, batch.as_bytes()).map_err(failed)?;
            if last.is_some_and(|l| l.value() == batch.as_bytes()) {
                return Ok(());
            }
            let mut table = tx.open_table(HOURS).map_err(failed)?;
            for h in new {
                let key = key(h.start, &h.mount);
                let mut totals = h.totals;
                if let Some(old) = table.get(key.as_str()).map_err(failed)? {
                    totals.add(&parse(&key, old.value())?.totals);
                }
                let record = serde_json::to_vec(&Record { v: 1, totals }).map_err(failed)?;
                table
                    .insert(key.as_str(), record.as_slice())
                    .map_err(failed)?;
            }
            table
                .retain_in(..self::key(keep_from, "").as_str(), |_, _| false)
                .map_err(failed)?;
            Ok(())
        })
    }

    /// Gives `each` the hours that began from `since` on and before `until`, the oldest first.
    pub fn hours(
        &self,
        since: u64,
        until: u64,
        mut each: impl FnMut(Hour),
    ) -> Result<(), StoreError> {
        self.0.with(|db| {
            let read = db.begin_read().map_err(damaged)?;
            let table = read.open_table(HOURS).map_err(damaged)?;
            let (from, to) = (key(since, ""), key(until.max(since), ""));
            for entry in table.range(from.as_str()..to.as_str()).map_err(damaged)? {
                let (key, record) = entry.map_err(damaged)?;
                each(parse(key.value(), record.value())?);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::Dir;

    fn hour(start: u64, mount: &str, n: u64) -> Hour {
        let totals = Totals {
            ms: n,
            starts: n,
            short: n / 2,
            peak: n,
            bytes: 10 * n,
        };
        Hour {
            start,
            mount: mount.into(),
            totals,
        }
    }

    fn all(s: &Stats, since: u64, until: u64) -> Vec<Hour> {
        let mut out = Vec::new();
        s.hours(since, until, |h| out.push(h)).unwrap();
        out
    }

    #[test]
    fn parts_of_an_hour_are_added_up() {
        let dir = Dir::new("stats");
        let s = Stats::open(&dir.0).unwrap();
        let t = 1_800_000_000;
        s.add("a", &[hour(t, "/b", 4), hour(t, "/a", 1)], 0)
            .unwrap();
        s.add("b", &[hour(t, "/b", 2), hour(t + HOUR, "/b", 7)], 0)
            .unwrap();
        drop(s);
        let s = Stats::open(&dir.0).unwrap();
        let mut sum = hour(t, "/b", 6);
        sum.totals.peak = 4;
        let (a, later) = (hour(t, "/a", 1), hour(t + HOUR, "/b", 7));
        assert_eq!(all(&s, 0, u64::MAX), [a, sum, later.clone()]);
        assert_eq!(all(&s, t + 1, t + HOUR + 1), std::slice::from_ref(&later));
        assert_eq!(all(&s, t + 1, t + HOUR), []);
        assert_eq!(all(&s, t + HOUR, t), []);
        // What is too old goes, and only that.
        s.add("c", &[], t + HOUR).unwrap();
        assert_eq!(all(&s, 0, u64::MAX), [later]);
    }

    /// The disk may say no although it has it.
    #[test]
    fn what_is_written_twice_counts_once() {
        let dir = Dir::new("stats-twice");
        let s = Stats::open(&dir.0).unwrap();
        let one = [hour(HOUR, "/a", 5)];
        s.add("x-1", &one, 0).unwrap();
        s.add("x-1", &one, 0).unwrap();
        assert_eq!(all(&s, 0, u64::MAX), one);
        s.add("x-2", &one, 0).unwrap();
        assert_eq!(all(&s, 0, u64::MAX)[0].totals.ms, 10);
    }

    #[test]
    fn a_full_disk_changes_nothing() {
        let dir = Dir::new("stats-full");
        let s = Stats::open(&dir.0).unwrap();
        let full = s.0.full.clone();
        *s.0.db.lock().unwrap() = None;
        s.add("1", &[hour(HOUR, "/a", 5)], 0).unwrap();
        full.set(true);
        assert!(s.add("2", &[hour(HOUR, "/a", 1)], 0).is_err());
        full.set(false);
        assert_eq!(all(&s, 0, u64::MAX), [hour(HOUR, "/a", 5)]);
        s.add("2", &[hour(HOUR, "/a", 1)], 0).unwrap();
        assert_eq!(all(&s, 0, u64::MAX)[0].totals.ms, 6);
    }
}
