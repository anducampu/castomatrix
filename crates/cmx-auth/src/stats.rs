//! The statistics file: how long people listened, by mount and hour, and to which songs (docs/SPEC.md
//! "Accounting"). Nothing in it is about a person.

use std::path::Path;

use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::db::{Db, Kind, META, StoreError, Table, damaged, failed};

/// The file's name inside the state directory.
pub const FILE: &str = "stats.redb";

/// Seconds in an hour.
pub const HOUR: u64 = 3600;

const HOURS: Table = TableDefinition::new("hours");
/// Since schema version 2.
const SONGS: Table = TableDefinition::new("songs");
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

/// What was played.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Title {
    /// `Artist - Title`, as players show it.
    pub display: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artist: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isrc: Option<String>,
}

/// A song that the listeners of a mount heard, or as much of it as there was until now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Song {
    /// Milliseconds since 1970.
    pub start: u64,
    pub end: u64,
    pub mount: String,
    pub title: Title,
    /// How many heard some of it.
    pub listeners: u64,
    /// Milliseconds listened, by all together.
    pub ms: u64,
}

/// As it is in the file.
#[derive(Serialize, Deserialize)]
struct SongRecord {
    v: u32,
    end: u64,
    listeners: u64,
    ms: u64,
    #[serde(flatten)]
    title: Title,
}

/// Where a song is in the list: when it began, and its mount.
pub type Place = (u64, String);

/// What is added in one go.
#[derive(Debug, Default)]
pub struct New {
    pub hours: Vec<Hour>,
    /// Instead of what is there about a song with the same start and mount.
    pub songs: Vec<Song>,
}

/// What is not forgotten.
#[derive(Debug, Clone, Copy, Default)]
pub struct Keep {
    /// Hours from this one on, in seconds since 1970.
    pub hours_from: u64,
    /// Songs that began from then on, in milliseconds since 1970.
    pub songs_from: u64,
}

/// Which songs.
#[derive(Debug, Clone, Default)]
pub struct SongQuery {
    /// Began from then on, in milliseconds since 1970.
    pub since: u64,
    /// Began before.
    pub until: u64,
    pub mount: Option<String>,
    /// Only what is on one of these mounts: whoever asks may not see the others.
    pub only: Option<Vec<String>>,
    /// Go on after this one.
    pub after: Option<Place>,
    pub limit: usize,
}

/// When an entry with this name began, and its mount. A name that isn't written like this is damaged: the time
/// could be any number, and the entry is not where it is looked for.
fn named(key: &str, digits: usize) -> Option<(u64, &str)> {
    let (start, mount) = key.split_once(' ')?;
    let time = start.len() == digits && start.bytes().all(|b| b.is_ascii_digit());
    Some((start.parse().ok().filter(|_| time)?, mount))
}

pub(crate) fn song_key(start: u64, mount: &str) -> String {
    format!("{start:015} {mount}")
}

pub(crate) fn song_record(s: &Song) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&SongRecord {
        v: 1,
        end: s.end,
        listeners: s.listeners,
        ms: s.ms,
        title: s.title.clone(),
    })
}

pub(crate) fn parse_song(key: &str, record: &[u8]) -> Result<Song, StoreError> {
    let bad = || StoreError::Damaged(format!("song {key:?}"));
    let (start, mount) = named(key, 15).ok_or_else(bad)?;
    let r: SongRecord = serde_json::from_slice(record).map_err(|_| bad())?;
    if r.v != 1 {
        return Err(bad());
    }
    Ok(Song {
        start,
        end: r.end,
        mount: mount.to_owned(),
        title: r.title,
        listeners: r.listeners,
        ms: r.ms,
    })
}

/// As it is in the file.
#[derive(Serialize, Deserialize)]
struct Record {
    v: u32,
    #[serde(flatten)]
    totals: Totals,
}

/// Sorted by time, so that a time can be read or deleted without looking at the others.
pub(crate) fn key(start: u64, mount: &str) -> String {
    format!("{start:012} {mount}")
}

pub(crate) fn record(totals: Totals) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&Record { v: 1, totals })
}

pub(crate) fn parse(key: &str, record: &[u8]) -> Result<Hour, StoreError> {
    let bad = || StoreError::Damaged(format!("hour {key:?}"));
    let (start, mount) = named(key, 12).ok_or_else(bad)?;
    let r: Record = serde_json::from_slice(record).map_err(|_| bad())?;
    if r.v != 1 {
        return Err(bad());
    }
    Ok(Hour {
        start,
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
            upgrades: &[|tx| tx.open_table(SONGS).map(drop).map_err(failed)],
        };
        Db::open(dir, &kind).map(Self)
    }

    /// Adds `new` to what is there, and forgets what is too old. On disk when this returns.
    ///
    /// `batch` is the name of this call. After an error nobody knows whether it was written: called again
    /// with the same name, before any other, it counts once.
    pub fn add(&self, batch: &str, new: &New, keep: Keep) -> Result<(), StoreError> {
        self.0.write(|tx| {
            let mut meta = tx.open_table(META).map_err(failed)?;
            let last = meta.insert(BATCH, batch.as_bytes()).map_err(failed)?;
            if last.is_some_and(|l| l.value() == batch.as_bytes()) {
                return Ok(());
            }
            let mut table = tx.open_table(HOURS).map_err(failed)?;
            for h in &new.hours {
                let key = key(h.start, &h.mount);
                let mut totals = h.totals;
                if let Some(old) = table.get(key.as_str()).map_err(failed)? {
                    totals.add(&parse(&key, old.value())?.totals);
                }
                let record = record(totals).map_err(failed)?;
                table
                    .insert(key.as_str(), record.as_slice())
                    .map_err(failed)?;
            }
            table
                .retain_in(..self::key(keep.hours_from, "").as_str(), |_, _| false)
                .map_err(failed)?;
            let mut table = tx.open_table(SONGS).map_err(failed)?;
            for s in &new.songs {
                let record = song_record(s).map_err(failed)?;
                table
                    .insert(song_key(s.start, &s.mount).as_str(), record.as_slice())
                    .map_err(failed)?;
            }
            table
                .retain_in(..song_key(keep.songs_from, "").as_str(), |_, _| false)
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

    /// Songs, the newest first, and where to go on if there are more.
    pub fn songs(&self, query: &SongQuery) -> Result<(Vec<Song>, Option<Place>), StoreError> {
        self.0.with(|db| {
            let read = db.begin_read().map_err(damaged)?;
            let table = read.open_table(SONGS).map_err(damaged)?;
            let from = song_key(query.since, "");
            let mut to = song_key(query.until.max(query.since), "");
            if let Some((start, mount)) = &query.after {
                to = to.min(song_key(*start, mount)).max(from.clone());
            }
            let mut out: Vec<Song> = Vec::new();
            let all = table.range(from.as_str()..to.as_str()).map_err(damaged)?;
            for entry in all.rev() {
                let (key, record) = entry.map_err(damaged)?;
                let key = key.value();
                let on = key.split_once(' ').map_or("", |(_, mount)| mount);
                let own = |all: &Vec<String>| all.iter().any(|m| m == on);
                if query.mount.as_ref().is_some_and(|m| m != on)
                    || !query.only.as_ref().is_none_or(own)
                {
                    continue;
                }
                if out.len() >= query.limit {
                    let last = out.last().map(|s| (s.start, s.mount.clone()));
                    return Ok((out, last));
                }
                out.push(parse_song(key, record.value())?);
            }
            Ok((out, None))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::Dir;

    /// Found by fuzzing: a damaged name was taken for a time so late that adding it up overflows, and for one
    /// under which the hour is not found again.
    #[test]
    fn names_that_the_server_does_not_write() {
        let totals = record(Totals::default()).unwrap();
        assert!(parse("001799056800 /a", &totals).is_ok());
        for bad in [
            "0017990568010 /a",
            "18446744073709551615 /a",
            "1799056800 /a",
            "+01799056800 /a",
            "001799056800",
        ] {
            assert!(parse(bad, &totals).is_err(), "{bad}");
        }
        let played = song_record(&song(1, "/a", 1)).unwrap();
        assert!(parse_song("001799056800000 /a", &played).is_ok());
        for bad in ["18446744073709551615 /a", "1 /a", "+01799056800000 /a"] {
            assert!(parse_song(bad, &played).is_err(), "{bad}");
        }
    }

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

    fn hours(all: &[Hour]) -> New {
        New {
            hours: all.to_vec(),
            songs: Vec::new(),
        }
    }

    fn from(hours_from: u64) -> Keep {
        Keep {
            hours_from,
            songs_from: 0,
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
        s.add("a", &hours(&[hour(t, "/b", 4), hour(t, "/a", 1)]), from(0))
            .unwrap();
        s.add(
            "b",
            &hours(&[hour(t, "/b", 2), hour(t + HOUR, "/b", 7)]),
            from(0),
        )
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
        s.add("c", &hours(&[]), from(t + HOUR)).unwrap();
        assert_eq!(all(&s, 0, u64::MAX), [later]);
    }

    /// The disk may say no although it has it.
    #[test]
    fn what_is_written_twice_counts_once() {
        let dir = Dir::new("stats-twice");
        let s = Stats::open(&dir.0).unwrap();
        let one = [hour(HOUR, "/a", 5)];
        s.add("x-1", &hours(&one), from(0)).unwrap();
        s.add("x-1", &hours(&one), from(0)).unwrap();
        assert_eq!(all(&s, 0, u64::MAX), one);
        s.add("x-2", &hours(&one), from(0)).unwrap();
        assert_eq!(all(&s, 0, u64::MAX)[0].totals.ms, 10);
    }

    #[test]
    fn a_full_disk_changes_nothing() {
        let dir = Dir::new("stats-full");
        let s = Stats::open(&dir.0).unwrap();
        let full = s.0.full.clone();
        *s.0.db.lock().unwrap() = None;
        s.add("1", &hours(&[hour(HOUR, "/a", 5)]), from(0)).unwrap();
        full.set(true);
        assert!(s.add("2", &hours(&[hour(HOUR, "/a", 1)]), from(0)).is_err());
        full.set(false);
        assert_eq!(all(&s, 0, u64::MAX), [hour(HOUR, "/a", 5)]);
        s.add("2", &hours(&[hour(HOUR, "/a", 1)]), from(0)).unwrap();
        assert_eq!(all(&s, 0, u64::MAX)[0].totals.ms, 6);
    }

    fn song(start: u64, mount: &str, n: u64) -> Song {
        Song {
            start,
            end: start + n,
            mount: mount.into(),
            title: Title {
                display: format!("A - {n}"),
                artist: Some("A".into()),
                ..Title::default()
            },
            listeners: n,
            ms: n,
        }
    }

    #[test]
    fn songs_are_written_again_while_they_play_and_read_in_pages() {
        let dir = Dir::new("stats-songs");
        let s = Stats::open(&dir.0).unwrap();
        let add = |batch: &str, songs: &[Song], songs_from| {
            let new = New {
                hours: Vec::new(),
                songs: songs.to_vec(),
            };
            let keep = Keep {
                hours_from: 0,
                songs_from,
            };
            s.add(batch, &new, keep).unwrap();
        };
        add("a", &[song(1000, "/a", 1), song(1000, "/b", 2)], 0);
        add(
            "b",
            &[
                song(1000, "/a", 9),
                song(2000, "/a", 3),
                song(3000, "/b", 4),
            ],
            0,
        );
        let q = |limit| SongQuery {
            until: u64::MAX,
            limit,
            ..SongQuery::default()
        };
        let newest_first = [
            song(3000, "/b", 4),
            song(2000, "/a", 3),
            song(1000, "/b", 2),
            song(1000, "/a", 9),
        ];
        for limit in 1..6 {
            let (mut got, mut query) = (Vec::new(), q(limit));
            loop {
                let (page, next) = s.songs(&query).unwrap();
                assert!(page.len() <= limit);
                got.extend(page);
                query.after = next;
                if query.after.is_none() {
                    break;
                }
            }
            assert_eq!(got, newest_first, "{limit}");
        }
        let one = |change: fn(&mut SongQuery)| {
            let mut query = q(9);
            change(&mut query);
            s.songs(&query).unwrap().0
        };
        assert_eq!(
            one(|q| q.mount = Some("/b".into())),
            [song(3000, "/b", 4), song(1000, "/b", 2)]
        );
        assert_eq!(
            one(|q| (q.since, q.until) = (2000, 3000)),
            [song(2000, "/a", 3)]
        );
        assert_eq!(one(|q| (q.since, q.until) = (3000, 2000)), []);
        // Nor that there is more, where the rest is none of theirs.
        let mut theirs = q(2);
        theirs.only = Some(vec!["/a".into()]);
        let (found, next) = s.songs(&theirs).unwrap();
        assert_eq!((found.len(), next), (2, None));
        assert!(found.iter().all(|s| s.mount == "/a"));
        assert_eq!(
            one(|q| (q.since, q.after) = (2000, Some((5, "/x".into())))),
            []
        );
        add("c", &[], 2000);
        assert_eq!(one(|_| ()), newest_first[..2]);
    }

    #[test]
    fn a_file_from_before_the_songs_is_upgraded() {
        let dir = Dir::new("stats-v1");
        let kind = Kind {
            file: FILE,
            first: |tx| tx.open_table(HOURS).map(drop).map_err(failed),
            upgrades: &[],
        };
        drop(Db::open(&dir.0, &kind).unwrap());
        let s = Stats::open(&dir.0).unwrap();
        s.add("a", &hours(&[hour(HOUR, "/a", 5)]), from(0)).unwrap();
        assert_eq!(s.songs(&SongQuery::default()).unwrap(), (vec![], None));
        assert!(dir.0.join("stats.redb.v1").exists());
    }
}
