//! The files: `2027-01-04.jsonl`, and `2027-01-04.1.jsonl` and so on when that gets large.

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Serialize;
use thiserror::Error;

use crate::record::Record;
use crate::time::Day;

/// Largest part of a day; the next line starts a new one. Reading takes a whole part into memory.
const MAX_PART: u64 = 8 * 1024 * 1024;
const SUFFIX: &str = ".jsonl";

/// What is written: one line each.
pub trait Entry: Serialize {
    /// When, in milliseconds since 1970. It is in the file of that day.
    fn at(&self) -> u64;
}

impl Entry for Record {
    fn at(&self) -> u64 {
        self.at
    }
}

/// One file: a day, or a part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Part {
    pub day: Day,
    /// 0 for the first.
    pub number: u32,
}

impl std::fmt::Display for Part {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.number {
            0 => write!(f, "{}", self.day),
            n => write!(f, "{}.{n}", self.day),
        }
    }
}

impl FromStr for Part {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let (day, number) = match text.split_once('.') {
            None => (text, 0),
            Some((day, n)) => (day, n.parse().map_err(|_| ())?),
        };
        let part = Self {
            day: Day::parse(day).ok_or(())?,
            number,
        };
        // Not `.0`, `.01` or `.+1`: one name for each.
        if part.to_string() == text {
            Ok(part)
        } else {
            Err(())
        }
    }
}

impl Part {
    /// Its file.
    pub fn path(self, dir: &Path) -> PathBuf {
        dir.join(format!("{self}{SUFFIX}"))
    }
}

/// The files there are, the oldest first, with their sizes. Anything else in the directory is not
/// ours.
pub(crate) fn parts(dir: &Path) -> io::Result<Vec<(Part, u64)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let part = entry
            .file_name()
            .to_str()
            .and_then(|n| n.strip_suffix(SUFFIX))
            .and_then(|n| n.parse::<Part>().ok());
        if let Some(part) = part {
            match entry.metadata() {
                Ok(m) if !m.is_dir() => found.push((part, m.len())),
                Ok(_) => {}
                // Deleted just now.
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// How much is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub keep_days: u32,
    pub max_size: u64,
}

impl Limits {
    fn part(self) -> u64 {
        (self.max_size / 8).min(MAX_PART)
    }
}

/// Makes the directory if it isn't there, for this user only. Not the one it is in.
pub fn create_dir(dir: &Path) -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        other => other,
    }
}

struct Open {
    part: Part,
    file: File,
    len: u64,
}

/// Not everything could be written.
#[derive(Debug, Error)]
#[error("{error}")]
pub struct Failed {
    /// How many records were, from the first on.
    pub written: usize,
    #[source]
    pub error: io::Error,
}

/// Writes records and deletes old files.
pub struct Files {
    dir: PathBuf,
    limits: Limits,
    open: Option<Open>,
    /// Bytes in the other files.
    others: u64,
    /// The day old files were last looked for.
    pruned: Option<Day>,
}

impl Files {
    /// Nothing is touched before the first write.
    pub fn new(dir: PathBuf, limits: Limits) -> Self {
        Self {
            dir,
            limits,
            open: None,
            others: 0,
            pruned: None,
        }
    }

    /// Applies new limits at the next write or [`Self::tidy`].
    pub fn set_limits(&mut self, limits: Limits) {
        if self.limits != limits {
            self.limits = limits;
            self.pruned = None;
        }
    }

    /// Adds records, each to the file of its day. They are on the disk when this returns.
    pub fn write<E: Entry>(&mut self, records: &[E]) -> Result<(), Failed> {
        let mut written = 0;
        for same in records.chunk_by(|a, b| Day::of(a.at()) == Day::of(b.at())) {
            self.write_day(Day::of(same[0].at()), same)
                .map_err(|error| Failed { written, error })?;
            written += same.len();
        }
        Ok(())
    }

    fn write_day<E: Entry>(&mut self, day: Day, records: &[E]) -> io::Result<()> {
        let mut lines = Vec::new();
        for r in records {
            serde_json::to_writer(&mut lines, r)?;
            lines.push(b'\n');
        }
        let limit = self.limits.part();
        let mut open = match self.open.take() {
            Some(o) if o.part.day == day && o.len < limit => o,
            _ => self.open_part(day, limit)?,
        };
        let done = open
            .file
            .write_all(&lines)
            .and_then(|()| open.file.sync_data());
        if let Err(e) = done {
            // None of them, rather than one and a half.
            let _ = open.file.set_len(open.len);
            return Err(e);
        }
        open.len += lines.len() as u64;
        let total = self.others + open.len;
        self.open = Some(open);
        if (total > self.limits.max_size || self.pruned != Some(day)) && self.prune(day).is_err() {
            // These lines are written. `tidy` tries again, and says what is wrong.
            self.pruned = None;
        }
        Ok(())
    }

    /// The last part of the day, or a new one if that is full.
    fn open_part(&mut self, day: Day, limit: u64) -> io::Result<Open> {
        create_dir(&self.dir)?;
        self.pruned = None;
        let last = parts(&self.dir)?
            .into_iter()
            .rfind(|(p, _)| p.day == day)
            .map(|(p, len)| if len < limit { p.number } else { p.number + 1 });
        let part = Part {
            day,
            number: last.unwrap_or(0),
        };
        let path = part.path(&self.dir);
        let mut options = OpenOptions::new();
        options.append(true).create(true).mode(0o600);
        let mut file = options.open(&path)?;
        let mut len = file.metadata()?.len();
        if len > 0 && !ends_line(&path)? {
            // Cut off by a crash: only that line is lost, not the next one too.
            file.write_all(b"\n")?;
            len += 1;
        }
        // A new file's name, not only what is in it.
        File::open(&self.dir)?.sync_all()?;
        Ok(Open { part, file, len })
    }

    /// Deletes old files if that wasn't done today.
    pub fn tidy(&mut self, now: u64) -> io::Result<()> {
        let today = Day::of(now);
        if self.pruned == Some(today) {
            return Ok(());
        }
        match self.prune(today) {
            // Never written anything.
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }

    /// Deletes what is too old, then the oldest until the rest is small enough. Never the file in
    /// use.
    fn prune(&mut self, today: Day) -> io::Result<()> {
        let current = self.open.as_ref().map(|o| o.part);
        let mut parts = parts(&self.dir)?;
        parts.retain(|(p, _)| Some(*p) != current);
        let mut left: u64 = parts.iter().map(|(_, len)| len).sum();
        let in_use = self.open.as_ref().map_or(0, |o| o.len);
        for (part, len) in parts {
            let old = today.since(part.day) >= u64::from(self.limits.keep_days);
            if !old && left + in_use <= self.limits.max_size {
                break;
            }
            match std::fs::remove_file(part.path(&self.dir)) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => left -= len,
            }
        }
        self.others = left;
        self.pruned = Some(today);
        Ok(())
    }
}

/// Whether the file's last byte ends a line.
fn ends_line(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    Ok(last == *b"\n")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::read::tests::{all, temp};
    use crate::record::Event;
    use crate::time::{DAY_MS, parse};

    const LIMITS: Limits = Limits {
        keep_days: 90,
        max_size: 100_000_000,
    };

    fn record(at: u64, n: u64) -> Record {
        Record {
            at,
            count: Some(n),
            ..Record::new(Event::TokenUsed)
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let all = parts(dir).unwrap().into_iter();
        all.map(|(p, _)| p.to_string()).collect()
    }

    #[test]
    fn each_day_has_a_file_that_only_we_can_read() {
        let dir = temp("days").join("audit");
        let mut files = Files::new(dir.clone(), LIMITS);
        let t = parse("2027-01-04T23:59:59.999Z").unwrap();
        files
            .write(&[record(t, 1), record(t + 1, 2), record(t + 2, 3)])
            .unwrap();
        // The clock goes back, and forward again.
        files.write(&[record(t - 5000, 4)]).unwrap();
        files.write(&[record(t + 9000, 5)]).unwrap();
        assert_eq!(names(&dir), ["2027-01-04", "2027-01-05"]);
        assert_eq!(all(&dir), [5, 3, 2, 4, 1]);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("2027-01-04.jsonl")), 0o600);
    }

    #[test]
    fn age_counts_also_after_days_without_the_server() {
        let dir = temp("age");
        let limits = Limits {
            keep_days: 3,
            ..LIMITS
        };
        let t = parse("2027-01-10").unwrap();
        let mut files = Files::new(dir.clone(), limits);
        for d in 0..5 {
            files.write(&[record(t + d * DAY_MS, d)]).unwrap();
        }
        assert_eq!(names(&dir), ["2027-01-12", "2027-01-13", "2027-01-14"]);
        let ours = ["notes.txt", "2020-01-01.jsonl.bak", "2020-01-01.0.jsonl"];
        for name in ours {
            std::fs::write(dir.join(name), "not ours").unwrap();
        }
        // Another process, two days later, that has nothing to write.
        let mut files = Files::new(dir.clone(), limits);
        files.tidy(t + 6 * DAY_MS).unwrap();
        assert_eq!(names(&dir), ["2027-01-14"]);
        files.tidy(t + 60 * DAY_MS).unwrap();
        assert!(names(&dir).is_empty());
        assert!(ours.iter().all(|n| dir.join(n).exists()));
        // A clock far behind deletes nothing.
        files.write(&[record(t, 1)]).unwrap();
        files.tidy(0).unwrap();
        assert_eq!(names(&dir), ["2027-01-10"]);
    }

    #[test]
    fn size_counts_also_within_one_day() {
        let dir = temp("size");
        let limits = Limits {
            max_size: 80_000,
            ..LIMITS
        };
        let t = parse("2027-01-04").unwrap();
        let mut files = Files::new(dir.clone(), limits);
        files.write(&[record(t - DAY_MS, 0)]).unwrap();
        for n in 0..3000 {
            files.write(&[record(t + n, n)]).unwrap();
            if n % 100 == 0 {
                let size: u64 = parts(&dir).unwrap().iter().map(|p| p.1).sum();
                assert!(size <= limits.max_size, "{size}");
            }
        }
        let left = all(&dir);
        assert!(left.len() > 700, "{}", left.len());
        let newest: Vec<u64> = (0..left.len() as u64).map(|i| 2999 - i).collect();
        assert_eq!(left, newest);
        // A lower limit counts at once, the file in use included.
        files.set_limits(Limits {
            max_size: 30_000,
            ..LIMITS
        });
        files.tidy(t).unwrap();
        let size: u64 = parts(&dir).unwrap().iter().map(|p| p.1).sum();
        assert!(size <= 30_000, "{size}");
        assert_eq!(all(&dir)[0], 2999);
    }

    #[test]
    fn a_line_cut_off_by_a_crash_costs_only_itself() {
        let dir = temp("crash");
        let t = parse("2027-01-04").unwrap();
        Files::new(dir.clone(), LIMITS)
            .write(&[record(t, 1), record(t, 2)])
            .unwrap();
        let path = dir.join("2027-01-04.jsonl");
        let whole = std::fs::read(&path).unwrap();
        for lost in 1..60 {
            std::fs::write(&path, &whole[..whole.len() - lost]).unwrap();
            Files::new(dir.clone(), LIMITS)
                .write(&[record(t, 3)])
                .unwrap();
            let expected: &[u64] = if lost == 1 { &[3, 2, 1] } else { &[3, 1] };
            assert_eq!(all(&dir), expected, "{lost}");
        }
    }

    #[test]
    fn a_full_disk_leaves_no_half_lines() {
        let dir = temp("full");
        let t = parse("2027-01-04").unwrap();
        let mut files = Files::new(dir.clone(), LIMITS);
        symlink("/dev/full", dir.join("2027-01-05.jsonl")).unwrap();
        let failed = files
            .write(&[record(t, 1), record(t, 2), record(t + DAY_MS, 3)])
            .unwrap_err();
        assert_eq!(failed.written, 2);
        assert_eq!(failed.error.kind(), ErrorKind::StorageFull);
        // There is room again.
        std::fs::remove_file(dir.join("2027-01-05.jsonl")).unwrap();
        files.write(&[record(t + DAY_MS, 4)]).unwrap();
        assert_eq!(all(&dir), [4, 2, 1]);
    }

    #[test]
    fn a_directory_that_is_gone_is_made_again_but_not_its_parent() {
        let dir = temp("gone");
        let mut files = Files::new(dir.join("audit"), LIMITS);
        let t = parse("2027-01-04").unwrap();
        files.write(&[record(t, 1)]).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // The open file has no name any more; the next day needs a new one.
        assert!(files.write(&[record(t + DAY_MS, 2)]).is_err());
        assert!(!dir.exists());
        std::fs::create_dir(&dir).unwrap();
        files.write(&[record(t + DAY_MS, 3)]).unwrap();
        assert_eq!(all(&dir.join("audit")), [3]);
    }

    #[test]
    fn part_names() {
        for good in ["2027-01-04", "2027-01-04.1", "2027-01-04.4294967295"] {
            assert_eq!(good.parse::<Part>().unwrap().to_string(), good);
        }
        for bad in [
            "",
            "2027-01-04.",
            "2027-01-04.0",
            "2027-01-04.01",
            "2027-01-04.+1",
            "2027-01-04.4294967296",
            "2027-01-04.1.1",
            "2027-01-32",
        ] {
            assert!(bad.parse::<Part>().is_err(), "{bad}");
        }
    }
}
