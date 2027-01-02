//! Reading the log, the newest line first.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::files::{Part, parts};
use crate::record::Event;
use crate::time::{self, Day};

/// Most of one file that is read. Ours are smaller.
const MAX_FILE: u64 = 32 * 1024 * 1024;

/// Which part of the files, and how much of it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Span {
    /// Not older than this time (milliseconds since 1970).
    pub since: Option<u64>,
    /// Older than this time.
    pub until: Option<u64>,
    /// Go on where an answer ended.
    pub cursor: Option<Cursor>,
    /// At most this many.
    pub limit: usize,
}

impl Span {
    pub(crate) fn has(&self, at: u64) -> bool {
        self.since.is_none_or(|t| at >= t) && self.until.is_none_or(|t| at < t)
    }
}

/// Says which lines are wanted.
pub trait Pick {
    fn span(&self) -> Span;
    /// Whether it wants this line, a JSON object; `None`: it makes no sense.
    fn pick(&self, line: &str) -> Option<bool>;
}

/// Which lines of the audit log, all of what is given.
#[derive(Debug, Clone, Default)]
pub struct Query {
    /// Not older than this time (milliseconds since 1970).
    pub since: Option<u64>,
    /// Older than this time.
    pub until: Option<u64>,
    pub mount: Option<String>,
    /// The ID of a token that did something or had something done to it, or of a listen key.
    pub token: Option<String>,
    pub event: Option<Event>,
    /// Go on where an answer ended.
    pub cursor: Option<Cursor>,
    /// At most this many.
    pub limit: usize,
}

/// A place in the log: all that is before this byte of this file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    part: Part,
    before: u64,
}

impl std::fmt::Display for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}_{}", self.part, self.before)
    }
}

impl FromStr for Cursor {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let (part, before) = text.split_once('_').ok_or(())?;
        Ok(Self {
            part: part.parse()?,
            before: before.parse().map_err(|_| ())?,
        })
    }
}

/// A part of the answer.
#[derive(Debug, Default)]
pub struct Page {
    /// The lines as they are in the file: each a JSON object.
    pub lines: Vec<String>,
    /// Where to go on; `None`: there are no more.
    pub next: Option<Cursor>,
    /// Lines passed over because they are damaged.
    pub unreadable: u64,
}

/// What a query looks at. Everything else in the line is left as it is.
#[derive(Deserialize)]
struct Seen<'a> {
    #[serde(borrow)]
    at: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    event: std::borrow::Cow<'a, str>,
    #[serde(borrow, default)]
    mount: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    mounts: Vec<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    by: Option<Holder<'a>>,
    #[serde(borrow, default)]
    token: Option<Holder<'a>>,
    #[serde(borrow, default)]
    listen_key: Option<Holder<'a>>,
    #[serde(borrow, default)]
    source: Option<Holder<'a>>,
}

#[derive(Deserialize)]
struct Holder<'a> {
    #[serde(borrow, default)]
    id: Option<std::borrow::Cow<'a, str>>,
}

impl Query {
    fn matches(&self, seen: &Seen<'_>, at: u64) -> bool {
        self.span().has(at)
            && self.event.is_none_or(|e| seen.event == e.as_str())
            && self.mount.as_ref().is_none_or(|m| {
                seen.mount.as_ref().is_some_and(|x| x == m) || seen.mounts.iter().any(|x| x == m)
            })
            && self.token.as_ref().is_none_or(|t| {
                [&seen.by, &seen.token, &seen.listen_key, &seen.source]
                    .into_iter()
                    .flatten()
                    .any(|h| h.id.as_ref().is_some_and(|id| id == t))
            })
    }
}

impl Pick for Query {
    fn span(&self) -> Span {
        Span {
            since: self.since,
            until: self.until,
            cursor: self.cursor,
            limit: self.limit,
        }
    }

    fn pick(&self, line: &str) -> Option<bool> {
        let seen: Seen<'_> = serde_json::from_str(line).ok()?;
        let at = time::parse(&seen.at)?;
        Some(self.matches(&seen, at))
    }
}

/// Reads the newest lines in `dir` that match. Stops after `budget`, perhaps with fewer lines than
/// there are: then [`Page::next`] is set.
pub fn read(dir: &Path, query: &impl Pick, budget: Duration) -> io::Result<Page> {
    let span = query.span();
    let started = Instant::now();
    let mut page = Page::default();
    let mut parts = match parts(dir) {
        // Nothing was ever written.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(page),
        other => other?,
    };
    parts.retain(|(p, _)| {
        span.cursor.is_none_or(|c| *p <= c.part)
            && span.since.is_none_or(|t| p.day >= Day::of(t))
            && span.until.is_none_or(|t| p.day <= Day::of(t))
    });
    let mut left = parts.into_iter().rev().peekable();
    while let Some((part, _)) = left.next() {
        let data = match load(&part.path(dir)) {
            Ok(data) => data,
            // Too old, just now.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let end = match span.cursor {
            Some(c) if c.part == part => usize::try_from(c.before).unwrap_or(usize::MAX),
            _ => usize::MAX,
        };
        let stopped = scan(&data[..end.min(data.len())], query, &mut page);
        let more = left.peek();
        if stopped > 0 {
            page.next = Some(Cursor {
                part,
                before: stopped as u64,
            });
            break;
        }
        let full = page.lines.len() >= span.limit;
        if let Some((next, _)) = more
            && (full || started.elapsed() >= budget)
        {
            page.next = Some(Cursor {
                part: *next,
                before: u64::MAX,
            });
            break;
        }
    }
    Ok(page)
}

fn load(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut data = Vec::new();
    if file.metadata()?.is_file() {
        file.take(MAX_FILE).read_to_end(&mut data)?;
    }
    Ok(data)
}

/// Looks at the lines of `data` from the last to the first, until `page` is full. Returns where the
/// last line that it looked at starts; 0: it looked at all. A piece of a line at the end is not
/// looked at: it is being written.
pub fn scan(data: &[u8], query: &impl Pick, page: &mut Page) -> usize {
    let start_of = |end: usize| {
        let before = data[..end].iter().rposition(|&b| b == b'\n');
        before.map_or(0, |i| i + 1)
    };
    let mut end = start_of(data.len());
    while end > 0 && page.lines.len() < query.span().limit {
        let start = start_of(end - 1);
        let line = &data[start..end - 1];
        end = start;
        if line.is_empty() {
            continue;
        }
        match object(line).and_then(|text| Some((text, query.pick(text)?))) {
            None => page.unreadable += 1,
            Some((text, true)) => page.lines.push(text.to_owned()),
            Some((_, false)) => {}
        }
    }
    end
}

fn object(line: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(line).ok()?;
    // An array would do for serde.
    (text.starts_with('{') && text.ends_with('}')).then_some(text)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;

    use serde_json::Value;

    use super::*;
    use crate::files::{Files, Limits};
    use crate::record::{Record, TokenRef, Who};

    const LONG: Duration = Duration::from_secs(60);

    pub(crate) fn temp(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cmx-audit-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    /// The `count` of every line, the newest first, in pages of 7.
    pub(crate) fn all(dir: &Path) -> Vec<u64> {
        let query = Query {
            limit: 7,
            ..Query::default()
        };
        counts(dir, query, LONG)
    }

    fn counts(dir: &Path, mut query: Query, budget: Duration) -> Vec<u64> {
        let mut out = Vec::new();
        loop {
            let page = read(dir, &query, budget).unwrap();
            assert!(page.lines.len() <= query.limit);
            for line in &page.lines {
                let v: Value = serde_json::from_str(line).unwrap();
                out.push(v["count"].as_u64().unwrap());
            }
            let Some(next) = page.next else {
                return out;
            };
            // As a client sends it.
            query.cursor = Some(next.to_string().parse().unwrap());
        }
    }

    #[test]
    fn filters_and_pages() {
        let dir = temp("filters");
        let mut files = Files::new(
            dir.clone(),
            Limits {
                keep_days: 90,
                max_size: 40_000,
            },
        );
        let t = time::parse("2027-01-04T12:00:00Z").unwrap();
        for n in 0..200 {
            let mut r = Record::new(if n % 2 == 0 {
                Event::SourceConnected
            } else {
                Event::TokenRevoked
            });
            // Three days, several parts each.
            r.at = t + n * time::DAY_MS / 100;
            r.count = Some(n);
            r.mount = (n % 3 == 0).then(|| "/live".to_owned());
            match n % 5 {
                0 => r.by = Some(Who::token("AAAAAAAA", "A")),
                1 => r.token = Some(TokenRef::new("AAAAAAAA", "A")),
                2 => r.source = Some(Who::token("AAAAAAAA", "A")),
                3 => r.mounts = vec!["/x".into(), "/live".into()],
                _ => {}
            }
            files.write(&[r]).unwrap();
        }
        let have = |f: &dyn Fn(u64) -> bool| (0..200).rev().filter(|n| f(*n)).collect::<Vec<_>>();
        let q = |limit| Query {
            limit,
            ..Query::default()
        };
        for limit in [1, 3, 200, 1000] {
            for budget in [LONG, Duration::ZERO] {
                let get = |query| counts(&dir, query, budget);
                assert_eq!(get(q(limit)), have(&|_| true));
                assert_eq!(
                    get(Query {
                        event: Some(Event::TokenRevoked),
                        ..q(limit)
                    }),
                    have(&|n| n % 2 == 1)
                );
                assert_eq!(
                    get(Query {
                        mount: Some("/live".into()),
                        ..q(limit)
                    }),
                    have(&|n| n % 3 == 0 || n % 5 == 3)
                );
                assert_eq!(
                    get(Query {
                        token: Some("AAAAAAAA".into()),
                        ..q(limit)
                    }),
                    have(&|n| n % 5 < 3)
                );
                assert_eq!(
                    get(Query {
                        since: Some(t + 60 * time::DAY_MS / 100),
                        until: Some(t + 170 * time::DAY_MS / 100),
                        ..q(limit)
                    }),
                    have(&|n| (60..170).contains(&n))
                );
            }
        }
        // Lines that come meanwhile don't move the pages.
        let first = read(&dir, &q(10), LONG).unwrap();
        let mut r = Record::new(Event::SourceConnected);
        r.at = t + 2 * time::DAY_MS;
        r.count = Some(999);
        files.write(&[r]).unwrap();
        let rest = Query {
            cursor: first.next,
            ..q(10)
        };
        assert_eq!(counts(&dir, rest, LONG)[0], 189);
    }

    #[test]
    fn nothing_there() {
        let dir = temp("nothing");
        assert!(all(&dir).is_empty());
        assert!(all(&dir.join("audit")).is_empty());
        let query = Query {
            cursor: Some("2027-01-04_5".parse().unwrap()),
            limit: 1,
            ..Query::default()
        };
        assert!(read(&dir, &query, LONG).unwrap().lines.is_empty());
    }

    #[test]
    fn damaged_lines_are_passed_over_and_counted() {
        let good = r#"{"v":1,"at":"2027-01-04T10:00:00.000Z","event":"later_version","new":[1]}"#;
        let data = [
            good.as_bytes(),
            b"",
            b"{",
            b"\0\0\0\0",
            b"[\"2027-01-04T10:00:00Z\",\"x\"]",
            br#"{"at":"yesterday","event":"x"}"#,
            br#"{"at":"2027-01-04T10:00:00Z"}"#,
            br#"{"at":"2027-01-04T10:00:00Z","event":1}"#,
            b"{\"at\":\"2027-01-04T10:00:00Z\",\"event\":\"\xff\"}",
            good.as_bytes(),
            // Being written.
            &good.as_bytes()[..30],
        ]
        .join(&b'\n');
        let query = Query {
            limit: 10,
            ..Query::default()
        };
        let mut page = Page::default();
        assert_eq!(scan(&data, &query, &mut page), 0);
        assert_eq!(page.lines, [good, good]);
        assert_eq!(page.unreadable, 7);
    }

    #[test]
    fn cursors() {
        for good in [
            "2027-01-04_0",
            "2027-01-04.3_512",
            "2027-01-04_18446744073709551615",
        ] {
            assert_eq!(good.parse::<Cursor>().unwrap().to_string(), good);
        }
        for bad in [
            "",
            "_",
            "2027-01-04",
            "2027-01-04_",
            "2027-01-04_-1",
            "../x_1",
        ] {
            assert!(bad.parse::<Cursor>().is_err(), "{bad}");
        }
    }
}
