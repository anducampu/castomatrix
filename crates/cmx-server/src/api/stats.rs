//! `GET /api/v1/stats/hours` and `/stats/songs`: how long people listened, by mount and hour, day or month, and
//! to which songs.

use std::collections::BTreeMap;
use std::sync::Arc;

use cmx_api::answers::{By, Hours, Period, Song, Songs};
use cmx_audit::time;
use cmx_auth::stats::{Hour, Place, SongQuery, Totals};
use cmx_icy::query;
use cmx_icy::request::RequestHead;

use super::show::date;
use super::{Who, error, ok, unknown_mount};
use crate::audit::NotRead;
use crate::conn::Ctx;

/// Rows in one answer, at most: 30 days by hour of 69 mounts.
const MAX_ROWS: usize = 50_000;
/// Without `since`: so many days back.
const DAYS: u64 = 30;
pub(super) const WHEN: &str =
    "since and until must be a day or a time in UTC: 2027-01-04 or 2027-01-04T19:58:02Z";

struct Wanted {
    /// In milliseconds since 1970.
    since: u64,
    until: u64,
    by: By,
    mount: Option<String>,
}

fn wanted(head: &RequestHead, now: u64) -> Result<Wanted, &'static str> {
    let (mut since, mut until, mut by, mut mount) = (None, None, By::Day, None);
    for (key, value) in head.query.as_deref().map(query::parse).unwrap_or_default() {
        let value = std::str::from_utf8(&value).map_err(|_| "the query is not UTF-8")?;
        match &*key {
            "since" => since = Some(time::parse(value).ok_or(WHEN)?),
            "until" => until = Some(time::parse(value).ok_or(WHEN)?),
            "by" => {
                by = match value {
                    "hour" => By::Hour,
                    "day" => By::Day,
                    "month" => By::Month,
                    _ => return Err("by must be hour, day or month"),
                }
            }
            "mount" => mount = Some(value.to_owned()),
            _ => return Err("the query may have since, until, by and mount"),
        }
    }
    let until = until.unwrap_or(now);
    Ok(Wanted {
        since: since.unwrap_or_else(|| {
            let first = until.saturating_sub(DAYS * time::DAY_MS);
            first - first % time::DAY_MS
        }),
        until,
        by,
        mount,
    })
}

/// When the period began that `ms` is in, in seconds since 1970.
fn start(by: By, ms: u64) -> u64 {
    match by {
        By::Hour => ms - ms % (time::DAY_MS / 24),
        By::Day => ms - ms % time::DAY_MS,
        By::Month => {
            let month = time::format(ms).get(..7).map(|m| format!("{m}-01"));
            month.and_then(|m| time::parse(&m)).unwrap_or(ms)
        }
    }
    .div_euclid(1000)
}

/// Whether `mount` is none of those that the token is for.
fn is_foreign(mount: Option<&str>, only: Option<&[String]>) -> bool {
    mount.is_some_and(|m| only.is_some_and(|all| !all.iter().any(|own| own == m)))
}

/// Adds hours up to rows.
struct Sum {
    by: By,
    mount: Option<String>,
    /// What the token is for.
    only: Option<Vec<String>>,
    rows: BTreeMap<(u64, String), Totals>,
    too_many: bool,
}

impl Sum {
    fn add(&mut self, h: Hour) {
        if self.mount.as_ref().is_some_and(|m| *m != h.mount)
            || is_foreign(Some(&h.mount), self.only.as_deref())
        {
            return;
        }
        let key = (start(self.by, h.start * 1000), h.mount);
        if self.rows.len() >= MAX_ROWS && !self.rows.contains_key(&key) {
            self.too_many = true;
            return;
        }
        self.rows.entry(key).or_default().add(&h.totals);
    }
}

pub(super) async fn hours(head: &RequestHead, who: &Who, ctx: &Arc<Ctx>) -> Vec<u8> {
    let w = match wanted(head, time::now()) {
        Ok(w) => w,
        Err(e) => return error(head, 400, "Bad Request", "invalid_field", e),
    };
    let only = who.only();
    if is_foreign(w.mount.as_deref(), only.as_deref()) {
        return unknown_mount(head);
    }
    let mut sum = Sum {
        by: w.by,
        mount: w.mount,
        only,
        rows: BTreeMap::new(),
        too_many: false,
    };
    // An hour belongs to the time it began in.
    let (from, to) = (w.since.div_ceil(1000), w.until.div_ceil(1000));
    let read = crate::statistics::read(ctx, true, move |stats| {
        stats.hours(from, to, |h| sum.add(h))?;
        Ok(sum)
    });
    let sum = match read.await {
        Ok(sum) => sum,
        Err(e) => return not_read(head, e),
    };
    if sum.too_many {
        let detail = "that is too much for one answer: ask for a shorter time, one mount, or by=day or month";
        return error(head, 400, "Bad Request", "too_many", detail);
    }
    let periods = sum.rows.into_iter().map(|((start, mount), t)| Period {
        start: date(start),
        mount,
        listened_ms: t.ms,
        starts: t.starts,
        short: t.short,
        peak: t.peak,
        bytes: t.bytes,
    });
    let answer = Hours {
        by: w.by,
        since: time::format(w.since),
        until: time::format(w.until),
        periods: periods.collect(),
    };
    ok(head, &answer)
}

fn wanted_songs(head: &RequestHead) -> Result<SongQuery, &'static str> {
    let mut wanted = SongQuery {
        until: u64::MAX,
        limit: cmx_api::DEFAULT_PAGE,
        ..SongQuery::default()
    };
    for (key, value) in head.query.as_deref().map(query::parse).unwrap_or_default() {
        let value = std::str::from_utf8(&value).map_err(|_| "the query is not UTF-8")?;
        match &*key {
            "since" => wanted.since = time::parse(value).ok_or(WHEN)?,
            "until" => wanted.until = time::parse(value).ok_or(WHEN)?,
            "mount" => wanted.mount = Some(value.to_owned()),
            "cursor" => {
                let place = parse_cursor(value).ok_or("cursor must be the next of an answer")?;
                wanted.after = Some(place);
            }
            "limit" => {
                let limit = value.parse().ok();
                wanted.limit = limit
                    .filter(|n| (1..=cmx_api::MAX_PAGE).contains(n))
                    .ok_or("limit must be a number from 1 to 1000")?;
            }
            _ => return Err("the query may have since, until, mount, limit and cursor"),
        }
    }
    Ok(wanted)
}

/// `1799056800000_/live`
fn parse_cursor(text: &str) -> Option<Place> {
    let (start, mount) = text.split_once('_')?;
    let digits =
        !start.is_empty() && start.len() <= 15 && start.bytes().all(|b| b.is_ascii_digit());
    let start = digits.then(|| start.parse().ok())??;
    cmx_core::path::check_path(mount).ok()?;
    Some((start, mount.to_owned()))
}

pub(super) async fn songs(head: &RequestHead, who: &Who, ctx: &Arc<Ctx>) -> Vec<u8> {
    let mut wanted = match wanted_songs(head) {
        Ok(wanted) => wanted,
        Err(e) => return error(head, 400, "Bad Request", "invalid_field", e),
    };
    wanted.only = who.only();
    if is_foreign(wanted.mount.as_deref(), wanted.only.as_deref()) {
        return unknown_mount(head);
    }
    // Later pages are older, so nothing new can be in them.
    let fresh = wanted.after.is_none();
    let read = crate::statistics::read(ctx, fresh, move |stats| stats.songs(&wanted));
    let (found, next) = match read.await {
        Ok(found) => found,
        Err(e) => return not_read(head, e),
    };
    let songs = found.into_iter().map(|s| Song {
        start: time::format(s.start),
        end: time::format(s.end),
        mount: s.mount,
        display_title: s.title.display,
        artist: s.title.artist,
        title: s.title.title,
        album: s.title.album,
        isrc: s.title.isrc,
        listeners: s.listeners,
        listened_ms: s.ms,
    });
    let answer = Songs {
        songs: songs.collect(),
        next: next.map(|(start, mount)| format!("{start}_{mount}")),
    };
    ok(head, &answer)
}

fn not_read(head: &RequestHead, why: NotRead) -> Vec<u8> {
    let unavailable = |code, detail| error(head, 503, "Service Unavailable", code, detail);
    match why {
        NotRead::Off => unavailable(
            "no_statistics",
            "there are no statistics: the server has no state directory for them, or can't use the file. Its log says more",
        ),
        NotRead::Busy => unavailable(
            "busy",
            "another request is reading the statistics; try again",
        ),
        NotRead::Failed => {
            let detail = "the statistics can't be read; the server's log says why";
            error(head, 500, "Internal Server Error", "failed", detail)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors() {
        assert_eq!(parse_cursor("17_/a_b"), Some((17, "/a_b".into())));
        for bad in [
            "",
            "17",
            "_/a",
            "x_/a",
            "+1_/a",
            "17_a",
            "17_/a/../b",
            "1234567890123456_/a",
        ] {
            assert_eq!(parse_cursor(bad), None, "{bad}");
        }
    }

    #[test]
    fn periods_begin_in_utc() {
        let at = time::parse("2028-02-29T23:59:59Z").unwrap();
        for (by, begins) in [
            (By::Hour, "2028-02-29T23:00:00Z"),
            (By::Day, "2028-02-29"),
            (By::Month, "2028-02-01"),
        ] {
            assert_eq!(start(by, at) * 1000, time::parse(begins).unwrap());
        }
    }

    #[test]
    fn hours_are_added_up_and_the_peak_is_the_highest() {
        let day = time::parse("2027-01-04").unwrap() / 1000;
        let hour = |h: u64, mount: &str, peak| Hour {
            start: day + h * 3600,
            mount: mount.into(),
            totals: Totals {
                ms: 1000,
                starts: 2,
                short: 1,
                peak,
                bytes: 7,
            },
        };
        let sum = |mount: Option<&str>| {
            let mut sum = Sum {
                by: By::Day,
                mount: mount.map(Into::into),
                only: None,
                rows: BTreeMap::new(),
                too_many: false,
            };
            for h in [
                hour(0, "/a", 5),
                hour(23, "/a", 3),
                hour(24, "/a", 1),
                hour(1, "/b", 9),
            ] {
                sum.add(h);
            }
            sum.rows
        };
        let all = sum(None);
        assert_eq!(all.len(), 3);
        let want = Totals {
            ms: 2000,
            starts: 4,
            short: 2,
            peak: 5,
            bytes: 14,
        };
        assert_eq!(all[&(day, "/a".to_owned())], want);
        assert_eq!(sum(Some("/b")).len(), 1);
    }
}
