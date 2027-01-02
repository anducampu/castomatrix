//! The query strings of the lists. A field that isn't known is an error: ignored, a typing error would show,
//! or have somebody revoke, what nobody asked for.

use cmx_audit::{Query, SessionQuery, time};
use cmx_auth::Position;
use cmx_auth::stats::{Place, SongQuery};
use cmx_icy::query;

use crate::answers::By;
use crate::{DEFAULT_PAGE, MAX_PAGE};

/// Without `since`: so many days back.
const DAYS: u64 = 30;
const WHEN: &str =
    "since and until must be a day or a time in UTC: 2027-01-04 or 2027-01-04T19:58:02Z";
const CURSOR: &str = "cursor must be the next of an answer";

/// What is wrong with a query, for whoever sent it.
pub type Wrong = &'static str;

/// Gives `each` the fields, decoded.
fn fields(
    query: Option<&str>,
    mut each: impl FnMut(&str, &str) -> Result<(), Wrong>,
) -> Result<(), Wrong> {
    for (key, value) in query.map(query::parse).unwrap_or_default() {
        let value = std::str::from_utf8(&value).map_err(|_| "the query is not UTF-8")?;
        each(&key, value)?;
    }
    Ok(())
}

fn when(value: &str) -> Result<u64, Wrong> {
    time::parse(value).ok_or(WHEN)
}

fn limit(value: &str) -> Result<usize, Wrong> {
    let limit = value.parse().ok();
    limit
        .filter(|n| (1..=MAX_PAGE).contains(n))
        .ok_or("limit must be a number from 1 to 1000")
}

/// `GET /audit`
pub fn audit(query: Option<&str>) -> Result<Query, Wrong> {
    let mut wanted = Query {
        limit: DEFAULT_PAGE,
        ..Query::default()
    };
    fields(query, |key, value| {
        match key {
            "since" => wanted.since = Some(when(value)?),
            "until" => wanted.until = Some(when(value)?),
            "mount" => wanted.mount = Some(value.to_owned()),
            "token" => wanted.token = Some(value.to_owned()),
            "event" => {
                let event = value.parse().map_err(|()| "there is no such event")?;
                wanted.event = Some(event);
            }
            "cursor" => wanted.cursor = Some(value.parse().map_err(|()| CURSOR)?),
            "limit" => wanted.limit = limit(value)?,
            _ => {
                return Err(
                    "the query may have since, until, mount, token, event, limit and cursor",
                );
            }
        }
        Ok(())
    })?;
    Ok(wanted)
}

/// `GET /sessions`
pub fn sessions(query: Option<&str>) -> Result<SessionQuery, Wrong> {
    let mut wanted = SessionQuery::default();
    wanted.span.limit = DEFAULT_PAGE;
    fields(query, |key, value| {
        match key {
            "since" => wanted.span.since = Some(when(value)?),
            "until" => wanted.span.until = Some(when(value)?),
            "mount" => wanted.mount = Some(value.to_owned()),
            "sub" => wanted.sub = Some(value.to_owned()),
            "cursor" => wanted.span.cursor = Some(value.parse().map_err(|()| CURSOR)?),
            "limit" => wanted.span.limit = limit(value)?,
            _ => return Err("the query may have since, until, mount, sub, limit and cursor"),
        }
        Ok(())
    })?;
    Ok(wanted)
}

/// What [`hours`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoursQuery {
    /// In milliseconds since 1970.
    pub since: u64,
    pub until: u64,
    pub by: By,
    pub mount: Option<String>,
}

/// `GET /stats/hours`; `now` in milliseconds since 1970.
pub fn hours(query: Option<&str>, now: u64) -> Result<HoursQuery, Wrong> {
    let (mut since, mut until, mut by, mut mount) = (None, None, By::Day, None);
    fields(query, |key, value| {
        match key {
            "since" => since = Some(when(value)?),
            "until" => until = Some(when(value)?),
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
        Ok(())
    })?;
    let until = until.unwrap_or(now);
    Ok(HoursQuery {
        since: since.unwrap_or_else(|| {
            let first = until.saturating_sub(DAYS * time::DAY_MS);
            first - first % time::DAY_MS
        }),
        until,
        by,
        mount,
    })
}

/// `GET /stats/songs`
pub fn songs(query: Option<&str>) -> Result<SongQuery, Wrong> {
    let mut wanted = SongQuery {
        until: u64::MAX,
        limit: DEFAULT_PAGE,
        ..SongQuery::default()
    };
    fields(query, |key, value| {
        match key {
            "since" => wanted.since = when(value)?,
            "until" => wanted.until = when(value)?,
            "mount" => wanted.mount = Some(value.to_owned()),
            "cursor" => wanted.after = Some(song_place(value).ok_or(CURSOR)?),
            "limit" => wanted.limit = limit(value)?,
            _ => return Err("the query may have since, until, mount, limit and cursor"),
        }
        Ok(())
    })?;
    Ok(wanted)
}

/// A place in the list of songs as a cursor: `1799056800000_/live`.
pub fn song_cursor((start, mount): &Place) -> String {
    format!("{start}_{mount}")
}

fn song_place(text: &str) -> Option<Place> {
    let (start, mount) = text.split_once('_')?;
    let digits =
        !start.is_empty() && start.len() <= 15 && start.bytes().all(|b| b.is_ascii_digit());
    let start = digits.then(|| start.parse().ok())??;
    cmx_core::path::check_path(mount).ok()?;
    Some((start, mount.to_owned()))
}

/// What [`listen_keys`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysQuery {
    pub sub: Option<String>,
    pub after: Option<Position>,
    pub limit: usize,
}

/// `GET /listen-keys`
pub fn listen_keys(query: Option<&str>) -> Result<KeysQuery, Wrong> {
    let mut wanted = KeysQuery {
        sub: None,
        after: None,
        limit: DEFAULT_PAGE,
    };
    fields(query, |key, value| {
        match key {
            "sub" => wanted.sub = Some(value.to_owned()),
            "after" => {
                let after = value.parse();
                wanted.after = Some(after.map_err(|()| "after must be the next of an answer")?);
            }
            "limit" => wanted.limit = limit(value)?,
            _ => return Err("the query may have sub, after and limit"),
        }
        Ok(())
    })?;
    Ok(wanted)
}

/// What [`listeners`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenersQuery {
    pub after: Option<String>,
    pub limit: usize,
}

/// `GET /mounts/{mount}/listeners`. Takes the first of each field and ignores others, as it always did.
pub fn listeners(query: Option<&str>) -> Result<ListenersQuery, Wrong> {
    let pairs = query.map(query::parse).unwrap_or_default();
    let text = |key| match query::get(&pairs, key).map(std::str::from_utf8) {
        None => Ok(None),
        Some(Ok(v)) => Ok(Some(v)),
        Some(Err(_)) => Err("the query is not UTF-8"),
    };
    let limit = text("limit")?.map_or(Ok(DEFAULT_PAGE), limit)?;
    let after = text("after")?;
    if after.is_some_and(|id| !is_session_id(id)) {
        return Err("after must be the ID of a listener");
    }
    Ok(ListenersQuery {
        after: after.map(str::to_owned),
        limit,
    })
}

/// A valid session ID, which a client may choose: 8–64 characters of `A-Z a-z 0-9 _ -`.
pub fn is_session_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_of_songs() {
        let place = (17, "/a_b".to_owned());
        assert_eq!(song_cursor(&place), "17_/a_b");
        assert_eq!(song_place("17_/a_b"), Some(place));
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
            assert_eq!(song_place(bad), None, "{bad}");
        }
    }

    #[test]
    fn hours_without_since_are_thirty_whole_days_and_today() {
        let at = |text| time::parse(text).unwrap();
        let now = at("2027-01-31T10:00:00Z");
        let w = hours(None, now).unwrap();
        assert_eq!((w.since, w.until), (at("2027-01-01"), now));
        assert_eq!((w.by, w.mount), (By::Day, None));
        let w = hours(Some("until=1970-01-02&by=month&mount=%2Fa"), now).unwrap();
        assert_eq!((w.since, w.until), (0, time::DAY_MS));
        assert_eq!((w.by, w.mount.as_deref()), (By::Month, Some("/a")));
    }

    #[test]
    fn what_is_no_query() {
        type Parse = fn(Option<&str>) -> Option<Wrong>;
        let all: [(&str, Parse); 6] = [
            ("audit", |q| audit(q).err()),
            ("sessions", |q| sessions(q).err()),
            ("hours", |q| hours(q, 0).err()),
            ("songs", |q| songs(q).err()),
            ("listen keys", |q| listen_keys(q).err()),
            ("listeners", |q| listeners(q).err()),
        ];
        for (name, parse) in all {
            assert_eq!(parse(None), None, "{name}");
            assert_eq!(parse(Some("")), None, "{name}");
            if name != "listeners" {
                assert!(parse(Some("sinse=2027-01-04")).is_some(), "{name}");
                assert!(parse(Some("mount=%FF&sub=%FF")).is_some(), "{name}");
            }
            if name != "hours" {
                assert_eq!(parse(Some("limit=1000")), None, "{name}");
                for bad in ["0", "1001", "-1", "", "x", "99999999999999999999"] {
                    assert!(parse(Some(&format!("limit={bad}"))).is_some(), "{name}");
                }
            }
        }
        assert!(listeners(Some("after=short")).is_err());
        assert!(listeners(Some("after=%FF")).is_err());
        assert!(sessions(Some("since=yesterday")).is_err());
        assert!(audit(Some("event=nonsense")).is_err());
    }
}
