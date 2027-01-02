//! Session records (docs/SPEC.md "Accounting"): who listened to what, and for how long. In files like those of
//! the audit log, in a directory of their own. The format is `docs/schema/session-v1.json`.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::files::Entry;
use crate::read::{Pick, Span};
use crate::time;

/// The directory of the files, inside the server's state directory.
pub const DIR: &str = "sessions";
/// Of the format (`v`).
pub const VERSION: u32 = 1;

/// How a listener logged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Login {
    /// With a signed token.
    Token,
    /// With a listen key.
    Key,
    /// The station's backend let them in.
    Backend,
    /// With a name and password from the config. Their name is not in the record.
    Password,
}

/// A listener who left a mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// When, in milliseconds since 1970.
    pub at: u64,
    /// Of this record: no other one has it.
    pub id: String,
    /// The listener's session ID. A player can choose it, and use it again.
    pub session: String,
    /// The mount they asked for.
    pub mount: String,
    pub duration_ms: u64,
    /// Of sound.
    pub bytes: u64,
    /// The platform's ID of the user.
    pub sub: Option<String>,
    pub login: Option<Login>,
    /// The ID of their listen key.
    pub listen_key: Option<String>,
    /// `User-Agent`.
    pub player: Option<String>,
    /// All of it, or its network, as the config says.
    pub address: Option<String>,
    /// Instead of it: the same for the same address on one day.
    pub address_hash: Option<String>,
    pub https: bool,
    pub preview: bool,
    /// Why, as a word for programs.
    pub reason: &'static str,
}

/// One line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionLine {
    Ended(Box<Session>),
    /// Of one address on one mount there were more than get a record each.
    Counted {
        at: u64,
        since: u64,
        mount: String,
        address: Option<String>,
        address_hash: Option<String>,
        count: u64,
    },
    /// So many could not be written.
    Lost {
        at: u64,
        count: u64,
    },
}

/// As it is written. What is `None` is left out.
#[derive(Serialize)]
struct Written<'a> {
    v: u32,
    at: String,
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mount: Option<&'a str>,
    /// Or `since`: the first of those counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<Login>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listen_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    player: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_hash: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    https: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
}

impl Written<'_> {
    fn new(event: &'static str, at: u64) -> Self {
        Self {
            v: VERSION,
            at: time::format(at),
            event,
            id: None,
            session: None,
            mount: None,
            start: None,
            duration_ms: None,
            bytes: None,
            sub: None,
            login: None,
            listen_key: None,
            player: None,
            address: None,
            address_hash: None,
            https: None,
            preview: None,
            reason: None,
            since: None,
            count: None,
        }
    }
}

impl Serialize for SessionLine {
    fn serialize<S: serde::Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        let line = match self {
            Self::Ended(s) => Written {
                id: Some(&s.id),
                session: Some(&s.session),
                mount: Some(&s.mount),
                start: Some(time::format(s.at.saturating_sub(s.duration_ms))),
                duration_ms: Some(s.duration_ms),
                bytes: Some(s.bytes),
                sub: s.sub.as_deref(),
                login: s.login,
                listen_key: s.listen_key.as_deref(),
                player: s.player.as_deref(),
                address: s.address.as_deref(),
                address_hash: s.address_hash.as_deref(),
                https: Some(s.https),
                preview: Some(s.preview),
                reason: Some(s.reason),
                ..Written::new("session_ended", s.at)
            },
            Self::Counted {
                at,
                since,
                mount,
                address,
                address_hash,
                count,
            } => Written {
                mount: Some(mount),
                address: address.as_deref(),
                address_hash: address_hash.as_deref(),
                since: Some(time::format(*since)),
                count: Some(*count),
                ..Written::new("sessions_counted", *at)
            },
            Self::Lost { at, count } => Written {
                count: Some(*count),
                ..Written::new("records_lost", *at)
            },
        };
        line.serialize(to)
    }
}

impl Entry for SessionLine {
    fn at(&self) -> u64 {
        match self {
            Self::Ended(s) => s.at,
            Self::Counted { at, .. } | Self::Lost { at, .. } => *at,
        }
    }
}

/// Which records, all of what is given.
#[derive(Debug, Clone, Default)]
pub struct SessionQuery {
    /// When they ended, and where to go on.
    pub span: Span,
    pub mount: Option<String>,
    /// Only what is on one of these mounts: whoever asks may not see the others.
    pub only: Option<Vec<String>>,
    pub sub: Option<String>,
}

#[derive(Deserialize)]
struct Seen<'a> {
    #[serde(borrow)]
    at: Cow<'a, str>,
    #[serde(borrow, default)]
    mount: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    sub: Option<Cow<'a, str>>,
}

impl Pick for SessionQuery {
    fn span(&self) -> Span {
        self.span
    }

    fn pick(&self, line: &str) -> Option<bool> {
        let seen: Seen<'_> = serde_json::from_str(line).ok()?;
        let at = time::parse(&seen.at)?;
        let mount = seen.mount.as_deref();
        Some(
            self.span.has(at)
                && self.mount.as_deref().is_none_or(|m| mount == Some(m))
                && self
                    .only
                    .as_ref()
                    .is_none_or(|all| all.iter().any(|m| mount == Some(m)))
                && self
                    .sub
                    .as_deref()
                    .is_none_or(|s| seen.sub.as_deref() == Some(s)),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::files::{Files, Limits};
    use crate::read::read;
    use crate::read::tests::temp;

    #[test]
    fn records_are_found_by_user_mount_and_time() {
        let dir = temp("sessions");
        let limits = Limits {
            keep_days: 30,
            max_size: 1_000_000,
        };
        let mut files = Files::new(dir.clone(), limits);
        let t = time::parse("2027-01-04T12:00:00Z").unwrap();
        let ended = |n: u64, mount: &str, sub: Option<&str>| {
            SessionLine::Ended(Box::new(Session {
                at: t + n * 1000,
                id: format!("r{n}"),
                session: "s".into(),
                mount: mount.into(),
                duration_ms: 5000,
                bytes: 1,
                sub: sub.map(Into::into),
                login: None,
                listen_key: None,
                player: Some("a \"player\"\\".into()),
                address: None,
                address_hash: None,
                https: false,
                preview: false,
                reason: "closed",
            }))
        };
        let lines = [
            ended(0, "/a", Some("u1")),
            ended(1, "/a", Some("u2")),
            ended(2, "/b", Some("u1")),
            SessionLine::Lost {
                at: t + 3000,
                count: 7,
            },
            ended(4, "/b", None),
        ];
        files.write(&lines).unwrap();
        let q = || SessionQuery {
            span: Span {
                limit: 10,
                ..Span::default()
            },
            ..SessionQuery::default()
        };
        let ids = |q: &SessionQuery| {
            let page = read(&dir, q, Duration::from_secs(9)).unwrap();
            assert_eq!((page.unreadable, page.next), (0, None));
            let id = |l: &String| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                v["id"].as_str().unwrap_or("-").to_owned()
            };
            page.lines.iter().map(id).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(ids(&q()), "r4 - r2 r1 r0");
        let mut one = q();
        one.sub = Some("u1".into());
        assert_eq!(ids(&one), "r2 r0");
        one.only = Some(vec!["/b".into(), "/c".into()]);
        assert_eq!(ids(&one), "r2");
        one.mount = Some("/a".into());
        assert_eq!(ids(&one), "", "not one of theirs");
        let mut theirs = q();
        theirs.only = Some(vec!["/a".into()]);
        assert_eq!(ids(&theirs), "r1 r0", "nothing about the whole server");
        let mut early = q();
        early.span.until = Some(t + 1000);
        assert_eq!(ids(&early), "r0");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
