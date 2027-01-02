//! What a webhook is told of listeners: that one began to listen, and that they left. Never an address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use cmx_audit::{Login, Session, time};
use serde::Serialize;
use tokio::time::Instant;

use crate::lockout::Key;

/// Stays of one address on one mount that are told in a [`MINUTE`]; the rest is counted.
const EACH: u64 = 60;
pub(super) const MINUTE: Duration = Duration::from_secs(60);
/// Different addresses and mounts told apart in a minute.
const MAX_SEEN: usize = 100_000;

/// A listener as JSON, under the names of the session records.
#[derive(Serialize)]
struct Data<'a> {
    /// The same when they begin and when they leave, and in the session record.
    id: &'a str,
    session: &'a str,
    mount: &'a str,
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
    https: bool,
    preview: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

pub(super) fn json(s: &Session, over: bool) -> String {
    let data = Data {
        id: &s.id,
        session: &s.session,
        mount: &s.mount,
        start: over.then(|| time::format(s.at.saturating_sub(s.duration_ms))),
        duration_ms: over.then_some(s.duration_ms),
        bytes: over.then_some(s.bytes),
        sub: s.sub.as_deref(),
        login: s.login,
        listen_key: s.listen_key.as_deref(),
        player: s.player.as_deref(),
        https: s.https,
        preview: s.preview,
        reason: over.then_some(s.reason),
    };
    serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_owned())
}

/// Stays of one address on one mount that were only counted.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Counted {
    pub(super) mount: Arc<str>,
    /// The first of them, in Unix milliseconds.
    pub(super) since: u64,
    pub(super) count: u64,
}

/// Whoever connects again and again can't push out what is told of the others.
#[derive(Debug, Default)]
pub(super) struct Flood(Mutex<Minute>);

#[derive(Debug, Default)]
struct Minute {
    /// When the first came.
    began: Option<Instant>,
    /// Some were only counted.
    counting: bool,
    /// How many, and when the first came that was only counted.
    seen: HashMap<(Key, Arc<str>), (u64, u64)>,
}

/// What to do about a stay.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Tell,
    Count,
    /// Count it, and the first of this minute: somebody has to look when the minute is over.
    CountFirst,
}

impl Flood {
    pub(super) fn look(&self, ip: Option<IpAddr>, mount: &Arc<str>) -> Verdict {
        // A client without an address came through a socket of this machine.
        let Some(ip) = ip else { return Verdict::Tell };
        let mut minute = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (Key::ip(ip), Arc::clone(mount));
        if minute.seen.len() >= MAX_SEEN && !minute.seen.contains_key(&key) {
            // No room to tell them apart. Then the length of the queue is the limit.
            return Verdict::Tell;
        }
        minute.began.get_or_insert_with(Instant::now);
        let (count, since) = minute.seen.entry(key).or_default();
        *count += 1;
        if *count <= EACH {
            return Verdict::Tell;
        }
        if *count == EACH + 1 {
            *since = time::now();
        }
        if std::mem::replace(&mut minute.counting, true) {
            Verdict::Count
        } else {
            Verdict::CountFirst
        }
    }

    /// Those that were only counted, if the minute is over. Then another one begins.
    pub(super) fn over(&self, minute: Duration) -> Vec<Counted> {
        let mut now = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if now.began.is_none_or(|b| b.elapsed() < minute) {
            return Vec::new();
        }
        let Minute { seen, .. } = std::mem::take(&mut *now);
        drop(now);
        let many = seen.into_iter().filter(|(_, (n, _))| *n > EACH);
        many.map(|((_, mount), (n, since))| Counted {
            mount,
            since,
            count: n - EACH,
        })
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_stays_of_one_address_are_counted() {
        let flood = Flood::default();
        let (live, other): (Arc<str>, Arc<str>) = ("/live".into(), "/other".into());
        let ip = |s: &str| Some(s.parse().unwrap());
        for i in 1..=60 {
            // One network, for an IPv6 address.
            let from = ip(&format!("2001:db8::{i}"));
            assert_eq!(flood.look(from, &live), Verdict::Tell);
        }
        assert_eq!(flood.look(ip("2001:db8::1"), &live), Verdict::CountFirst);
        assert_eq!(flood.look(ip("2001:db8::2"), &live), Verdict::Count);
        assert_eq!(flood.look(ip("2001:db8::1"), &other), Verdict::Tell);
        assert_eq!(flood.look(ip("192.0.2.1"), &live), Verdict::Tell);
        assert_eq!(flood.look(None, &live), Verdict::Tell);
        assert!(flood.over(MINUTE).is_empty(), "the minute is not over");
        let counted = flood.over(Duration::ZERO);
        assert_eq!((counted.len(), counted[0].count), (1, 2));
        assert_eq!(counted[0].mount, live);
        assert!(flood.over(Duration::ZERO).is_empty());
        assert_eq!(flood.look(ip("2001:db8::1"), &live), Verdict::Tell);
    }
}
