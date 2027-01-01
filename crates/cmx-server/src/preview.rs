//! Previews: the first minute of a private mount for whoever has no login (`preview`).
//!
//! - One for each player and address in `preview_every`, or connecting again every minute would be a free
//!   subscription. The time runs from the first connection: a player that comes again gets the rest.
//! - A player can call itself what it likes, so there are only [`PER_ADDRESS`] for one address. That stops
//!   people, not programmers with many addresses.
//! - They take at most half of the places, of the mount and of the server: nobody who pays is kept out.
//! - Who had one is known as keyed hashes, in memory only, and for [`MOST`] at once.

use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::conn::{Ctx, Peer};
use crate::mounts::{MountRuntime, take};

/// Most previews of one mount for one address (IPv6: a /64) in `preview_every`.
const PER_ADDRESS: usize = 20;
/// Most previews remembered. Then the oldest are forgotten.
const MOST: usize = 100_000;
/// A rest shorter than this is none.
const LEAST: Duration = Duration::from_secs(1);

/// Who hears a preview of which mount, as hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Viewer {
    address: u64,
    player: u64,
}

/// A place for somebody without a login.
#[derive(Debug)]
pub(crate) struct Preview {
    who: Viewer,
    /// How many there are, on the mount and on the server.
    counted: [Arc<AtomicUsize>; 2],
}

impl Drop for Preview {
    fn drop(&mut self) {
        for count in &self.counted {
            count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Preview {
    /// For a client without a login, if the mount has previews, a place for one more, and one for this
    /// client. Its time starts with [`Previews::start`].
    pub(crate) fn of(
        ctx: &Ctx,
        mount: &MountRuntime,
        peer: Peer,
        player: Option<&[u8]>,
    ) -> Option<Self> {
        let config = mount.config();
        let (length, every) = config.preview()?;
        let who = ctx.previews.viewer(&mount.path, peer, player);
        ctx.previews.look(who, length, every, Instant::now())?;
        let (here, all) = (mount.previews(), &ctx.previews.playing);
        if !take(here, config.settings.max_listeners / 2) {
            return None;
        }
        if !take(all, ctx.cfg().limits.max_listeners / 2) {
            here.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let counted = [Arc::clone(here), Arc::clone(all)];
        Some(Self { who, counted })
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// By address: the players, and when each one's preview began.
    by_address: HashMap<u64, Vec<(u64, Instant)>>,
    /// In the order they began. Some are forgotten in `by_address` already.
    order: VecDeque<(Viewer, Instant)>,
}

impl Inner {
    fn forget_oldest(&mut self) {
        let Some((who, began)) = self.order.pop_front() else {
            return;
        };
        if let Some(players) = self.by_address.get_mut(&who.address) {
            players.retain(|p| *p != (who.player, began));
            if players.is_empty() {
                self.by_address.remove(&who.address);
            }
        }
    }
}

/// Who had a preview.
#[derive(Debug, Default)]
pub(crate) struct Previews {
    inner: Mutex<Inner>,
    /// Who hears one now, on all mounts.
    playing: Arc<AtomicUsize>,
    hashes: std::hash::RandomState,
}

impl Previews {
    fn viewer(&self, mount: &str, peer: Peer, player: Option<&[u8]>) -> Viewer {
        let address = crate::lockout::Key::of(peer);
        Viewer {
            address: self.hashes.hash_one((mount, address)),
            player: self.hashes.hash_one((mount, address, player)),
        }
    }

    /// How long this one may listen, and whether that is a new preview. `None`: not any more.
    fn look(
        &self,
        who: Viewer,
        length: Duration,
        every: Duration,
        now: Instant,
    ) -> Option<(Duration, bool)> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(players) = inner.by_address.get_mut(&who.address) else {
            return Some((length, true));
        };
        players.retain(|(_, began)| now.saturating_duration_since(*began) < every);
        if let Some((_, began)) = players.iter().find(|(p, _)| *p == who.player) {
            let left = length.saturating_sub(now.saturating_duration_since(*began));
            return (left >= LEAST).then_some((left, false));
        }
        (players.len() < PER_ADDRESS).then_some((length, true))
    }

    /// The same when it begins to play. Another answer than before: it came many times at once.
    pub(crate) fn start(
        &self,
        preview: &Preview,
        length: Duration,
        every: Duration,
    ) -> Option<(Duration, bool)> {
        self.start_at(preview.who, length, every, Instant::now())
    }

    fn start_at(
        &self,
        who: Viewer,
        length: Duration,
        every: Duration,
        now: Instant,
    ) -> Option<(Duration, bool)> {
        let (left, new) = self.look(who, length, every, now)?;
        if new {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let players = inner.by_address.entry(who.address).or_default();
            // Between the two looks another connection may have begun.
            if let Some((_, began)) = players.iter().find(|(p, _)| *p == who.player) {
                let left = length.saturating_sub(now.saturating_duration_since(*began));
                return (left >= LEAST).then_some((left, false));
            }
            if players.len() >= PER_ADDRESS {
                return None;
            }
            players.push((who.player, now));
            inner.order.push_back((who, now));
            while inner.order.len() > MOST {
                inner.forget_oldest();
            }
        }
        Some((left, new))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LENGTH: Duration = Duration::from_secs(60);
    const EVERY: Duration = Duration::from_secs(3600);

    fn tcp(address: &str) -> Peer {
        Peer::Tcp(format!("{address}:1000").parse().unwrap())
    }

    #[test]
    fn who_comes_again_gets_the_rest() {
        let p = Previews::default();
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        let who = p.viewer("/a", tcp("192.0.2.1"), Some(b"VLC"));
        let start = |who, s| {
            p.start_at(who, LENGTH, EVERY, at(s))
                .map(|(d, n)| (d.as_secs(), n))
        };
        assert_eq!(p.look(who, LENGTH, EVERY, at(0)), Some((LENGTH, true)));
        assert_eq!(start(who, 10), Some((60, true)), "looking starts nothing");
        assert_eq!(start(who, 30), Some((40, false)));
        assert_eq!(start(who, 69), Some((1, false)));
        assert_eq!(start(who, 70), None);
        assert_eq!(start(who, 3609), None);
        assert_eq!(start(who, 3610), Some((60, true)), "the next one");
        // Another player, mount or address.
        for (mount, address, player) in [
            ("/a", "192.0.2.1", Some(&b"mpv"[..])),
            ("/a", "192.0.2.1", None),
            ("/b", "192.0.2.1", Some(b"VLC")),
            ("/a", "192.0.2.2", Some(b"VLC")),
        ] {
            let other = p.viewer(mount, tcp(address), player);
            assert_eq!(start(other, 3650), Some((60, true)), "{mount} {address}");
        }
    }

    #[test]
    fn an_address_gets_only_so_many() {
        let p = Previews::default();
        let t = Instant::now();
        // All of one /64.
        let start = |i: usize, now| {
            let peer = tcp(&format!("[2001:db8::{i:x}]"));
            let who = p.viewer("/a", peer, Some(i.to_string().as_bytes()));
            p.start_at(who, LENGTH, EVERY, now).is_some()
        };
        assert!((0..PER_ADDRESS).all(|i| start(i, t)));
        assert!(
            !start(PER_ADDRESS, t) && start(3, t),
            "the known ones go on"
        );
        let other = p.viewer("/a", tcp("[2001:db8:0:1::1]"), None);
        assert!(p.start_at(other, LENGTH, EVERY, t).is_some());
        assert!(start(PER_ADDRESS, t + EVERY));
    }

    #[test]
    fn the_oldest_are_forgotten() {
        let p = Previews::default();
        let t = Instant::now();
        let start = |i: u64| {
            let who = Viewer {
                address: i / 10,
                player: i,
            };
            p.start_at(who, LENGTH, EVERY, t).unwrap().1
        };
        let most = MOST as u64;
        for i in 0..most + 15 {
            assert!(start(i));
        }
        let kept = || {
            let inner = p.inner.lock().unwrap();
            let players: usize = inner.by_address.values().map(Vec::len).sum();
            (players, inner.order.len(), inner.by_address.len())
        };
        // One address is gone with all its ten, another with five.
        assert_eq!(kept(), (MOST, MOST, MOST / 10 + 1));
        assert!(start(0) && !start(most), "{:?}", kept());
        assert_eq!(kept().1, MOST);
    }
}
