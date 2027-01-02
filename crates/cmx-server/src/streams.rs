//! How many streams each user plays (spec "Features for monetised streams"): who may start one more,
//! and who has to go for it.
//!
//! - Part of the table of sessions, under its lock: looking and entering are one step, so that two
//!   devices at the same moment can't both get in.
//! - A user's older stream from the same address and player goes first. It is most likely the same
//!   device, which comes again while its last connection isn't known to be dead yet.
//! - Most players come again at once when they are cut. Two of them would throw each other out for
//!   ever, so one that was thrown out is refused for as long as there is no room, until it was quiet
//!   for [`QUIET`].

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;

use cmx_core::config::OnLimit;

/// How long a player that was thrown out has to be quiet, in seconds.
pub(crate) const QUIET: u32 = 30;
/// How often in a row a player may take the place of its own older stream. A browser opens one sound two or
/// three times; two phones of one kind behind one address would go on for ever.
const AGAIN: u8 = 4;
/// Fewer players than this are never looked through for old entries.
const SWEEP: usize = 1024;

/// Whose stream it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Who<'a> {
    /// The platform's ID, the same in tokens, listen keys and the answers of a backend.
    Sub(&'a str),
    /// The name of a user with a password.
    Login(&'a str),
}

impl Who<'_> {
    /// In [`Streams::by_name`]. No group or name has a control character.
    fn name(self, group: &str) -> String {
        match self {
            Self::Sub(s) => format!("{group}\0s{s}"),
            Self::Login(s) => format!("{group}\0l{s}"),
        }
    }
}

/// What a listener is counted by.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Counted<'a> {
    /// `user_group` of the mount it asked for.
    pub(crate) group: &'a str,
    pub(crate) who: Option<Who<'a>>,
    /// The most for this user.
    pub(crate) most: Option<u32>,
    /// The ID of its listen key, and the most for that.
    pub(crate) key: Option<(&'a str, Option<u32>)>,
    pub(crate) on_limit: OnLimit,
}

impl Counted<'_> {
    /// What it counts towards, with the limit of each.
    fn names(&self) -> Vec<(String, Option<u32>)> {
        // No group, ID or name has a control character. The key first: whoever goes for that makes room
        // for the user too.
        let user = self.who.map(|who| (who.name(self.group), self.most));
        let key = self.key.map(|(id, most)| (format!("\0k{id}"), most));
        key.into_iter().chain(user).collect()
    }
}

/// One more would be too many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Full;

#[derive(Debug)]
struct Stream {
    number: u64,
    /// Where it is, as the table of sessions calls it.
    mount: u32,
    device: Option<u64>,
}

/// A stream that has to go.
#[derive(Debug)]
struct Gone {
    number: u64,
    mount: u32,
    device: Option<u64>,
    /// For which limit.
    name: Arc<str>,
    /// The newcomer is the same player.
    same: bool,
}

/// A player that had to go.
#[derive(Debug)]
struct Out {
    /// Forgotten from then on.
    until: u32,
    /// How often it took the place of its own stream.
    again: u8,
    /// Another device took its place.
    thrown: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Streams {
    /// By what they count towards, the oldest first.
    by_name: HashMap<Arc<str>, Vec<Stream>>,
    /// What each listener counts towards, by its number.
    names: HashMap<u64, Box<[Arc<str>]>>,
    out: HashMap<(Arc<str>, u64), Out>,
    sweep_at: usize,
}

impl Streams {
    /// Whether one more may start, without letting it in. `device`: the same for each connection of
    /// one player at one address.
    pub(crate) fn look(
        &mut self,
        c: &Counted<'_>,
        device: Option<u64>,
        now: u32,
    ) -> Result<(), Full> {
        self.choose(&c.names(), c.on_limit, device, now).map(|_| ())
    }

    /// Lets the listener `number` on `mount` in. Who has to go for it, and where they are: they are not
    /// counted any more.
    pub(crate) fn enter(
        &mut self,
        c: &Counted<'_>,
        (number, mount): (u64, u32),
        device: Option<u64>,
        now: u32,
    ) -> Result<Vec<(u64, u32)>, Full> {
        let names = c.names();
        let gone = self.choose(&names, c.on_limit, device, now)?;
        for g in &gone {
            self.note(g, now);
            self.leave(g.number);
        }
        let mut counts = Vec::with_capacity(names.len());
        for (name, _) in names {
            let name = match self.by_name.get_key_value(name.as_str()) {
                Some((name, _)) => Arc::clone(name),
                None => name.into(),
            };
            // Most play one, and an empty list makes room for four at first.
            let one = || Vec::with_capacity(1);
            let streams = self.by_name.entry(Arc::clone(&name)).or_insert_with(one);
            streams.push(Stream {
                number,
                mount,
                device,
            });
            counts.push(name);
        }
        if !counts.is_empty() {
            self.names.insert(number, counts.into());
        }
        Ok(gone.into_iter().map(|g| (g.number, g.mount)).collect())
    }

    /// Who has to go.
    fn choose(
        &mut self,
        names: &[(String, Option<u32>)],
        on_limit: OnLimit,
        device: Option<u64>,
        now: u32,
    ) -> Result<Vec<Gone>, Full> {
        let mut gone: Vec<Gone> = Vec::new();
        for (name, most) in names {
            let Some(most) = *most else { continue };
            let Some((name, streams)) = self.by_name.get_key_value(name.as_str()) else {
                continue;
            };
            let name = Arc::clone(name);
            let left: Vec<&Stream> = streams
                .iter()
                .filter(|s| gone.iter().all(|g| g.number != s.number))
                .collect();
            let too_many = (left.len() + 1).saturating_sub(most as usize);
            if too_many == 0 {
                continue;
            }
            if let Some(device) = device
                && let Some(out) = self.out.get_mut(&(Arc::clone(&name), device))
                && out.until > now
                && (out.thrown || out.again >= AGAIN)
            {
                out.until = now.saturating_add(QUIET);
                return Err(Full);
            }
            let own = |s: &&&Stream| device.is_some() && s.device == device;
            let (mine, others): (Vec<_>, Vec<_>) = left.iter().partition(own);
            if mine.len() < too_many && on_limit == OnLimit::RejectNew {
                return Err(Full);
            }
            let mine = mine.into_iter().map(|s: &Stream| (s, true));
            let others = others.into_iter().map(|s: &Stream| (s, false));
            let go = mine.chain(others).take(too_many);
            gone.extend(go.map(|(s, same)| Gone {
                number: s.number,
                mount: s.mount,
                device: s.device,
                name: Arc::clone(&name),
                same,
            }));
        }
        Ok(gone)
    }

    /// Remembers that a player had to go.
    fn note(&mut self, gone: &Gone, now: u32) {
        let Some(device) = gone.device else {
            return;
        };
        if self.out.len() >= self.sweep_at.max(SWEEP) {
            self.out.retain(|_, o| o.until > now);
            self.sweep_at = self.out.len() * 2;
        }
        let until = now.saturating_add(QUIET);
        let fresh = Out {
            until,
            again: 0,
            thrown: false,
        };
        let out = match self.out.entry((Arc::clone(&gone.name), device)) {
            Entry::Occupied(mut old) => {
                if old.get().until <= now {
                    old.insert(fresh);
                }
                old.into_mut()
            }
            Entry::Vacant(new) => new.insert(fresh),
        };
        out.until = until;
        if gone.same {
            out.again = out.again.saturating_add(1);
        } else {
            out.thrown = true;
        }
    }

    /// How many streams the platform's user `sub` has on mounts that `on` picks, in this group.
    pub(crate) fn of_user(&self, group: &str, sub: &str, on: impl Fn(u32) -> bool) -> usize {
        let name = Who::Sub(sub).name(group);
        let streams = self.by_name.get(name.as_str()).into_iter().flatten();
        streams.filter(|s| on(s.mount)).count()
    }

    /// The listener is not counted any more.
    pub(crate) fn leave(&mut self, number: u64) {
        for name in self.names.remove(&number).into_iter().flatten() {
            if let Entry::Occupied(mut streams) = self.by_name.entry(name) {
                streams.get_mut().retain(|s| s.number != number);
                if streams.get().is_empty() {
                    streams.remove();
                }
            }
        }
    }

    /// The same listener with another number on another mount. It gets no younger by that.
    pub(crate) fn renumber(&mut self, old: u64, new: u64, mount: u32) {
        let Some(names) = self.names.remove(&old) else {
            return;
        };
        for name in &names {
            let streams = self.by_name.get_mut(name).into_iter().flatten();
            for s in streams.filter(|s| s.number == old) {
                s.number = new;
                s.mount = mount;
            }
        }
        self.names.insert(new, names);
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.by_name.is_empty() && self.names.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KICK: OnLimit = OnLimit::KickOldest;
    const REJECT: OnLimit = OnLimit::RejectNew;

    /// The numbers of those who have to go.
    fn enter(
        s: &mut Streams,
        c: &Counted<'_>,
        number: u64,
        device: Option<u64>,
        now: u32,
    ) -> Result<Vec<u64>, Full> {
        let gone = s.enter(c, (number, 0), device, now)?;
        Ok(gone.into_iter().map(|(number, _)| number).collect())
    }

    fn user(sub: &str, most: u32, on_limit: OnLimit) -> Counted<'_> {
        Counted {
            group: "",
            who: Some(Who::Sub(sub)),
            most: Some(most),
            key: None,
            on_limit,
        }
    }

    #[test]
    fn the_oldest_goes_or_the_newest_is_refused() {
        let mut s = Streams::default();
        let ana = user("ana", 2, KICK);
        for (number, gone) in [(1, vec![]), (2, vec![]), (3, vec![1]), (4, vec![2])] {
            assert_eq!(enter(&mut s, &ana, number, Some(number), 0), Ok(gone));
        }
        // Somebody else has places of their own.
        assert_eq!(
            enter(&mut s, &user("bo", 1, KICK), 5, Some(3), 0),
            Ok(vec![])
        );
        let strict = user("ana", 2, REJECT);
        assert_eq!(s.look(&strict, Some(9), 0), Err(Full));
        assert_eq!(enter(&mut s, &strict, 6, Some(9), 0), Err(Full));
        s.leave(3);
        assert_eq!(enter(&mut s, &strict, 7, Some(9), 0), Ok(vec![]));
        // A lower limit counts for who comes with it: as many as needed go.
        assert_eq!(
            enter(&mut s, &user("ana", 1, KICK), 8, Some(8), 0),
            Ok(vec![4, 7])
        );
        for n in [5, 8] {
            s.leave(n);
        }
        assert!(s.is_empty());
    }

    #[test]
    fn who_counts_as_one_user() {
        let mut s = Streams::default();
        let base = user("17", 1, REJECT);
        assert!(enter(&mut s, &base, 1, None, 0).is_ok());
        let others = [
            Counted {
                group: "radio-b",
                ..base
            },
            Counted {
                who: Some(Who::Login("17")),
                ..base
            },
            Counted {
                who: None,
                key: Some(("17", Some(1))),
                ..base
            },
        ];
        for (number, other) in (2..).zip(&others) {
            assert!(enter(&mut s, other, number, None, 0).is_ok(), "{other:?}");
            assert_eq!(enter(&mut s, other, 99, None, 0), Err(Full), "{other:?}");
        }
        // Without a limit one still counts for who has one.
        let free = Counted { most: None, ..base };
        assert_eq!(enter(&mut s, &free, 9, None, 0), Ok(vec![]));
        assert_eq!(
            enter(&mut s, &user("17", 2, KICK), 10, None, 0),
            Ok(vec![1])
        );
    }

    #[test]
    fn both_limits_of_a_key_hold() {
        let mut s = Streams::default();
        let with = |id, most| Counted {
            key: Some((id, Some(most))),
            ..user("ana", 3, KICK)
        };
        assert_eq!(enter(&mut s, &with("radio", 1), 1, Some(1), 0), Ok(vec![]));
        assert_eq!(enter(&mut s, &with("car", 1), 2, Some(2), 0), Ok(vec![]));
        assert_eq!(enter(&mut s, &with("radio", 1), 3, Some(3), 0), Ok(vec![1]));
        assert_eq!(
            enter(&mut s, &user("ana", 3, KICK), 4, Some(4), 0),
            Ok(vec![])
        );
        // ana has 3: the oldest goes, which is the car's, and with it that limit holds too.
        assert_eq!(enter(&mut s, &with("car", 1), 5, Some(5), 0), Ok(vec![2]));
        // Not the oldest: one that goes for both limits is enough.
        assert_eq!(enter(&mut s, &with("car", 1), 6, Some(6), 0), Ok(vec![5]));
    }

    #[test]
    fn a_device_takes_its_own_place_first() {
        for on_limit in [KICK, REJECT] {
            let mut s = Streams::default();
            let ana = user("ana", 2, on_limit);
            for (number, device) in [(1, 1), (2, 2)] {
                assert!(enter(&mut s, &ana, number, Some(device), 0).is_ok());
            }
            // Not the radio, which is older.
            assert_eq!(
                enter(&mut s, &ana, 3, Some(2), 0),
                Ok(vec![2]),
                "{on_limit:?}"
            );
            // Without an address nobody is taken for anybody.
            let unknown = user("bo", 1, on_limit);
            assert!(enter(&mut s, &unknown, 4, None, 0).is_ok());
            assert_eq!(
                enter(&mut s, &unknown, 5, None, 0).is_err(),
                on_limit == REJECT
            );
        }
    }

    #[test]
    fn nobody_throws_each_other_out_for_ever() {
        let mut s = Streams::default();
        let ana = user("ana", 1, KICK);
        let (radio, phone) = (Some(1), Some(2));
        assert_eq!(enter(&mut s, &ana, 1, radio, 0), Ok(vec![]));
        assert_eq!(enter(&mut s, &ana, 2, phone, 10), Ok(vec![1]));
        // The radio tries every 5 s, for longer than QUIET.
        for now in (10..100).step_by(5) {
            assert_eq!(enter(&mut s, &ana, 3, radio, now), Err(Full), "{now}");
        }
        // As soon as there is room, it gets in.
        s.leave(2);
        assert_eq!(enter(&mut s, &ana, 4, radio, 96), Ok(vec![]));
        // Another one after it was quiet.
        assert_eq!(enter(&mut s, &ana, 5, phone, 97), Ok(vec![4]));
        assert_eq!(enter(&mut s, &ana, 6, radio, 126), Err(Full));
        assert_eq!(enter(&mut s, &ana, 7, radio, 155), Err(Full));
        assert_eq!(enter(&mut s, &ana, 8, radio, 185), Ok(vec![5]));
    }

    #[test]
    fn two_players_that_look_the_same_stop_too() {
        let mut s = Streams::default();
        let ana = user("ana", 1, KICK);
        let mut got = Vec::new();
        for number in 1..=8 {
            got.push(enter(&mut s, &ana, number, Some(7), 0).is_ok());
        }
        // The first, and `AGAIN` more.
        assert_eq!(got, [true, true, true, true, true, false, false, false]);
        assert!(enter(&mut s, &ana, 9, Some(7), QUIET - 1).is_err());
        assert!(enter(&mut s, &ana, 10, Some(7), 2 * QUIET).is_ok());
    }

    #[test]
    fn what_is_remembered_about_players_goes_away() {
        let mut s = Streams::default();
        for n in 0..10_000_u32 {
            let sub = n.to_string();
            let ana = user(&sub, 1, KICK);
            let number = u64::from(n) * 2;
            // 50 a second.
            let now = n / 50;
            assert!(enter(&mut s, &ana, number, Some(1), now).is_ok());
            assert!(enter(&mut s, &ana, number + 1, Some(2), now).is_ok());
            s.leave(number + 1);
        }
        assert!(
            s.is_empty() && s.out.len() <= 50 * 31 * 2,
            "{}",
            s.out.len()
        );
    }

    /// Against a list that is looked through from the start each time.
    #[test]
    fn it_counts_right_whatever_happens() {
        let mut s = Streams::default();
        // Number, user, key.
        let mut model: Vec<(u64, u64, u64)> = Vec::new();
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut random = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut number = 0;
        // Each at a time of its own, so that no player is refused for having been thrown out.
        for step in 0..20_000_u32 {
            number += 1;
            match random(4) {
                0 if !model.is_empty() => {
                    let at = usize::try_from(random(model.len() as u64)).unwrap();
                    s.leave(model.remove(at).0);
                }
                1 if !model.is_empty() => {
                    let at = usize::try_from(random(model.len() as u64)).unwrap();
                    s.renumber(model[at].0, number, 0);
                    model[at].0 = number;
                }
                _ => {
                    let (sub, key) = (random(5), random(8));
                    let (a, b) = (random(4) + 1, random(4) + 1);
                    let (text, id) = (sub.to_string(), key.to_string());
                    let c = Counted {
                        key: Some((&id, Some(u32::try_from(b).unwrap()))),
                        ..user(&text, u32::try_from(a).unwrap(), KICK)
                    };
                    let gone = enter(&mut s, &c, number, None, step * 100).unwrap();
                    model.retain(|(n, _, _)| !gone.contains(n));
                    model.push((number, sub, key));
                    let of = |f: &dyn Fn(&(u64, u64, u64)) -> bool| {
                        model.iter().filter(|m| f(m)).count() as u64
                    };
                    assert!(of(&|m| m.1 == sub) <= a && of(&|m| m.2 == key) <= b);
                    // Nobody went for nothing.
                    let full = of(&|m| m.1 == sub) == a || of(&|m| m.2 == key) == b;
                    assert!(gone.is_empty() || full);
                }
            }
            assert_eq!(s.names.len(), model.len());
        }
        for (number, _, _) in model {
            s.leave(number);
        }
        assert!(s.is_empty());
    }
}
