//! Adding up how long people listen to a mount, hour by hour and song by song (docs/SPEC.md "Accounting"). No I/O and no clock:
//! whoever calls says what time it is.
//!
//! How long comes from the steady clock, and only which hour it was from the time of day. So a clock that is
//! set forward or back may put a minute into the wrong hour, but never adds or loses one.

use std::collections::{BTreeMap, VecDeque};

use cmx_auth::stats::{HOUR, Title, Totals};

const HOUR_MS: u64 = HOUR * 1000;
/// Who left before that is counted in [`Totals::short`].
const SHORT_MS: u64 = 60_000;
/// Hours that are kept while they can't be written down: about 40 days.
const MAX_HOURS: usize = 1000;

/// Songs that are kept while they can't be written down: about three days.
const MAX_SONGS: usize = 1000;

/// A moment, in milliseconds.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Now {
    /// Since the server started.
    pub(crate) steady: u64,
    /// Since 1970.
    pub(crate) wall: u64,
}

/// What its listeners hear or heard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Play {
    pub(crate) title: Title,
    /// Time of day.
    pub(crate) start: u64,
    /// When it ended, or until when this is known.
    pub(crate) end: u64,
    /// How many heard some of it.
    pub(crate) listeners: u64,
    /// Milliseconds listened.
    pub(crate) ms: u64,
}

/// One mount.
#[derive(Debug, Default)]
pub(crate) struct Account {
    listeners: u64,
    /// Everything until then is added up (steady clock).
    until: u64,
    /// Milliseconds listened since the server started.
    listened: u64,
    /// What was not taken yet, by the number of the hour since 1970.
    hours: BTreeMap<u64, Totals>,
    song: Option<Play>,
    /// Nothing about the song but the time has changed since it was taken.
    song_known: bool,
    /// Songs that ended, and were not taken yet.
    songs: VecDeque<Play>,
}

impl Account {
    fn hour(&mut self, wall: u64) -> &mut Totals {
        if self.hours.len() >= MAX_HOURS && !self.hours.contains_key(&(wall / HOUR_MS)) {
            self.hours.pop_first();
        }
        self.hours.entry(wall / HOUR_MS).or_default()
    }

    /// Adds up until now.
    fn advance(&mut self, now: Now) {
        let mut left = now.steady.saturating_sub(self.until);
        self.until = self.until.max(now.steady);
        let n = self.listeners;
        if n == 0 {
            return;
        }
        self.listened += left * n;
        if let Some(song) = &mut self.song {
            song.ms += left * n;
            self.song_known &= left == 0;
        }
        // Back from now, hour by hour.
        let mut end = now.wall;
        while left > 0 && end > 0 {
            let last = end - 1;
            let part = left.min(last % HOUR_MS + 1);
            let hour = self.hour(last);
            hour.ms += part * n;
            hour.peak = hour.peak.max(n);
            left -= part;
            end -= part;
        }
    }

    /// Somebody starts to listen.
    pub(crate) fn join(&mut self, now: Now) {
        self.advance(now);
        self.listeners += 1;
        if let Some(song) = &mut self.song {
            song.listeners += 1;
            self.song_known = false;
        }
        let n = self.listeners;
        let hour = self.hour(now.wall);
        hour.starts += 1;
        hour.peak = hour.peak.max(n);
    }

    /// Somebody who came at `since` (steady clock) leaves.
    pub(crate) fn leave(&mut self, now: Now, since: u64) {
        self.advance(now);
        self.listeners = self.listeners.saturating_sub(1);
        let stayed = now.steady.saturating_sub(since);
        if stayed < SHORT_MS {
            // In the hour in which it started.
            self.hour(now.wall.saturating_sub(stayed)).short += 1;
        }
    }

    /// Milliseconds listened since the server started.
    pub(crate) fn listened(&mut self, now: Now) -> u64 {
        self.advance(now);
        self.listened
    }

    /// What the listeners hear now. `same`: the title that is known already was only changed.
    pub(crate) fn song(&mut self, now: Now, title: Option<Title>, same: bool) {
        self.advance(now);
        self.song_known = false;
        match (&mut self.song, title) {
            (Some(song), Some(title)) if same => song.title = title,
            (_, title) => {
                self.end_song(now);
                self.song = title.map(|title| Play {
                    title,
                    start: now.wall,
                    end: now.wall,
                    listeners: self.listeners,
                    ms: 0,
                });
            }
        }
    }

    pub(crate) fn title(&self) -> Option<&Title> {
        self.song.as_ref().map(|s| &s.title)
    }

    fn end_song(&mut self, now: Now) {
        if let Some(mut song) = self.song.take() {
            song.end = now.wall.max(song.start);
            if self.songs.len() >= MAX_SONGS {
                self.songs.pop_front();
            }
            self.songs.push_back(song);
        }
    }

    /// The songs that ended since the last call, and the one that is playing, as far as it is. Without `all`
    /// not that one if nobody has heard it since: an idle server has nothing to write.
    pub(crate) fn take_songs(&mut self, now: Now, all: bool) -> Vec<Play> {
        self.advance(now);
        let mut songs = Vec::from(std::mem::take(&mut self.songs));
        if let Some(song) = self.song.as_ref().filter(|_| all || !self.song_known) {
            songs.push(Play {
                end: now.wall.max(song.start),
                ..song.clone()
            });
        }
        self.song_known = true;
        songs
    }

    /// What was added up since the last call: when each hour began, in seconds since 1970.
    pub(crate) fn take(&mut self, now: Now) -> impl Iterator<Item = (u64, Totals)> + use<> {
        self.advance(now);
        let hours = std::mem::take(&mut self.hours);
        hours.into_iter().map(|(n, t)| (n * HOUR, t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2027-01-04, 10:00 UTC.
    const TEN: u64 = 1_799_056_800_000;

    fn at(steady: u64) -> Now {
        Now {
            steady,
            wall: TEN + steady,
        }
    }

    fn min(m: u64) -> u64 {
        m * 60_000
    }

    fn taken(a: &mut Account, now: Now) -> Vec<(u64, Totals)> {
        let hours = a.take(now);
        hours
            .map(|(h, t)| ((h * 1000 - TEN) / HOUR_MS, t))
            .collect()
    }

    #[test]
    fn a_long_stay_counts_in_each_hour() {
        assert_eq!(TEN % HOUR_MS, 0);
        let mut a = Account::default();
        a.join(at(min(30)));
        a.join(at(min(50)));
        a.leave(at(min(50) + 59_999), min(50));
        // Nobody looked for two hours.
        a.leave(at(min(150)), min(30));
        let t = |ms, starts, short, peak| Totals {
            ms,
            starts,
            short,
            peak,
            bytes: 0,
        };
        let all = taken(&mut a, at(min(200)));
        let first = t(min(30) + 59_999, 2, 1, 2);
        let rest = [(1, t(min(60), 0, 0, 1)), (2, t(min(30), 0, 0, 1))];
        assert_eq!(all, [(0, first), rest[0], rest[1]]);
        assert_eq!(a.listened(at(min(300))), min(120) + 59_999);
        assert_eq!(taken(&mut a, at(min(400))), [], "nobody was there");
    }

    #[test]
    fn what_was_taken_is_not_counted_again() {
        let mut a = Account::default();
        a.join(at(0));
        let one = taken(&mut a, at(min(20)));
        assert_eq!((one[0].1.ms, one[0].1.starts), (min(20), 1));
        let two = taken(&mut a, at(min(60)));
        assert_eq!((two.len(), two[0].1.ms, two[0].1.starts), (1, min(40), 0));
        assert_eq!(two[0].1.peak, 1, "who is still there counts");
        // It left within a minute, which ends in the next hour.
        a.join(at(min(60) - 1));
        a.leave(at(min(60) + 5), min(60) - 1);
        assert_eq!(taken(&mut a, at(min(60) + 5))[0].1.short, 1);
    }

    #[test]
    fn setting_the_clock_neither_adds_nor_loses_time() {
        for jump in [-3 * 86_400_000i64, -1, 1, 86_400_000] {
            let mut a = Account::default();
            a.join(at(0));
            let now = Now {
                steady: min(90),
                wall: (TEN + min(90)).checked_add_signed(jump).unwrap(),
            };
            let sum: u64 = a.take(now).map(|(_, t)| t.ms).sum();
            assert_eq!(sum, min(90), "{jump}");
        }
        // An earlier moment than the last one, as another thread may have it.
        let mut a = Account::default();
        a.join(at(500));
        a.join(at(400));
        a.leave(at(450), 400);
        assert_eq!(a.listened(at(600)), 100);
    }

    #[test]
    fn songs_have_their_listeners() {
        let title = |t: &str| Title {
            display: t.into(),
            ..Title::default()
        };
        let mut a = Account::default();
        a.join(at(0));
        a.song(at(1000), Some(title("one")), false);
        a.join(at(3000));
        a.leave(at(4000), 0);
        let play = |t: &str, start, end, listeners, ms| Play {
            title: title(t),
            start: TEN + start,
            end: TEN + end,
            listeners,
            ms,
        };
        // Until now, and then again with what came since.
        assert_eq!(
            a.take_songs(at(5000), true),
            [play("one", 1000, 5000, 2, 5000)]
        );
        a.song(at(6000), Some(title("one!")), true);
        a.song(at(7000), Some(title("two")), false);
        a.song(at(9000), None, false);
        a.leave(at(10_000), 3000);
        let both = [
            play("one!", 1000, 7000, 2, 7000),
            play("two", 7000, 9000, 1, 2000),
        ];
        assert_eq!(a.take_songs(at(11_000), true), both);
        assert_eq!((a.take_songs(at(12_000), true), a.title()), (vec![], None));
        // Nobody listens, and it was on air all the same.
        a.song(at(13_000), Some(title("three")), false);
        assert_eq!(
            a.take_songs(at(14_000), true),
            [play("three", 13_000, 14_000, 0, 0)]
        );
        assert_eq!(a.take_songs(at(15_000), false), [], "nothing new");
        assert_eq!(a.take_songs(at(15_000), true).len(), 1);
        a.join(at(15_000));
        assert_eq!(a.take_songs(at(15_000), false).len(), 1);
        assert_eq!(a.take_songs(at(15_001), false).len(), 1, "it goes on");
        for _ in 0..3000 {
            a.song(at(15_000), Some(title("x")), false);
        }
        assert_eq!(a.take_songs(at(15_000), true).len(), MAX_SONGS + 1);
    }

    /// Against the slow way: each listener alone, second by second.
    #[test]
    fn it_agrees_with_counting_each_listener_alone() {
        let mut seed = 7u64;
        let mut random = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        for round in 0..30 {
            let stays: Vec<(u64, u64)> = (0..100)
                .map(|_| {
                    let from = random(5 * 3600);
                    let most = [100, 4000, 20_000][usize::try_from(random(3)).unwrap()];
                    (from, from + random(most))
                })
                .collect();
            // Ends before starts in the same second.
            let mut events: Vec<(u64, bool, u64)> = Vec::new();
            for &(from, to) in &stays {
                events.extend([(from, true, from), (to, false, from)]);
            }
            // Who stays 0 seconds starts first all the same.
            events.sort_by_key(|&(t, starts, from)| {
                (t, if from == t { 1 + u8::from(!starts) } else { 0 })
            });
            let mut a = Account::default();
            let mut sum: BTreeMap<u64, Totals> = BTreeMap::new();
            for (t, starts, from) in events {
                let now = at(t * 1000);
                if starts {
                    a.join(now);
                } else {
                    a.leave(now, from * 1000);
                }
                if random(10) == 0 {
                    for (h, t) in taken(&mut a, now) {
                        sum.entry(h).or_default().add(&t);
                    }
                }
            }
            for (h, t) in taken(&mut a, at(100_000_000)) {
                sum.entry(h).or_default().add(&t);
            }
            for hour in 0..12 {
                let (from, to) = (hour * 3600, (hour + 1) * 3600);
                let overlap = |&(a, b): &(u64, u64)| b.min(to).saturating_sub(a.max(from));
                let here = |&&(a, _): &&(u64, u64)| (from..to).contains(&a);
                let most = (from..to)
                    .map(|s| stays.iter().filter(|(a, b)| (*a..*b).contains(&s)).count())
                    .max();
                let got = sum.remove(&hour).unwrap_or_default();
                let starts = stays.iter().filter(here);
                let short = starts.clone().filter(|(a, b)| b - a < 60).count();
                assert_eq!(got.ms, stays.iter().map(overlap).sum::<u64>() * 1000);
                assert_eq!(got.starts, starts.count() as u64, "{round}/{hour}");
                assert_eq!(got.short, short as u64, "{round}/{hour}");
                // One who stays 0 seconds may have been there for no whole second.
                let most = most.unwrap() as u64;
                assert!((most..=most + 2).contains(&got.peak), "{round}/{hour}");
            }
            assert!(sum.is_empty(), "{sum:?}");
        }
    }

    #[test]
    fn a_disk_that_never_works_fills_no_memory() {
        let mut a = Account::default();
        a.join(at(0));
        for h in 0..3000 {
            a.listened(at(h * HOUR_MS));
        }
        assert_eq!(a.hours.len(), MAX_HOURS);
    }
}
