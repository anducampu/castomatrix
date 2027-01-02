//! What one station may use up of what all stations of a server share: listen keys and revocations.
//!
//! - **A station** is the mounts of a `keys` token that is good now. Two tokens for the same mounts are one
//!   station, so changing a token for a new one gains nothing.
//! - **Its share** is an equal part: everything if it is alone.
//! - **It uses** every listen key for its own mounts only, whoever made it: that is what it can see and revoke.
//!   Of the revocations, which it can't take back, only those that it made.
//! - Admins and the machine itself have no share of their own, only the limit of the server.

use std::collections::HashSet;

use cmx_core::config::listener_tokens::MountPattern;

use super::Tokens;
use crate::token::{Role, Token};

/// The share of one token.
pub(super) struct Share {
    /// Its mounts.
    pub(super) own: Vec<MountPattern>,
    /// How much it may use.
    pub(super) most: usize,
}

impl Tokens {
    /// The share of `by` in `all` there can be; `None`: only the whole counts.
    pub(super) fn share(&self, by: Option<&Token>, now: u64, all: usize) -> Option<Share> {
        let by = by.filter(|t| t.role == Role::Keys)?;
        Some(Share {
            own: by.own_mounts(),
            most: all / self.stations(now).max(1),
        })
    }

    fn stations(&self, now: u64) -> usize {
        let known = self.list();
        let good = known
            .iter()
            .filter(|t| t.role == Role::Keys && !t.is_expired(now));
        let mounts = good.map(|t| {
            let mut mounts: Vec<&str> = t.mounts.iter().map(String::as_str).collect();
            mounts.sort_unstable();
            mounts.dedup();
            mounts
        });
        mounts.collect::<HashSet<_>>().len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::listen_key::{ListenKey, MAX_KEYS, NewListenKey};
    use crate::revoked::{MAX_REVOKED, Whom, keep};
    use crate::store::Store;
    use crate::store::tests::Dir;
    use crate::token::NewToken;
    use crate::tokens::ChangeError;

    const NOW: u64 = 1_800_000_000;

    fn token(all: &Tokens, role: Role, mounts: &[&str], expires: Option<u64>) -> Arc<Token> {
        let new = NewToken {
            name: "t".into(),
            role,
            mounts: mounts.iter().map(|m| (*m).to_owned()).collect(),
            expires,
            priority: None,
        };
        all.create(new, NOW).unwrap().0
    }

    fn key(mount: &str) -> NewListenKey {
        NewListenKey {
            name: "k".into(),
            sub: None,
            mounts: vec![mount.into()],
            expires: None,
            max_streams: None,
        }
    }

    fn user(id: impl std::fmt::Display) -> Whom {
        Whom::Sub(id.to_string().into())
    }

    #[test]
    fn revocations_of_a_station_with_the_same_mount_are_not_ours() {
        let dir = Dir::new("share-nested");
        let all = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        let wide = token(&all, Role::Keys, &["/a/*", "/b"], None);
        let narrow = token(&all, Role::Keys, &["/a/x"], None);
        let most = MAX_REVOKED / 2;
        for i in 0..most {
            let own = Some(narrow.own_mounts());
            all.revoked.add(user(i), own, NOW).unwrap();
        }
        let revoke = |by: &Token| all.revoke_signed(Some(by), user("new"), NOW).map(|_| ());
        assert!(matches!(revoke(&narrow), Err(ChangeError::RevokedShare(_))));
        revoke(&wide).unwrap();
        // The same mounts in another order are the same station.
        let turned = || Some(vec!["/b".parse().unwrap(), "/a/*".parse().unwrap()]);
        for i in 0..most - 1 {
            let whom = user(format!("w{i}"));
            all.revoked.add(whom, turned(), NOW).unwrap();
        }
        // Full as a whole too by now, but that is not what is said.
        let r = all.revoke_signed(Some(&wide), user("one more"), NOW);
        assert!(matches!(r, Err(ChangeError::RevokedShare(_))));
    }

    /// Ten stations: a tenth for each.
    fn ten(all: &Tokens) -> Vec<Arc<Token>> {
        let one = |i| token(all, Role::Keys, &[&format!("/s{i}/*"), "/all"], None);
        (0..10).map(one).collect()
    }

    #[test]
    fn stations_are_counted_by_their_mounts() {
        let dir = Dir::new("share-count");
        let all = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        let most = |t: &Token, now| all.share(Some(t), now, 1000).map(|s| s.most);
        let a = token(&all, Role::Keys, &["/a", "/b"], None);
        let admin = token(&all, Role::Admin, &[], None);
        token(&all, Role::Source, &["/a"], None);
        assert_eq!(most(&a, NOW), Some(1000), "alone it has everything");
        assert_eq!(most(&admin, NOW), None);
        assert!(all.share(None, NOW, 1000).is_none());
        // Another token of the same station.
        token(&all, Role::Keys, &["/b", "/a"], None);
        assert_eq!(most(&a, NOW), Some(1000));
        let c = token(&all, Role::Keys, &["/c"], Some(NOW + 10));
        assert_eq!(most(&a, NOW), Some(500));
        assert_eq!(most(&a, NOW + 10), Some(1000), "the other one expired");
        all.revoke(&c.id).unwrap();
        assert_eq!(most(&a, NOW), Some(1000));
    }

    #[test]
    fn one_station_leaves_room_for_listen_keys_of_others() {
        let dir = Dir::new("share-keys");
        let all = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        let stations = ten(&all);
        let most = MAX_KEYS / 10;
        // Straight into the memory: the disk would take minutes.
        for _ in 0..most - 1 {
            let (k, _) = ListenKey::create(key("/s0/x"), NOW).unwrap();
            all.keys.put(&Arc::new(k));
        }
        let make = |by: Option<&Token>, mount| all.create_key(by, key(mount), NOW).map(|(k, _)| k);
        let last = make(Some(&stations[0]), "/s0/y").unwrap();
        let full = |r| matches!(r, Err(ChangeError::KeyShare(n)) if n == most);
        assert!(full(make(Some(&stations[0]), "/s0/y")));
        // A new token for the same mounts changes nothing.
        let again = token(&all, Role::Keys, &["/all", "/s0/*"], None);
        assert!(full(make(Some(&again), "/s0/y")));
        make(Some(&stations[1]), "/s1/y").unwrap();
        make(None, "/s0/y").unwrap();
        for id in [&last.id, &all.listen_keys(None, None, None, 1).0[0].id] {
            all.revoke_key(Some(&stations[0]), id, NOW).unwrap();
        }
        make(Some(&stations[0]), "/s0/y").unwrap();
    }

    #[test]
    fn one_station_leaves_room_for_revocations_of_others() {
        let dir = Dir::new("share-revoked");
        let all = Tokens::load(Store::open(&dir.0).unwrap()).unwrap();
        let stations = ten(&all);
        let most = MAX_REVOKED / 10;
        let own = Some(stations[0].own_mounts());
        for i in 0..most {
            all.revoked.add(user(i), own.clone(), NOW).unwrap();
        }
        let revoke = |by: Option<&Token>, whom, now| all.revoke_signed(by, whom, now).map(|_| ());
        let first = Some(&*stations[0]);
        let r = revoke(first, user("new"), NOW);
        assert!(matches!(r, Err(ChangeError::RevokedShare(n)) if n == most));
        // The same user again needs no room.
        revoke(first, user(5), NOW + 1).unwrap();
        revoke(Some(&stations[1]), user("new"), NOW).unwrap();
        revoke(None, user("new"), NOW).unwrap();
        // Those that say nothing any more don't count, although they are still in the list.
        revoke(first, user("new"), NOW + keep()).unwrap();
    }
}
