//! `[[tier]]` and the limits of streams for each user (spec "Features for monetised streams").

use serde::{Deserialize, Serialize};

use super::listener_tokens::MountPattern;
use super::{AuthMethod, CallbackFormat, Config, MountConfig};

/// Most `[[tier]]` blocks.
pub const MAX_TIERS: usize = 100;
/// Most mounts that one tier may name.
pub const MAX_TIER_MOUNTS: usize = 100;
/// Longest name of a tier or of a group of users, in bytes.
pub const MAX_TIER_NAME: usize = 128;
/// Most streams at once that a limit for one user can allow.
pub const MAX_STREAMS: u32 = 1000;

/// `[[tier]]`: a plan that a platform sells, and what it opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierConfig {
    /// What tokens and the answers of a backend call it.
    pub name: String,
    /// Paths, or `/premium/*`.
    pub mounts: Vec<MountPattern>,
}

impl TierConfig {
    /// Whether it opens everything that `other` does.
    pub fn covers(&self, other: &Self) -> bool {
        // `/a/*` has `/a/b/*`, and no pattern has more than its own text says.
        let has = |m: &MountPattern| self.mounts.iter().any(|mine| mine.covers(m));
        other.mounts.iter().all(has)
    }
}

/// Who goes when a user has too many streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnLimit {
    /// An older one: the newest device plays on.
    #[default]
    KickOldest,
    /// The one that wants to start.
    RejectNew,
}

impl OnLimit {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub(super) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What is wrong with the name of a tier or group, if anything. In logs and lists.
pub fn tier_name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("is empty")
    } else if name.len() > MAX_TIER_NAME {
        Some("is longer than 128 bytes")
    } else if name.chars().any(char::is_control) {
        Some("has a control character")
    } else {
        None
    }
}

impl MountConfig {
    /// The group in which its users are counted: two stations on one server may have a user of the
    /// same ID each.
    pub fn user_group(&self) -> &str {
        self.user_group.as_deref().unwrap_or_default()
    }

    pub(super) fn limits_problem(&self) -> Option<String> {
        if !self.is_private()
            && (self.max_streams.is_some()
                || self.user_group.is_some()
                || !self.on_limit.is_default()
                || self.enforce_expiry)
        {
            return Some(
                "max_streams, on_limit, user_group and enforce_expiry are for users who log in: they need access = \"private\""
                    .into(),
            );
        }
        if self.enforce_expiry
            && ![AuthMethod::Token, AuthMethod::Key]
                .iter()
                .any(|a| self.takes(*a))
        {
            return Some(
                "enforce_expiry is for tokens and listen keys, and auth has neither: nothing else expires (a backend can answer with session_ttl)"
                    .into(),
            );
        }
        if let Some(n) = self.max_streams {
            if !(1..=MAX_STREAMS).contains(&n) {
                return Some(format!("max_streams must be 1 to {MAX_STREAMS}, not {n}"));
            }
            if self
                .asks()
                .is_some_and(|c| c.format == CallbackFormat::Icecast)
            {
                return Some(
                    "max_streams can't be kept for a callback with format = \"icecast\": that backend counts its listeners itself (listener_add and listener_remove)"
                        .into(),
                );
            }
        }
        let problem = tier_name_problem(self.user_group.as_deref()?)?;
        Some(format!("user_group {problem}"))
    }
}

impl Config {
    pub(super) fn tier_problem(&self) -> Option<String> {
        if self.tiers.len() > MAX_TIERS {
            return Some(format!(
                "there can be {MAX_TIERS} [[tier]] blocks, not {}",
                self.tiers.len()
            ));
        }
        for (i, t) in self.tiers.iter().enumerate() {
            if let Some(problem) = tier_name_problem(&t.name) {
                return Some(format!("[[tier]] number {}: its name {problem}", i + 1));
            }
            let problem = if self.tiers[..i].iter().any(|o| o.name == t.name) {
                "is there twice".to_owned()
            } else if !(1..=MAX_TIER_MOUNTS).contains(&t.mounts.len()) {
                format!("needs 1 to {MAX_TIER_MOUNTS} mounts")
            } else {
                continue;
            };
            return Some(format!("tier {:?} {problem}", t.name));
        }
        None
    }

    /// Two keys that sign for different mounts, whose users are counted together: most likely two
    /// stations.
    pub(super) fn shared_users(&self) -> Option<(&str, &str)> {
        let keys = self.listener_tokens.as_ref().map_or(&[][..], |t| &t.keys);
        let mounts: Vec<_> = self
            .mounts
            .iter()
            .filter(|m| m.takes(AuthMethod::Token))
            .collect();
        let pairs = keys
            .iter()
            .enumerate()
            .flat_map(|(i, a)| keys[i + 1..].iter().map(move |b| (a, b)));
        for (a, b) in pairs {
            let of = |k: &super::ListenerKey| {
                let of = mounts.iter().filter(|m| k.may_open(&m.path));
                of.copied().collect::<Vec<_>>()
            };
            let (of_a, of_b) = (of(a), of(b));
            let both = of_a.iter().any(|m| b.may_open(&m.path));
            let group = |m: &&MountConfig| {
                let same = |o: &&MountConfig| o.user_group() == m.user_group();
                of_b.iter().any(same)
            };
            if !both && of_a.iter().any(group) {
                return Some((&a.id, &b.id));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Warning};
    use super::*;

    const LISTEN: &str = "[[listen]]\naddress = \"127.0.0.1:0\"\n";

    fn parse(text: &str) -> Result<Config, String> {
        Config::parse(&format!("{LISTEN}{text}")).map_err(|e| {
            let why = std::error::Error::source(&e).map(ToString::to_string);
            format!("{e}: {}", why.unwrap_or_default())
        })
    }

    fn by_key(more: &str) -> String {
        format!("[[mount]]\npath = \"/a\"\naccess = \"private\"\nauth = [\"key\"]\n{more}\n")
    }

    #[test]
    fn a_mount_can_limit_its_users() {
        let c = parse(&by_key("")).unwrap();
        let m = &c.mounts[0];
        assert_eq!((m.max_streams, m.on_limit), (None, OnLimit::KickOldest));
        assert_eq!(m.user_group(), "");
        let all = "max_streams = 2\non_limit = \"reject_new\"\nuser_group = \"radio-a\"";
        let c = parse(&by_key(all)).unwrap();
        let m = &c.mounts[0];
        assert_eq!((m.max_streams, m.on_limit), (Some(2), OnLimit::RejectNew));
        assert_eq!(m.user_group(), "radio-a");
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);

        let asks = |format: &str| {
            format!(
                "[[mount]]\npath = \"/a\"\naccess = \"private\"\nauth = [\"callback\"]\nmax_streams = 2\n[mount.callback]\nurl = \"https://a.example/\"\n{format}\n"
            )
        };
        assert!(parse(&asks("")).is_ok());
        let public = |more: &str| format!("[[mount]]\npath = \"/a\"\n{more}\n");
        for (text, says) in [
            (by_key("max_streams = 0"), "1 to 1000, not 0"),
            (by_key("max_streams = 1001"), "1 to 1000"),
            (by_key("max_streams = -1"), "invalid"),
            (by_key("on_limit = \"kick_all\""), "unknown variant"),
            (by_key("user_group = \"\""), "user_group is empty"),
            (by_key("user_group = \"a\\u0000b\""), "control character"),
            (asks("format = \"icecast\""), "counts its listeners itself"),
            (public("max_streams = 2"), "access = \"private\""),
            (public("enforce_expiry = true"), "access = \"private\""),
            (public("on_limit = \"reject_new\""), "access = \"private\""),
            (public("user_group = \"x\""), "access = \"private\""),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(e.contains(says), "{text}: {e}");
        }
    }

    #[test]
    fn tiers_have_names_and_mounts() {
        let tier = |name: &str, mounts: &str| {
            format!("[[tier]]\nname = \"{name}\"\nmounts = [{mounts}]\n")
        };
        let text = tier("gold", "\"/premium/*\", \"/flac\"") + &tier("free", "\"/a\"");
        let c = parse(&text).unwrap();
        assert!(c.tiers[0].mounts.iter().any(|m| m.contains("/premium/x")));
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        for (text, says) in [
            (tier("", "\"/a\""), "number 1: its name is empty"),
            (tier("a", ""), "\"a\" needs 1 to 100 mounts"),
            (tier("a", "\"/a\"").repeat(2), "there twice"),
            (tier("a", "\"b\""), "/premium/*"),
            (tier("a\\n", "\"/a\""), "control character"),
            (tier("a", "\"/a\"") + "max_streams = 1\n", "unknown field"),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(e.contains(says), "{text}: {e}");
        }
        let many: String = (0..=MAX_TIERS)
            .map(|i| tier(&i.to_string(), "\"/a\""))
            .collect();
        assert!(parse(&many).unwrap_err().contains("100 [[tier]]"));
    }

    #[test]
    fn a_tier_that_keeps_all_its_mounts_covers_the_old_one() {
        let tier = |mounts: &[&str]| TierConfig {
            name: "x".into(),
            mounts: mounts.iter().map(|m| m.parse().unwrap()).collect(),
        };
        for (new, old, covers) in [
            (&["/a", "/b"][..], &["/b"][..], true),
            (&["/a/*"], &["/a/b", "/a/c/*", "/a/*"], true),
            (&["/a/*"], &["/a"], false),
            (&["/a/b/*"], &["/a/*"], false),
            (&["/a"], &["/a", "/b"], false),
            (&["/a"], &["/a/*"], false),
        ] {
            assert_eq!(tier(new).covers(&tier(old)), covers, "{new:?} {old:?}");
        }
    }

    #[test]
    fn warns_if_two_stations_share_their_users() {
        const ED: &str = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
        let warned = |mounts: [&str; 2], groups: [&str; 2]| {
            let key = |i: usize| {
                format!(
                    "[[listener_tokens.key]]\nid = \"k{i}\"\nalgorithm = \"EdDSA\"\npublic_key = \"{ED}\"\n{}\n",
                    mounts[i]
                )
            };
            let mount = |path: &str, i: usize| {
                format!(
                    "[[mount]]\npath = \"{path}\"\naccess = \"private\"\nauth = [\"token\"]\n{}\n",
                    groups[i]
                )
            };
            let text = format!(
                "{LISTEN}[listener_tokens]\naudience = \"a\"\n{}{}{}{}",
                key(0),
                key(1),
                mount("/a/x", 0),
                mount("/b/x", 1)
            );
            let all = Config::parse(&text).unwrap().warnings(|_| None);
            all.contains(&Warning::SharedUsers {
                keys: ("k0".into(), "k1".into()),
            })
        };
        let two = ["mounts = [\"/a/*\"]", "mounts = [\"/b/*\"]"];
        assert!(warned(two, ["", ""]));
        assert!(warned(two, ["user_group = \"s\""; 2]));
        assert!(!warned(two, ["", "user_group = \"b\""]));
        // The next key of the same station.
        assert!(!warned(["", ""], ["", ""]));
        assert!(!warned(["mounts = [\"/a/*\"]", ""], ["", ""]));
    }
}
