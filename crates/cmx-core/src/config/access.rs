//! Private mounts: who may listen, and how they log in (spec "Listener authentication and premium
//! streams").

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Access, Config, ConfigError, ListenAddress, MountConfig, Role, Tls, Transport};

/// Most users of one mount.
pub const MAX_USERS: usize = 1000;
/// Longest user name, in bytes.
pub const MAX_USER_NAME: usize = 128;

/// A way for listeners to log in to a private mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// User name and password (`[mount.basic]`).
    Basic,
}

/// `[mount.basic]`: the users of a private mount.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasicConfig {
    /// User name → name of the secret with the password, in `server.secrets_file` or the
    /// environment.
    #[serde(default)]
    pub users: BTreeMap<String, String>,
}

/// What is wrong with a user name, if anything. It can't have a colon, which ends it in the login.
pub fn name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("is empty")
    } else if name.len() > MAX_USER_NAME {
        Some("is longer than 128 bytes")
    } else if name.contains(':') {
        Some("has a colon, which can't be part of a user name")
    } else if name.chars().any(char::is_control) {
        Some("has a control character")
    } else if name.trim() != name {
        Some("starts or ends with a space")
    } else {
        None
    }
}

impl MountConfig {
    /// True if listeners have to log in.
    pub fn is_private(&self) -> bool {
        self.settings.access == Access::Private
    }

    /// User names and the names of their secrets.
    pub fn users(&self) -> impl Iterator<Item = (&str, &str)> {
        let users = self.basic.iter().flat_map(|b| &b.users);
        users.map(|(name, var)| (name.as_str(), var.as_str()))
    }

    /// Whether everybody who may listen here may also listen to `other`.
    fn all_may_hear(&self, other: &Self) -> bool {
        !other.is_private()
            || self.is_private()
                && self
                    .users()
                    .all(|(name, var)| other.users().any(|(n, v)| n == name && v == var))
    }
}

impl Config {
    pub(super) fn validate_access(&self) -> Result<(), ConfigError> {
        for m in &self.mounts {
            self.access_problem(m).map_or(Ok(()), |problem| {
                Err(ConfigError::Invalid(format!("{}: {problem}", m.path)))
            })?;
        }
        Ok(())
    }

    fn access_problem(&self, m: &MountConfig) -> Option<String> {
        if !m.is_private() {
            // Somebody took it for protected.
            if !m.auth.is_empty() || m.basic.is_some() {
                return Some(
                    "auth and [mount.basic] protect nothing without access = \"private\"".into(),
                );
            }
        } else {
            if m.auth.is_empty() {
                return Some(
                    "access = \"private\" needs a way to log in: auth = [\"basic\"] and [mount.basic.users]"
                        .into(),
                );
            }
            if m.users().next().is_none() {
                return Some(
                    "auth = [\"basic\"] needs at least one user in [mount.basic.users]".into(),
                );
            }
            let count = m.users().count();
            if count > MAX_USERS {
                return Some(format!(
                    "[mount.basic.users] can have {MAX_USERS} users, this one has {count}"
                ));
            }
            // Not quoted: with name and password swapped, it is the password.
            if let Some(problem) = m.users().find_map(|(name, _)| name_problem(name)) {
                return Some(format!("[mount.basic.users]: a user name {problem}"));
            }
            if m.settings.transport == Transport::HttpOnly {
                return Some(
                    "a private mount is served over HTTPS, so transport can't be \"http_only\""
                        .into(),
                );
            }
        }
        // Listeners must not get by a fallback what they can't log in to.
        let mut at = m;
        // The chain has no loops: checked before.
        while let Some(next) = at.fallback.as_deref().and_then(|f| self.mount(f)) {
            if !m.all_may_hear(next) {
                return Some(if m.is_private() {
                    format!(
                        "it falls back to {}, which is private and lacks some of its users (the same names with the same secrets are needed)",
                        next.path
                    )
                } else {
                    format!(
                        "it is public and falls back to {}, which is private: everybody would hear that",
                        next.path
                    )
                });
            }
            at = next;
        }
        None
    }

    /// Whether anybody but this machine can reach a private mount: over our own HTTPS or that of a
    /// proxy.
    pub(super) fn has_https_for_listeners(&self) -> bool {
        self.listen.iter().any(|l| {
            l.has(Role::Listeners)
                && (l.tls != Tls::Off
                    || matches!(l.address, ListenAddress::Unix(_))
                    || !l.trusted(&self.server.trusted_proxies).is_empty())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Warning};

    const LISTEN: &str = "[[listen]]\naddress = \"127.0.0.1:0\"\n";

    fn parse(mounts: &str) -> Result<Config, String> {
        Config::parse(&format!("{LISTEN}{mounts}")).map_err(|e| e.to_string())
    }

    fn private(path: &str, more: &str, users: &str) -> String {
        format!(
            "[[mount]]\npath = \"{path}\"\naccess = \"private\"\nauth = [\"basic\"]\n{more}\n[mount.basic.users]\n{users}\n"
        )
    }

    #[test]
    fn a_private_mount_has_users_and_no_open_cors() {
        let c = parse(&private(
            "/a",
            "",
            "ana = \"CMX_ANA\"\n\"front desk\" = \"CMX_D\"",
        ))
        .unwrap();
        let m = &c.mounts[0];
        assert!(m.is_private());
        let users: Vec<_> = m.users().collect();
        assert_eq!(users, [("ana", "CMX_ANA"), ("front desk", "CMX_D")]);
        assert!(m.settings.cors_origins.is_empty(), "never the default *");
        // Written out and read again.
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        let secrets: Vec<_> = c.secret_env_vars().into_iter().map(|(_, v)| v).collect();
        assert_eq!(secrets, ["CMX_ANA", "CMX_D"]);

        let defaults = "[defaults.mount]\ncors_origins = [\"*\"]\n";
        let c = parse(&format!("{defaults}{}", private("/a", "", "a = \"A\""))).unwrap();
        assert!(c.mounts[0].settings.cors_origins.is_empty());
        let defaults = "[defaults.mount]\ncors_origins = [\"https://a.example\"]\n";
        let c = parse(&format!("{defaults}{}", private("/a", "", "a = \"A\""))).unwrap();
        assert_eq!(c.mounts[0].settings.cors_origins, ["https://a.example"]);
    }

    #[test]
    fn half_a_protection_is_an_error() {
        let public = "[[mount]]\npath = \"/a\"\n";
        for (mounts, says) in [
            (format!("{public}auth = [\"basic\"]\n"), "protect nothing"),
            (
                format!("{public}[mount.basic.users]\na = \"A\"\n"),
                "protect nothing",
            ),
            (
                format!("{public}access = \"private\"\n"),
                "needs a way to log in",
            ),
            (private("/a", "", ""), "at least one user"),
            (
                private("/a", "transport = \"http_only\"", "a = \"A\""),
                "over HTTPS",
            ),
            (
                private("/a", "cors_origins = [\"*\"]", "a = \"A\""),
                "every origin",
            ),
        ] {
            let e = parse(&mounts).unwrap_err();
            assert!(e.contains(says), "{mounts}: {e}");
        }
        assert!(parse(&private("/a", "require_tls = false", "a = \"A\"")).is_err());
        let many: String = (0..1001).map(|i| format!("u{i} = \"A\"\n")).collect();
        assert!(
            parse(&private("/a", "", &many))
                .unwrap_err()
                .contains("1000 users")
        );
    }

    #[test]
    fn swapped_names_and_passwords_are_not_shown() {
        for users in [
            "ana = \"SuperSecret:Pw123\"",
            "\"SuperSecret:Pw123\" = \"ana\"",
            "\"SuperSecret\\nPw123\" = \"ana\"",
            "\"\" = \"A\"",
            "\" SuperSecret\" = \"ana\"",
        ] {
            let e = parse(&private("/a", "", users)).unwrap_err();
            assert!(!e.contains("SuperSecret"), "{e}");
        }
    }

    #[test]
    fn a_fallback_lets_nobody_in() {
        let public =
            |path: &str, to: &str| format!("[[mount]]\npath = \"{path}\"\nfallback = \"{to}\"\n");
        let end = "[[mount]]\npath = \"/end\"\n";
        let two = "a = \"A\"\nb = \"B\"";
        let to = |f: &str| format!("fallback = \"{f}\"");
        // Public to private, directly and further down the chain.
        let p = private("/p", "", two);
        let e = parse(&format!("{}{p}", public("/x", "/p"))).unwrap_err();
        assert!(
            e.contains("/x") && e.contains("everybody would hear"),
            "{e}"
        );
        let chain = format!("{}{}{p}", public("/x", "/y"), public("/y", "/p"));
        assert!(parse(&chain).is_err());
        // Private to public, and then nobody private after it.
        assert!(parse(&format!("{}{end}", private("/p", &to("/end"), two))).is_ok());
        let chain = format!("{}{}{p}", private("/q", &to("/y"), two), public("/y", "/p"));
        assert!(parse(&chain).unwrap_err().contains("/y"));
        // Private to private: only if all of them may.
        for (first, second, ok) in [
            ("a = \"A\"", two, true),
            (two, two, true),
            (two, "a = \"A\"", false),
            ("a = \"A\"", "a = \"OTHER\"", false),
        ] {
            let mounts = format!(
                "{}{}",
                private("/p", &to("/q"), first),
                private("/q", "", second)
            );
            assert_eq!(parse(&mounts).is_ok(), ok, "{first} -> {second}");
        }
    }

    #[test]
    fn warns_if_nobody_can_come_over_https() {
        let warned = |listen: &str| {
            let text = format!("{listen}{}", private("/a", "", "a = \"A\""));
            let c = Config::parse(&text).unwrap();
            c.warnings(|_| Some("a-long-password".into()))
                .contains(&Warning::PrivateWithoutHttps { mount: "/a".into() })
        };
        assert!(warned(LISTEN));
        assert!(!warned(&format!(
            "{LISTEN}trusted_proxies = [\"10.0.0.1\"]\n"
        )));
        assert!(!warned("[[listen]]\naddress = \"unix:/run/x.sock\"\n"));
        let tls = "[[tls.certificate]]\ncert = \"/c\"\nkey = \"/k\"\n";
        assert!(!warned(&format!("{tls}{LISTEN}tls = \"on\"\n")));
    }
}
