//! Private mounts: who may listen, and how they log in (spec "Listener authentication and premium
//! streams").

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{
    Access, Config, ConfigError, ListenAddress, ListenerKey, ListenerTokensConfig, MountConfig,
    Role, Tls, Transport,
};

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
    /// A token that a platform signed (`[listener_tokens]`).
    Token,
    /// A permanent key for one device, in the state file.
    Key,
    /// The station's own backend decides (`[mount.callback]`).
    Callback,
}

impl AuthMethod {
    /// The name in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Token => "token",
            Self::Key => "key",
            Self::Callback => "callback",
        }
    }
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

    /// Whether listeners can log in this way.
    pub fn takes(&self, method: AuthMethod) -> bool {
        self.is_private() && self.auth.contains(&method)
    }
}

impl Config {
    fn listener_keys(&self) -> &[ListenerKey] {
        self.listener_tokens.as_ref().map_or(&[], |t| &t.keys)
    }

    /// Whether everybody who may listen to `m` may also hear `other` when `m` is off air. Of tokens
    /// only the keys are known here: one that opens `m` opens what the operator plays there, if
    /// its key may open that at all.
    fn all_may_hear(&self, m: &MountConfig, other: &MountConfig) -> bool {
        let users = || {
            m.users()
                .all(|(name, var)| other.users().any(|(n, v)| n == name && v == var))
        };
        let tokens = || {
            !m.takes(AuthMethod::Token)
                || other.takes(AuthMethod::Token)
                    && self
                        .listener_keys()
                        .iter()
                        .all(|k| !k.may_open(&m.path) || k.may_open(&other.path))
        };
        // Who may make keys decides who hears what; here only that the operator put them together.
        let keys = || {
            (!m.takes(AuthMethod::Key) || other.takes(AuthMethod::Key))
                && (m.require_tls || !other.require_tls)
        };
        // Nobody is asked again, so it has to be the same one.
        let callback = || {
            (!m.asks_over_http() || !other.require_tls)
                && m.asks()
                    .is_none_or(|c| other.asks().is_some_and(|o| o.is_same_backend(c)))
        };
        let previews = || m.preview.is_none() || other.preview.is_some();
        !other.is_private()
            || m.is_private() && previews() && users() && tokens() && keys() && callback()
    }

    pub(super) fn validate_access(&self) -> Result<(), ConfigError> {
        if let Some(problem) = self
            .listener_tokens
            .as_ref()
            .and_then(ListenerTokensConfig::problem)
        {
            return Err(ConfigError::Invalid(problem));
        }
        if let Some(problem) = self.tier_problem() {
            return Err(ConfigError::Invalid(problem));
        }
        for m in &self.mounts {
            self.access_problem(m).map_or(Ok(()), |problem| {
                Err(ConfigError::Invalid(format!("{}: {problem}", m.path)))
            })?;
        }
        Ok(())
    }

    fn access_problem(&self, m: &MountConfig) -> Option<String> {
        if let Some(problem) = m.limits_problem().or_else(|| self.denied_problem(m)) {
            return Some(problem);
        }
        if !m.is_private() {
            // Somebody took it for protected.
            if !m.auth.is_empty() || m.basic.is_some() || m.callback.is_some() || !m.require_tls {
                return Some(
                    "auth, require_tls, [mount.basic] and [mount.callback] protect nothing without access = \"private\"".into(),
                );
            }
        } else {
            if m.auth.is_empty() {
                return Some(
                    "access = \"private\" needs a way to log in: auth = [\"basic\"] and [mount.basic.users], auth = [\"token\"] and [listener_tokens], auth = [\"key\"] (castomatrix listen-key), or auth = [\"callback\"] and [mount.callback]"
                        .into(),
                );
            }
            if !m.require_tls && !m.takes(AuthMethod::Key) && !m.asks_over_http() {
                return Some(
                    "require_tls = false is for listen keys, and for a callback with format = \"icecast\": without one of them nobody could come over plain HTTP"
                        .into(),
                );
            }
            if let Some(problem) = m.callback_problem() {
                return Some(problem);
            }
            if m.basic.is_some() && !m.takes(AuthMethod::Basic) {
                return Some("[mount.basic.users] can't log in without \"basic\" in auth".into());
            }
            if m.takes(AuthMethod::Token) {
                if self.listener_tokens.is_none() {
                    return Some(
                        "auth = [\"token\"] needs [listener_tokens] with the public key of who signs them"
                            .into(),
                    );
                }
                if !self.listener_keys().iter().any(|k| k.may_open(&m.path)) {
                    return Some(
                        "it takes tokens, but no [[listener_tokens.key]] may open it (mounts)"
                            .into(),
                    );
                }
            }
            if m.takes(AuthMethod::Basic) && m.users().next().is_none() {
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
            if !self.all_may_hear(m, next) {
                return Some(if m.is_private() {
                    format!(
                        "it falls back to {}, which is private and not open to all its listeners (that needs the same user names with the same secrets; for tokens, \"token\" in its auth and every key that may open the first; for listen keys, \"key\" in its auth and the same require_tls; for a callback, the same url, format, allow_header and require_tls; for preview, a preview there too)",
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
        Config::parse(&format!("{LISTEN}{mounts}")).map_err(|e| {
            let why = std::error::Error::source(&e).map(ToString::to_string);
            format!("{e}: {}", why.unwrap_or_default())
        })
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

    #[test]
    fn a_mount_can_take_listen_keys() {
        let by_key = |path: &str, auth: &str, more: &str| {
            format!("[[mount]]\npath = \"{path}\"\naccess = \"private\"\nauth = [{auth}]\n{more}\n")
        };
        let key = "\"key\"";
        let c = parse(&by_key("/a", key, "")).unwrap();
        assert!(c.mounts[0].takes(super::AuthMethod::Key) && c.mounts[0].require_tls);
        let plain = parse(&by_key("/a", key, "require_tls = false")).unwrap();
        assert!(!plain.mounts[0].require_tls);
        for c in [&c, &plain] {
            assert_eq!(&Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        }
        let warnings = |c: &Config| {
            let all = c.warnings(|_| Some("a-long-password".into()));
            let has = |w: &Warning| all.contains(w);
            let mount = || "/a".to_owned();
            [
                has(&Warning::PrivateWithoutHttps { mount: mount() }),
                has(&Warning::KeysOverHttp { mount: mount() }),
            ]
        };
        assert_eq!(warnings(&c), [true, false]);
        assert_eq!(warnings(&plain), [false, true]);

        for (text, says) in [
            (
                "[[mount]]\npath = \"/a\"\nrequire_tls = false\n".to_owned(),
                "protect nothing",
            ),
            (
                private("/a", "require_tls = false", "a = \"A\""),
                "is for listen keys",
            ),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(e.contains(says), "{e}");
        }
        let http = "require_tls = false";
        for (first, second, ok) in [
            (by_key("/p", key, ""), by_key("/q", key, ""), true),
            (by_key("/p", key, ""), by_key("/q", key, http), true),
            (by_key("/p", key, http), by_key("/q", key, http), true),
            // Over plain HTTP they would hear what is kept to HTTPS.
            (by_key("/p", key, http), by_key("/q", key, ""), false),
            (by_key("/p", key, ""), private("/q", "", "a = \"A\""), false),
            (private("/p", "", "a = \"A\""), by_key("/q", key, ""), false),
        ] {
            let first = first.replacen("path = \"/p\"", "path = \"/p\"\nfallback = \"/q\"", 1);
            let text = first + &second;
            assert_eq!(parse(&text).is_ok(), ok, "{text}");
        }
    }

    const ED: &str = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";

    fn key(id: &str, more: &str) -> String {
        format!(
            "[[listener_tokens.key]]\nid = \"{id}\"\nalgorithm = \"EdDSA\"\npublic_key = \"{ED}\"\n{more}\n"
        )
    }

    fn tokens(keys: &str) -> String {
        format!("[listener_tokens]\naudience = \"radio.example\"\n{keys}")
    }

    fn by_token(path: &str, more: &str) -> String {
        format!("[[mount]]\npath = \"{path}\"\naccess = \"private\"\nauth = [\"token\"]\n{more}\n")
    }

    #[test]
    fn a_mount_can_take_tokens() {
        let keys = key("k1", "") + &key("k2", "mounts = [\"/premium/*\", \"/b\"]");
        let c = parse(&(tokens(&keys) + &by_token("/a", ""))).unwrap();
        let t = c.listener_tokens.as_ref().unwrap();
        assert_eq!(t.max_ttl, super::super::Duration::from_secs(900));
        assert!(t.keys[1].may_open("/premium/x") && !t.keys[1].may_open("/a"));
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        assert!(c.mounts[0].takes(super::AuthMethod::Token));
        assert!(!c.mounts[0].takes(super::AuthMethod::Basic));
        // Both ways, and keys that no mount uses yet.
        let both = private("/a", "", "a = \"A\"").replace("[\"basic\"]", "[\"token\", \"basic\"]");
        assert!(parse(&(tokens(&keys) + &both)).is_ok());
        assert!(parse(&(tokens(&keys) + "[[mount]]\npath = \"/a\"\n")).is_ok());
    }

    #[test]
    fn what_cannot_work_with_tokens_is_an_error() {
        let a = by_token("/a", "");
        let one = key("k1", "");
        for (text, says) in [
            (a.clone(), "needs [listener_tokens]"),
            (tokens("") + &a, "castomatrix keygen"),
            (tokens(&(key("k1", "") + &one)) + &a, "there twice"),
            (tokens(&key("k 1", "")) + &a, "an id has"),
            (tokens(&key("k1", "mounts = []")) + &a, "opens nothing"),
            (tokens(&key("k1", "mounts = [\"/b\"]")) + &a, "may open it"),
            (tokens(&key("k1", "mounts = [\"b*\"]")) + &a, "/premium/*"),
            (tokens(&one).replace("EdDSA", "ES256") + &a, "is for EdDSA"),
            (
                tokens(&one).replace("EdDSA", "HS256") + &a,
                "unknown variant",
            ),
            (tokens(&one).replace("radio.example", "") + &a, "audience"),
            (
                tokens(&one).replace("[[", "max_ttl = \"8d\"\n[[") + &a,
                "max_ttl must be",
            ),
            (
                tokens(&one).replace("[[", "max_ttl = \"0s\"\n[[") + &a,
                "max_ttl must be",
            ),
            (
                tokens(&one) + &a + "[mount.basic.users]\na = \"A\"\n",
                "without \"basic\"",
            ),
            (
                tokens(&one) + &by_token("/a", "").replace("[\"token\"]", "[\"token\", \"basic\"]"),
                "at least one user",
            ),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(e.contains(says), "{text}: {e}");
        }
        // The wrong half of the pair.
        let secret = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
        let e = parse(&(tokens(&one).replace(ED, secret) + &a)).unwrap_err();
        assert!(e.contains("private key") && !e.contains("MC4C"), "{e}");
    }

    #[test]
    fn a_fallback_for_tokens_needs_the_same_keys() {
        let public = "[[mount]]\npath = \"/open\"\n";
        let basic = private("/b", "", "a = \"A\"");
        let keys = tokens(&(key("k1", "") + &key("k2", "mounts = [\"/a\", \"/a2\"]")));
        for (to, other, ok) in [
            ("/open", public, true),
            ("/a2", &by_token("/a2", ""), true),
            // k2 may not open it.
            ("/a3", &by_token("/a3", ""), false),
            // It takes no tokens.
            ("/b", &basic, false),
        ] {
            let a = by_token("/a", &format!("fallback = \"{to}\""));
            let got = parse(&format!("{keys}{a}{other}"));
            assert_eq!(got.is_ok(), ok, "{to}: {got:?}");
        }
        // Everybody would hear it.
        let open = "[[mount]]\npath = \"/open\"\nfallback = \"/a\"\n";
        assert!(parse(&format!("{keys}{open}{}", by_token("/a", ""))).is_err());
    }
}
