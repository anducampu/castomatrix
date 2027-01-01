//! `[mount.callback]`: a station's own backend decides who may listen (spec "Listener
//! authentication and premium streams").

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::{AuthMethod, Config, Duration, MountConfig, RelayUrl, Warning, is_env_name};

/// The longest `timeout`: a listener hears nothing meanwhile.
const MAX_TIMEOUT: Duration = Duration::from_secs(10);
/// The shortest one.
const MIN_TIMEOUT: Duration = Duration::from_millis(100);

/// What happens to listeners while the backend doesn't answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallbackFail {
    /// They are told to try again.
    #[default]
    Deny,
    /// They get in, if it can't be reached. Not if it gives an answer that can't be used: a listener
    /// could bring that about.
    Allow,
}

/// Where to ask about listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackConfig {
    /// Questions are sent here. `http://` only on this machine or in a private network.
    pub url: RelayUrl,
    /// Environment variable with a secret that is sent along, so that the backend knows who asks.
    /// Not from `server.secrets_file`: that holds hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    /// For everything from the connection to the end of the answer. A listener waits as long again, at
    /// most, before its question is sent.
    #[serde(default = "default_timeout")]
    pub timeout: Duration,
    /// What happens to listeners while it doesn't answer. Its "no" is always a no.
    #[serde(default)]
    pub callback_fail: CallbackFail,
}

fn default_timeout() -> Duration {
    Duration::from_secs(2)
}

impl MountConfig {
    /// The backend that decides who may listen, if the mount has one.
    pub fn asks(&self) -> Option<&CallbackConfig> {
        self.callback
            .as_ref()
            .filter(|_| self.takes(AuthMethod::Callback))
    }

    /// What is wrong with the callback of a private mount.
    pub(super) fn callback_problem(&self) -> Option<String> {
        let (takes, callback) = (self.takes(AuthMethod::Callback), &self.callback);
        let Some(c) = callback else {
            return takes.then(|| {
                "auth = [\"callback\"] needs [mount.callback] with the url to ask".into()
            });
        };
        if !takes {
            return Some("[mount.callback] is not asked without \"callback\" in auth".into());
        }
        if self.takes(AuthMethod::Basic) {
            return Some(
                "\"basic\" and \"callback\" can't be together in auth: both want the user name and password"
                    .into(),
            );
        }
        if !(MIN_TIMEOUT..=MAX_TIMEOUT).contains(&c.timeout) {
            return Some(format!(
                "[mount.callback]: timeout must be {MIN_TIMEOUT} to {MAX_TIMEOUT}, not {}",
                c.timeout
            ));
        }
        if c.secret_env.as_deref().is_some_and(|v| !is_env_name(v)) {
            // Not echoed: it may be the secret itself.
            return Some(
                "[mount.callback]: secret_env is the name of an environment variable (letters, digits and _, not starting with a digit)"
                    .into(),
            );
        }
        // A name is looked at when it is connected to.
        let public = c
            .url
            .host()
            .parse::<IpAddr>()
            .is_ok_and(super::net::is_public);
        (public && !c.url.is_https()).then(|| {
            "[mount.callback]: listeners' passwords are sent there, so url must be https:// (http:// only on this machine or in a private network)"
                .into()
        })
    }
}

impl Config {
    /// The mounts that ask a backend with a secret, and its variable.
    pub(super) fn callback_secrets(&self) -> impl Iterator<Item = (&str, &str)> {
        self.mounts.iter().filter_map(|m| {
            let var = m.asks()?.secret_env.as_deref()?;
            Some((m.path.as_str(), var))
        })
    }

    pub(super) fn callback_warnings(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        out: &mut Vec<Warning>,
    ) {
        for (path, var) in self.callback_secrets() {
            if env(var).is_none_or(|v| v.is_empty()) {
                out.push(Warning::CallbackSecretUnset {
                    mount: path.to_owned(),
                    var: var.to_owned(),
                });
            }
        }
        for m in &self.mounts {
            if m.asks()
                .is_some_and(|c| c.callback_fail == CallbackFail::Allow)
            {
                out.push(Warning::CallbackFailsOpen {
                    mount: m.path.clone(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Warning};

    const HEAD: &str = "[[listen]]\naddress = \"127.0.0.1:0\"\n";

    fn mount(path: &str, auth: &str, callback: &str) -> String {
        format!(
            "[[mount]]\npath = \"{path}\"\naccess = \"private\"\nauth = [{auth}]\n[mount.callback]\n{callback}\n"
        )
    }

    fn parse(mounts: &str) -> Result<Config, String> {
        Config::parse(&format!("{HEAD}{mounts}")).map_err(|e| {
            let why = std::error::Error::source(&e).map(ToString::to_string);
            format!("{e}: {}", why.unwrap_or_default())
        })
    }

    const GOOD: &str = "url = \"https://www.example.com/auth?site=hunter2\"";

    #[test]
    fn a_callback_is_read_and_printed_without_its_query() {
        let c = parse(&mount("/a", "\"callback\"", GOOD)).unwrap();
        let asks = c.mounts[0].asks().unwrap();
        assert_eq!(asks.timeout.as_millis(), 2000);
        assert_eq!(asks.url.target(), "/auth?site=hunter2");
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        let shown = c.to_printable_toml().unwrap();
        assert!(
            shown.contains("auth?hidden") && !shown.contains("hunter2"),
            "{shown}"
        );
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn what_can_not_work_is_refused() {
        let callback = "\"callback\"";
        for (auth, settings, why) in [
            ("\"key\"", GOOD, "without \"callback\" in auth"),
            ("\"basic\", \"callback\"", GOOD, "can't be together"),
            (
                callback,
                "url = \"http://203.0.113.7/a\"",
                "must be https://",
            ),
            (
                callback,
                "url = \"http://8.8.8.8/hunter2\"",
                "must be https://",
            ),
            (callback, "url = \"ftp://a/\"", "http:// or https://"),
            (callback, "url = \"https://u:hunter2@a/\"", "secret_env"),
            (
                callback,
                &format!("{GOOD}\ntimeout = \"11s\""),
                "100ms to 10s",
            ),
            (
                callback,
                &format!("{GOOD}\ntimeout = \"0s\""),
                "100ms to 10s",
            ),
            (
                callback,
                &format!("{GOOD}\nsecret_env = \"hunter-2\""),
                "environment variable",
            ),
            (
                callback,
                &format!("{GOOD}\ncallback_fail = \"maybe\""),
                "maybe",
            ),
        ] {
            let e = parse(&mount("/a", auth, settings)).unwrap_err();
            assert!(e.contains(why), "{settings}: {e}");
            // But for what TOML shows of a line it can't read.
            assert!(settings.contains("u:") || !e.contains("hunter"), "{e}");
        }
        let none = mount("/a", callback, GOOD);
        let none = none.split("[mount.callback]").next().unwrap();
        assert!(parse(none).unwrap_err().contains("needs [mount.callback]"));
        for near in ["127.0.0.1:81", "10.0.0.5", "backend.lan", "[::1]"] {
            parse(&mount(
                "/a",
                callback,
                &format!("url = \"http://{near}/a\""),
            ))
            .unwrap();
        }
    }

    #[test]
    fn a_fallback_needs_the_same_backend() {
        let first =
            mount("/a", "\"callback\"", GOOD).replace("access", "fallback = \"/b\"\naccess");
        parse(&(first.clone() + &mount("/b", "\"callback\"", GOOD))).unwrap();
        for other in [
            mount("/b", "\"callback\"", "url = \"https://other.example/auth\""),
            "[[mount]]\npath = \"/b\"\naccess = \"private\"\nauth = [\"key\"]\n".to_owned(),
        ] {
            let e = parse(&(first.clone() + &other)).unwrap_err();
            assert!(e.contains("for a callback, the same url"), "{e}");
        }
    }

    #[test]
    fn warnings() {
        let settings = format!("{GOOD}\nsecret_env = \"S\"\ncallback_fail = \"allow\"");
        let c = parse(&mount("/a", "\"callback\"", &settings)).unwrap();
        let open = Warning::CallbackFailsOpen { mount: "/a".into() };
        let unset = Warning::CallbackSecretUnset {
            mount: "/a".into(),
            var: "S".into(),
        };
        let found = c.warnings(|_| None);
        assert!(found.contains(&open) && found.contains(&unset), "{found:?}");
        assert!(!c.warnings(|_| Some("x".into())).contains(&unset));
    }
}
