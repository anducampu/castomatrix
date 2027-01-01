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

/// How the backend is asked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallbackFormat {
    /// Our own.
    #[default]
    Json,
    /// As Icecast asks with its URL authentication, for a backend written for that.
    Icecast,
}

/// Where to ask about listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackConfig {
    /// How it is asked. `"icecast"`: as Icecast does.
    #[serde(default)]
    pub format: CallbackFormat,
    /// Questions are sent here. `http://` only on this machine or in a private network.
    pub url: RelayUrl,
    /// Icecast's format: where it is told that somebody left (`listener_remove`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_url: Option<RelayUrl>,
    /// Icecast's format: the header that lets somebody in, and its value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_header: Option<String>,
    /// Icecast's format: the header that says how many seconds somebody may stay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_limit_header: Option<String>,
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

impl CallbackConfig {
    /// `allow_header` as its name and its value.
    pub fn allow_header(&self) -> (&str, &str) {
        let set = self.allow_header.as_deref().and_then(header);
        set.unwrap_or(("icecast-auth-user", "1"))
    }

    /// The name of `time_limit_header`.
    pub fn time_limit_header(&self) -> &str {
        self.time_limit_header
            .as_deref()
            .unwrap_or("icecast-auth-timelimit")
    }

    /// Whether whom this one let in may stay where `other` is asked: the same backend, whose answers mean
    /// the same.
    pub fn is_same_backend(&self, other: &Self) -> bool {
        let ((name, value), (theirs, other_value)) = (self.allow_header(), other.allow_header());
        self.url == other.url
            && self.format == other.format
            && name.eq_ignore_ascii_case(theirs)
            && value == other_value
    }

    fn format_problem(&self) -> Option<String> {
        let icecast = [
            (self.remove_url.is_some(), "remove_url"),
            (self.allow_header.is_some(), "allow_header"),
            (self.time_limit_header.is_some(), "time_limit_header"),
        ];
        if self.format == CallbackFormat::Json {
            let (_, name) = icecast.into_iter().find(|(set, _)| *set)?;
            return Some(format!("{name} is for format = \"icecast\""));
        }
        if self.secret_env.is_some() {
            return Some("with format = \"icecast\" the listener's login is where secret_env would be sent; put a secret into the url (?key=…)".into());
        }
        if self
            .allow_header
            .as_deref()
            .is_some_and(|h| header(h).is_none())
        {
            return Some(
                "allow_header is a header and its value, like \"icecast-auth-user: 1\"".into(),
            );
        }
        let name = self.time_limit_header.as_deref();
        name.is_some_and(|n| !is_header_name(n))
            .then(|| "time_limit_header is the name of a header".into())
    }
}

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

/// `name: value`.
fn header(text: &str) -> Option<(&str, &str)> {
    let (name, value) = text.split_once(':')?;
    let value = value.trim();
    let fine = is_header_name(name) && !value.is_empty() && !value.chars().any(char::is_control);
    fine.then_some((name, value))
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

    /// Whether logins other than listen keys are taken over plain HTTP: stations that move from Icecast
    /// have radios that can't do anything else.
    pub fn asks_over_http(&self) -> bool {
        !self.require_tls
            && self
                .asks()
                .is_some_and(|c| c.format == CallbackFormat::Icecast)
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
        if let Some(problem) = c.format_problem() {
            return Some(format!("[mount.callback]: {problem}"));
        }
        // A name is looked at when it is connected to.
        let in_clear = |url: &RelayUrl| {
            let public = url
                .host()
                .parse::<IpAddr>()
                .is_ok_and(super::net::is_public);
            public && !url.is_https()
        };
        (in_clear(&c.url) || c.remove_url.as_ref().is_some_and(in_clear)).then(|| {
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
            if m.asks_over_http() {
                out.push(Warning::LoginsOverHttp {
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

    const ICECAST: &str = "format = \"icecast\"\nurl = \"https://www.example.com/auth.php?k=hunter2\"\nremove_url = \"https://www.example.com/gone.php?k=hunter2\"";

    #[test]
    fn a_backend_for_icecast() {
        let callback = "\"callback\"";
        let plain = |m: &str| m.replace("auth = [", "require_tls = false\nauth = [");
        let c = parse(&plain(&mount("/a", callback, ICECAST))).unwrap();
        let asks = c.mounts[0].asks().unwrap();
        assert_eq!(asks.allow_header(), ("icecast-auth-user", "1"));
        assert_eq!(asks.time_limit_header(), "icecast-auth-timelimit");
        assert!(c.mounts[0].asks_over_http());
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        assert!(!c.to_printable_toml().unwrap().contains("hunter2"));
        assert!(!format!("{c:?}").contains("hunter2"));
        let warning = Warning::LoginsOverHttp { mount: "/a".into() };
        assert!(c.warnings(|_| None).contains(&warning));
        let c = parse(&mount("/a", callback, ICECAST)).unwrap();
        assert!(!c.mounts[0].asks_over_http() && !c.warnings(|_| None).contains(&warning));
        // Only for this format.
        let e = parse(&plain(&mount("/a", callback, GOOD))).unwrap_err();
        assert!(e.contains("require_tls = false"), "{e}");

        let own =
            format!("{ICECAST}\nallow_header = \"X-Ok:  yes \"\ntime_limit_header = \"x-time\"");
        let c = parse(&mount("/a", callback, &own)).unwrap();
        let asks = c.mounts[0].asks().unwrap();
        assert_eq!(
            (asks.allow_header(), asks.time_limit_header()),
            (("X-Ok", "yes"), "x-time")
        );
        for (settings, why) in [
            (
                format!("{ICECAST}\nsecret_env = \"S\""),
                "put a secret into the url",
            ),
            (
                format!("{ICECAST}\nallow_header = \"x-ok\""),
                "a header and its value",
            ),
            (
                format!("{ICECAST}\nallow_header = \"x ok: 1\""),
                "a header and its value",
            ),
            (
                format!("{ICECAST}\nallow_header = \"x-ok: \""),
                "a header and its value",
            ),
            (
                format!("{ICECAST}\ntime_limit_header = \"a: b\""),
                "the name of a header",
            ),
            (
                format!("{GOOD}\nallow_header = \"x-ok: 1\""),
                "is for format",
            ),
            (
                format!("{GOOD}\nremove_url = \"https://a.example/\""),
                "is for format",
            ),
            (
                ICECAST.replace("https://www.example.com/gone", "http://8.8.8.8/gone"),
                "must be https://",
            ),
        ] {
            let e = parse(&mount("/a", callback, &settings)).unwrap_err();
            assert!(e.contains(why) && !e.contains("hunter2"), "{settings}: {e}");
        }
    }

    #[test]
    fn a_fallback_needs_the_same_backend() {
        let first =
            mount("/a", "\"callback\"", GOOD).replace("access", "fallback = \"/b\"\naccess");
        parse(&(first.clone() + &mount("/b", "\"callback\"", GOOD))).unwrap();
        for other in [
            mount("/b", "\"callback\"", "url = \"https://other.example/auth\""),
            mount(
                "/b",
                "\"callback\"",
                &format!("{GOOD}\nformat = \"icecast\""),
            ),
            // Here the same answer would mean something else.
            mount(
                "/b",
                "\"callback\"",
                &format!("{GOOD}\nallow_header = \"x-other: 1\"\nformat = \"icecast\""),
            ),
            "[[mount]]\npath = \"/b\"\naccess = \"private\"\nauth = [\"key\"]\n".to_owned(),
        ] {
            let e = parse(&(first.clone() + &other)).unwrap_err();
            assert!(
                e.contains("for a callback, the same url, format, allow_header"),
                "{e}"
            );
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
