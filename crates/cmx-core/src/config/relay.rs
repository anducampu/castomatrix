//! `[mount.relay]`: a mount that pulls its stream from another server.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Config, ConfigError, Duration, MountConfig, Warning, is_env_name, shown_var};
use crate::password::PREFIX;

/// Longest URL, in bytes.
const MAX_URL: usize = 2048;
/// Longest `reconnect_grace`: listeners hear nothing meanwhile.
const MAX_GRACE: Duration = Duration::from_secs(5 * 60);

/// Where a mount pulls its stream from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// The stream on the other server, `http://` or `https://`.
    pub url: RelayUrl,
    /// Login, if that server asks its listeners for one. Needs `password_env`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Environment variable with the login's password. Not from `server.secrets_file`: that holds
    /// hashes, and this password has to be sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_env: Option<String>,
    /// Connect only while somebody listens.
    #[serde(default)]
    pub on_demand: bool,
    /// How long the mount stays on air, silent, while the relay reconnects. Then its listeners
    /// move to the fallback, or are disconnected.
    #[serde(default = "default_grace")]
    pub reconnect_grace: Duration,
}

fn default_grace() -> Duration {
    Duration::from_secs(10)
}

/// An `http://` or `https://` URL, checked. A query can carry a token, so `Display` and `Debug`
/// leave it out; [`RelayUrl::target`] has it.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayUrl {
    https: bool,
    /// Lower case; an IPv6 address without its brackets.
    host: String,
    port: u16,
    /// Path and query, starting with `/`.
    target: String,
}

impl RelayUrl {
    /// True for `https://`.
    pub fn is_https(&self) -> bool {
        self.https
    }

    /// Host name or IP address (IPv6 without brackets), to connect to.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, 80 or 443 if the URL has none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Path and query, for the request line. May hold a token: not for logs.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Where a redirect to `to` leads from here.
    pub fn join(&self, to: &str) -> Result<Self, UrlError> {
        let to = to.split('#').next().unwrap_or_default();
        // A scheme, before any path or query.
        let scheme = to.split(['/', '?']).next().is_some_and(|s| s.contains(':'));
        if scheme {
            return to.parse();
        }
        if to.starts_with("//") {
            return format!("{}:{to}", self.scheme()).parse();
        }
        let path = self.target.split('?').next().unwrap_or_default();
        let base = match to.as_bytes().first() {
            Some(b'/') => "",
            Some(b'?') | None => path,
            Some(_) => path.rfind('/').map_or("/", |i| &path[..=i]),
        };
        format!("{}://{}{base}{to}", self.scheme(), self.authority()).parse()
    }

    /// Host and port as in a `Host` header: no port if it is the scheme's own.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port(self.https) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// The whole URL, query included. Not for logs.
    fn full(&self) -> String {
        format!("{}://{}{}", self.scheme(), self.authority(), self.target)
    }

    fn scheme(&self) -> &'static str {
        if self.https { "https" } else { "http" }
    }

    /// The URL with its query replaced, to be printed.
    pub(super) fn without_secrets(&self) -> Self {
        let mut shown = self.clone();
        if let Some((path, _)) = self.target.split_once('?') {
            shown.target = format!("{path}?hidden");
        }
        shown
    }
}

fn default_port(https: bool) -> u16 {
    if https { 443 } else { 80 }
}

impl fmt::Display for RelayUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (path, query) = match self.target.split_once('?') {
            Some((path, _)) => (path, "?…"),
            None => (self.target.as_str(), ""),
        };
        write!(f, "{}://{}{path}{query}", self.scheme(), self.authority())
    }
}

impl fmt::Debug for RelayUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelayUrl({self})")
    }
}

/// Why a URL can't be used. Never quotes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    #[error("the URL must start with http:// or https://")]
    Scheme,
    #[error(
        "the URL must not contain a user or password; use username and password_env in [mount.relay], or secret_env in [mount.callback] and [[webhook]]"
    )]
    Login,
    #[error("the URL has no valid host name or port")]
    Host,
    #[error(
        "the URL has a character that is not allowed (spaces and letters outside ASCII must be percent-encoded), or a #"
    )]
    Character,
    #[error("the URL is longer than 2048 bytes")]
    TooLong,
}

impl FromStr for RelayUrl {
    type Err = UrlError;

    fn from_str(text: &str) -> Result<Self, UrlError> {
        if text.len() > MAX_URL {
            return Err(UrlError::TooLong);
        }
        let (scheme, rest) = text.split_once("://").ok_or(UrlError::Scheme)?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return Err(UrlError::Scheme),
        };
        // It becomes a request line: nothing that could end one.
        if !rest.bytes().all(|b| b.is_ascii_graphic()) || rest.contains('#') {
            return Err(UrlError::Character);
        }
        let at = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(at);
        if authority.contains('@') {
            return Err(UrlError::Login);
        }
        let (host, port) = split_authority(authority).ok_or(UrlError::Host)?;
        let target = if target.starts_with('/') {
            target.to_owned()
        } else {
            format!("/{target}")
        };
        Ok(Self {
            https,
            host,
            port: port.unwrap_or(default_port(https)),
            target,
        })
    }
}

/// `host`, `host:port`, `[ipv6]` or `[ipv6]:port`.
fn split_authority(text: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let host: std::net::Ipv6Addr = host.parse().ok()?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':')?),
        };
        (host.to_string(), port)
    } else {
        let (host, port) = match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        };
        let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
        if host.is_empty() || host.len() > 253 || !host.bytes().all(ok) {
            return None;
        }
        (host.to_ascii_lowercase(), port)
    };
    let port = match port {
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse::<u16>().ok().filter(|p| *p != 0)?)
        }
        Some(_) => return None,
        None => None,
    };
    Some((host, port))
}

impl Serialize for RelayUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.full())
    }
}

impl<'de> Deserialize<'de> for RelayUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Not `invalid_value`, which would quote it.
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl MountConfig {
    /// Why its `[mount.relay]` can't be used.
    pub(super) fn relay_problem(&self) -> Option<String> {
        let r = self.relay.as_ref()?;
        let path = r.url.target.split('?').next().unwrap_or_default();
        let path = path.to_ascii_lowercase();
        if [".m3u", ".m3u8", ".pls", ".xspf"]
            .iter()
            .any(|e| path.ends_with(e))
        {
            return Some(
                "relay.url is a playlist; use the stream's own URL, which is inside it".into(),
            );
        }
        match (&r.username, &r.password_env) {
            (None, None) => {}
            (Some(user), Some(var)) => {
                if user.is_empty() || user.contains(':') || user.chars().any(char::is_control) {
                    return Some(
                        "relay.username must not be empty or contain ':' or control characters"
                            .into(),
                    );
                }
                if !is_env_name(var) {
                    // Not echoed: it may be the password itself.
                    return Some("relay.password_env is not an environment variable name (letters, digits and _, not starting with a digit)".into());
                }
            }
            _ => return Some("relay.username and relay.password_env go together".into()),
        }
        (r.reconnect_grace > MAX_GRACE).then(|| {
            format!(
                "relay.reconnect_grace ({}) must be at most {MAX_GRACE}",
                r.reconnect_grace
            )
        })
    }
}

impl Config {
    /// Relays with a login: mount path, settings, variable of the password.
    fn relay_logins(&self) -> impl Iterator<Item = (&str, &RelayConfig, &str)> {
        self.mounts.iter().filter_map(|m| {
            let r = m.relay.as_ref()?;
            Some((m.path.as_str(), r, r.password_env.as_deref()?))
        })
    }

    pub(super) fn validate_relays(&self) -> Result<(), ConfigError> {
        for m in &self.mounts {
            if let Some(problem) = m.relay_problem() {
                return Err(ConfigError::Invalid(format!("{}: {problem}", m.path)));
            }
            let on_demand = m
                .fallback
                .as_deref()
                .and_then(|f| self.mount(f))
                .is_some_and(|f| f.relay.as_ref().is_some_and(|r| r.on_demand));
            if on_demand {
                return Err(ConfigError::Invalid(format!(
                    "{}: its fallback is a relay with on_demand = true, which is off the air when it is needed",
                    m.path
                )));
            }
        }
        Ok(())
    }

    /// The variable with the secret for `[tls.acme.dns]`.
    fn dns_secret(&self) -> Option<&str> {
        let acme = self.tls.acme.as_ref()?;
        acme.dns.as_ref()?.secret_env()
    }

    /// Checks that the secrets we send ourselves are where they can be read: in the environment, and
    /// not hashed. `in_file`: whether the secrets file has a name.
    pub(super) fn check_sent_secrets(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        in_file: &dyn Fn(&str) -> bool,
    ) -> Result<(), ConfigError> {
        let relays = self.relay_logins().map(|(path, _, var)| {
            let what = format!("mount {path} relay password");
            (what, "a relay has to send its password", var)
        });
        let dns = self.dns_secret().map(|var| {
            let what = "tls.acme.dns secret".to_owned();
            (what, "it is needed itself to change the zone", var)
        });
        let callbacks = self.callback_secrets().map(|(path, var)| {
            let what = format!("mount {path} callback secret");
            (what, "the backend has to get it as it is", var)
        });
        let webhooks = self.webhook_secrets().map(|(name, var)| {
            let what = format!("webhook {name} secret");
            (what, "it is needed itself to sign", var)
        });
        for (what, why, var) in relays.chain(dns).chain(callbacks).chain(webhooks) {
            let problem = if in_file(var) {
                "is in server.secrets_file, which holds hashes; set it as an environment variable"
            } else if env(var).is_some_and(|v| v.starts_with(PREFIX)) {
                "is a hash"
            } else {
                continue;
            };
            let var = shown_var(var);
            return Err(ConfigError::Invalid(format!(
                "{what}: {var} {problem}: {why}"
            )));
        }
        if let Some(problem) = self.short_webhook_secret(env) {
            return Err(ConfigError::Invalid(problem));
        }
        Ok(())
    }

    pub(super) fn sent_secret_warnings(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        out: &mut Vec<Warning>,
    ) {
        if let Some(var) = self.dns_secret()
            && env(var).is_none_or(|v| v.trim().is_empty())
        {
            out.push(Warning::DnsSecretUnset {
                var: var.to_owned(),
            });
        }
        self.callback_warnings(env, out);
        self.webhook_warnings(env, out);
        for (path, relay, var) in self.relay_logins() {
            if env(var).is_none_or(|v| v.is_empty()) {
                out.push(Warning::RelayPasswordUnset {
                    mount: path.to_owned(),
                    var: var.to_owned(),
                });
            }
            if !relay.url.is_https() {
                out.push(Warning::RelayPasswordInClear {
                    mount: path.to_owned(),
                });
            }
        }
    }

    /// The config as it may be printed: without the queries of its URLs, which can hold a
    /// token.
    pub fn to_printable_toml(&self) -> Result<String, toml::ser::Error> {
        let mut shown = self.clone();
        for r in shown.mounts.iter_mut().filter_map(|m| m.relay.as_mut()) {
            r.url = r.url.without_secrets();
        }
        for c in shown.mounts.iter_mut().filter_map(|m| m.callback.as_mut()) {
            c.url = c.url.without_secrets();
            c.remove_url = c.remove_url.as_ref().map(RelayUrl::without_secrets);
        }
        for w in &mut shown.webhooks {
            w.url = w.url.without_secrets();
        }
        shown.to_effective_toml()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::reload::plan;

    fn url(text: &str) -> RelayUrl {
        text.parse().unwrap()
    }

    fn parse(relay: &str) -> Result<Config, ConfigError> {
        Config::parse(&format!(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/r\"\n[mount.relay]\n{relay}\n"
        ))
    }

    fn err(relay: &str) -> String {
        use std::error::Error;
        let e = parse(relay).unwrap_err();
        format!(
            "{e}: {}",
            e.source().map_or(String::new(), ToString::to_string)
        )
    }

    #[test]
    fn urls() {
        let u = url("HTTP://Old.Example.com:8000/live?token=hunter2");
        assert_eq!(
            (u.is_https(), u.host(), u.port()),
            (false, "old.example.com", 8000)
        );
        assert_eq!(u.target(), "/live?token=hunter2");
        assert_eq!(u.authority(), "old.example.com:8000");
        assert_eq!(u.to_string(), "http://old.example.com:8000/live?…");
        assert!(!format!("{u:?}").contains("hunter2"));
        let u = url("https://[2001:DB8::1]");
        assert_eq!((u.host(), u.port(), u.target()), ("2001:db8::1", 443, "/"));
        assert_eq!(u.authority(), "[2001:db8::1]");
        assert_eq!(url("https://h:80/x").authority(), "h:80");
        assert_eq!(url("http://h?a=b").target(), "/?a=b");
        for u in [
            "http://h:8000/a?b=/c",
            "https://[::1]:8443/",
            "http://1.2.3.4/x%20y",
        ] {
            assert_eq!(url(&url(u).full()), url(u));
        }
        for (bad, why) in [
            ("ftp://h/x", UrlError::Scheme),
            ("h:8000/x", UrlError::Scheme),
            ("http://u:p@h/x", UrlError::Login),
            ("http:///x", UrlError::Host),
            ("http://h:/x", UrlError::Host),
            ("http://h:0/x", UrlError::Host),
            ("http://h:+80/x", UrlError::Host),
            ("http://h:70000/x", UrlError::Host),
            ("http://::1/x", UrlError::Host),
            ("http://[::1/x", UrlError::Host),
            ("http://[::1]x/", UrlError::Host),
            ("http://h/a b", UrlError::Character),
            ("http://h/a\r\nX: y", UrlError::Character),
            ("http://h/ș", UrlError::Character),
            ("http://h/a#b", UrlError::Character),
        ] {
            assert_eq!(bad.parse::<RelayUrl>(), Err(why), "{bad}");
        }
        let long = format!("http://h/{}", "x".repeat(MAX_URL));
        assert_eq!(long.parse::<RelayUrl>(), Err(UrlError::TooLong));
    }

    #[test]
    fn redirects() {
        let from = url("https://h:8443/a/b?t=1");
        for (to, expected) in [
            ("http://other/x", "http://other/x"),
            ("HTTPS://other:1/x#top", "https://other:1/x"),
            ("//other/x", "https://other/x"),
            ("/x?u=http://y", "https://h:8443/x?u=http://y"),
            ("x", "https://h:8443/a/x"),
            ("?t=2", "https://h:8443/a/b?t=2"),
            ("", "https://h:8443/a/b"),
        ] {
            assert_eq!(from.join(to), Ok(url(expected)), "{to}");
        }
        assert_eq!(from.join("ftp://x/"), Err(UrlError::Scheme));
        assert_eq!(from.join("javascript:x"), Err(UrlError::Scheme));
        assert_eq!(from.join("http://u:p@x/"), Err(UrlError::Login));
        assert_eq!(from.join("/a b"), Err(UrlError::Character));
    }

    #[test]
    fn defaults_and_what_is_printed() {
        let c = parse("url = \"http://h/live?token=hunter2\"").unwrap();
        let r = c.mounts[0].relay.as_ref().unwrap();
        assert!(!r.on_demand);
        assert_eq!(r.reconnect_grace, Duration::from_secs(10));
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        let shown = c.to_printable_toml().unwrap();
        assert!(
            !shown.contains("hunter2") && shown.contains("http://h/live?hidden"),
            "{shown}"
        );
        assert!(Config::parse(&shown).is_ok());
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn refused_settings_never_quote_a_secret() {
        let ok = "url = \"http://h/x\"\n";
        for (text, says) in [
            (
                "url = \"http://me:hunter2@h/x\"".to_owned(),
                "username and password_env",
            ),
            (
                "url = \"http://h/x y?t=hunter2\"".to_owned(),
                "percent-encoded",
            ),
            (
                "url = \"http://h/live.m3u?t=hunter2\"".to_owned(),
                "playlist",
            ),
            (format!("{ok}username = \"u\""), "go together"),
            (format!("{ok}password_env = \"PW\""), "go together"),
            (
                format!("{ok}username = \"a:b\"\npassword_env = \"PW\""),
                "username",
            ),
            (
                format!("{ok}username = \"u\"\npassword_env = \"hunter2!\""),
                "not an environment",
            ),
            (format!("{ok}reconnect_grace = \"6m\""), "at most"),
            (format!("{ok}password = \"x\""), "unknown field"),
            ("on_demand = true".to_owned(), "url"),
        ] {
            let e = err(&text);
            assert!(e.contains(says), "{text}: {e}");
            assert!(!e.contains("hunter2"), "{e}");
        }
        let e = Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/a\"\nfallback = \"/r\"\n\
             [[mount]]\npath = \"/r\"\nrelay = { url = \"http://h/x\", on_demand = true }\n",
        );
        assert!(e.unwrap_err().to_string().contains("on_demand"));
    }

    #[test]
    fn passwords_come_from_the_environment_as_they_are() {
        let c = parse("url = \"http://h/x\"\nusername = \"u\"\npassword_env = \"PW\"").unwrap();
        let relay_warnings = |env: &dyn Fn(&str) -> Option<String>| {
            let mut w = c.warnings(env);
            w.retain(|w| !matches!(w, Warning::RoleUnserved { .. }));
            w
        };
        let in_clear = Warning::RelayPasswordInClear { mount: "/r".into() };
        let unset = Warning::RelayPasswordUnset {
            mount: "/r".into(),
            var: "PW".into(),
        };
        assert_eq!(relay_warnings(&|_| None), [unset, in_clear.clone()]);
        // How strong it is is the other server's business.
        assert_eq!(relay_warnings(&|_| Some("short".into())), [in_clear]);
        assert!(c.secrets_file(|_| Some("short".into())).is_ok());
        let e = c
            .secrets_file(|_| Some("$argon2id$x".into()))
            .unwrap_err()
            .to_string();
        assert!(e.contains("PW is a hash"), "{e}");
        let e = c.check_sent_secrets(&|_| None, &|v| v == "PW").unwrap_err();
        assert!(e.to_string().contains("secrets_file"), "{e}");
    }

    #[test]
    fn a_reload_reports_relays_without_their_query() {
        let none =
            Config::parse("[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/r\"\n")
                .unwrap();
        let a = parse("url = \"http://h/x?t=hunter2\"").unwrap();
        let b = parse("url = \"http://h/x?t=hunter3\"").unwrap();
        let c = parse("url = \"http://h/x?t=hunter3\"\nreconnect_grace = \"3s\"").unwrap();
        for (old, new, says) in [
            (&none, &a, "added: http://h/x?…"),
            (&a, &b, "the relay reconnects"),
            (&b, &c, "the relay reconnects"),
            (&c, &none, "removed"),
        ] {
            let p = plan(old, new).unwrap();
            assert_eq!(p.changes.len(), 1, "{:?}", p.changes);
            assert_eq!(p.changes[0].what, "mount /r: relay");
            assert!(p.changes[0].detail.contains(says), "{:?}", p.changes);
            assert!(!format!("{:?}", p.changes).contains("hunter"));
        }
        assert!(plan(&a, &a).unwrap().changes.is_empty());
    }
}
