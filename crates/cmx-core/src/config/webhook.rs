//! `[[webhook]]`: what happens on the mounts is sent to a station's website (spec "Receiving metadata").

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::listener_tokens::MountPattern;
use super::{Config, RelayUrl, Warning, is_env_name};

/// Most `[[webhook]]` blocks.
pub const MAX_WEBHOOKS: usize = 20;
/// Most mounts that one may name.
const MAX_MOUNTS: usize = 100;
/// The shortest secret, in bytes.
pub const MIN_SECRET: usize = 32;
/// Longest name.
const MAX_NAME: usize = 64;

/// What a webhook can be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEvent {
    /// The title changed, or ended with its source.
    Metadata,
    /// The mount began to send sound of its own.
    OnAir,
    /// It stopped.
    OffAir,
    /// Somebody began to listen.
    SessionStarted,
    /// They left.
    SessionEnded,
}

/// `[[webhook]]`: an address that is told what happens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Names it in requests, logs and metrics.
    pub name: String,
    /// `http://` only on this machine or in a private network.
    pub url: RelayUrl,
    /// Environment variable with the secret that signs every request.
    pub secret_env: String,
    /// What it is told.
    pub events: Vec<WebhookEvent>,
    /// About which mounts.
    pub mounts: Vec<MountPattern>,
}

impl WebhookConfig {
    fn problem(&self) -> Option<String> {
        if !is_env_name(&self.secret_env) {
            // Not echoed: it may be the secret itself.
            return Some("secret_env is the name of an environment variable (letters, digits and _, not starting with a digit)".into());
        }
        if self.events.is_empty() {
            return Some("events is empty: it would be told nothing".into());
        }
        if !(1..=MAX_MOUNTS).contains(&self.mounts.len()) {
            return Some(format!("needs 1 to {MAX_MOUNTS} mounts"));
        }
        // A name is looked at when it is connected to.
        let host = self.url.host().parse::<IpAddr>();
        (!self.url.is_https() && host.is_ok_and(super::net::is_public)).then(|| {
            "url must be https:// (http:// only on this machine or in a private network)".into()
        })
    }
}

/// Whether it can be the name of a webhook, which is part of addresses and metrics.
fn is_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

impl Config {
    pub(super) fn webhook_problem(&self) -> Option<String> {
        if self.webhooks.len() > MAX_WEBHOOKS {
            return Some(format!(
                "there can be {MAX_WEBHOOKS} [[webhook]] blocks, not {}",
                self.webhooks.len()
            ));
        }
        for (i, w) in self.webhooks.iter().enumerate() {
            if !is_name(&w.name) {
                return Some(format!(
                    "[[webhook]] number {}: a name has 1 to {MAX_NAME} letters, digits, '_' and '-'",
                    i + 1
                ));
            }
            let problem = if self.webhooks.iter().take(i).any(|o| o.name == w.name) {
                Some("is there twice".to_owned())
            } else {
                w.problem()
            };
            if let Some(problem) = problem {
                return Some(format!("[[webhook]] {}: {problem}", w.name));
            }
        }
        None
    }

    /// The webhooks, and the variable with the secret of each.
    pub(super) fn webhook_secrets(&self) -> impl Iterator<Item = (&str, &str)> {
        self.webhooks
            .iter()
            .map(|w| (w.name.as_str(), w.secret_env.as_str()))
    }

    /// A secret that could be guessed: anybody could send the website what they like.
    pub(super) fn short_webhook_secret(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Option<String> {
        let (name, _) = self.webhook_secrets().find(|(_, var)| {
            let secret = env(var).unwrap_or_default();
            !secret.is_empty() && secret.len() < MIN_SECRET
        })?;
        Some(format!(
            "[[webhook]] {name}: its secret needs at least {MIN_SECRET} characters (openssl rand -hex 32 makes one)"
        ))
    }

    pub(super) fn webhook_warnings(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        out: &mut Vec<Warning>,
    ) {
        for (name, var) in self.webhook_secrets() {
            if env(var).is_none_or(|v| v.is_empty()) {
                out.push(Warning::WebhookSecretUnset {
                    webhook: name.to_owned(),
                    var: var.to_owned(),
                });
            }
        }
        for w in &self.webhooks {
            let known = |p: &MountPattern| self.mounts.iter().any(|m| p.contains(&m.path));
            for p in w.mounts.iter().filter(|p| !known(p)) {
                out.push(Warning::WebhookWithoutMount {
                    webhook: w.name.clone(),
                    mounts: p.to_string(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Warning};

    const GOOD: &str = "name = \"website\"\nurl = \"https://www.example.com/hook?key=hunter2\"\nsecret_env = \"HOOK\"\nevents = [\"metadata\", \"on_air\", \"off_air\"]\nmounts = [\"/premium/*\", \"/live\"]\n";

    fn parse(hooks: &[&str]) -> Result<Config, String> {
        let hooks: String = hooks.iter().map(|h| format!("[[webhook]]\n{h}")).collect();
        Config::parse(&format!(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\n{hooks}"
        ))
        .map_err(|e| {
            let why = std::error::Error::source(&e).map(ToString::to_string);
            format!("{e}: {}", why.unwrap_or_default())
        })
    }

    #[test]
    fn what_can_not_be_used_is_refused() {
        assert_eq!(parse(&[GOOD]).unwrap().webhooks.len(), 1);
        let printed = parse(&[GOOD]).unwrap().to_printable_toml().unwrap();
        assert!(
            printed.contains("/hook?hidden") && !printed.contains("hunter2"),
            "{printed}"
        );
        for (was, is, says) in [
            ("\"website\"", "\"\"", "number 1"),
            ("\"website\"", "\"a/b\"", "number 1"),
            ("\"HOOK\"", "\"hunter-2\"", "environment variable"),
            (
                "\"metadata\", \"on_air\", \"off_air\"",
                "",
                "events is empty",
            ),
            ("\"on_air\"", "\"everything\"", "everything"),
            ("\"/premium/*\", \"/live\"", "", "1 to 100 mounts"),
            ("\"/live\"", "\"live\"", "live"),
            ("https://www.example.com", "http://8.8.8.8", "https://"),
            ("https://www", "https://u:hunter2@www", "secret_env"),
            ("mounts", "mount", "mount"),
        ] {
            let e = parse(&[&GOOD.replacen(was, is, 1)]).unwrap_err();
            assert!(e.contains(says), "{is}: {e}");
            assert!(!e.contains("hunter"), "{e}");
        }
        for fine in [
            "http://127.0.0.1:9",
            "http://10.1.2.3",
            "http://website.lan",
        ] {
            assert!(parse(&[&GOOD.replace("https://www.example.com", fine)]).is_ok());
        }
        assert!(parse(&[GOOD, GOOD]).unwrap_err().contains("twice"));
        let many: Vec<_> = (0..21)
            .map(|i| GOOD.replace("website", &format!("w{i}")))
            .collect();
        let many: Vec<_> = many.iter().map(String::as_str).collect();
        assert!(parse(&many).unwrap_err().contains("20"));
        assert!(parse(&many[..20]).is_ok());
    }

    #[test]
    fn the_secret_is_long_and_there() {
        let c = parse(&[GOOD]).unwrap();
        let with = |secret: &str| {
            let secret = secret.to_owned();
            c.secrets_file(move |_| Some(secret.clone())).map(|_| ())
        };
        let e = with("hunter2").unwrap_err().to_string();
        assert!(e.contains("32") && !e.contains("hunter2"), "{e}");
        let hash = format!("$argon2id$v=19${}", "x".repeat(40));
        assert!(with(&hash).is_err());
        let long = "0123456789abcdef0123456789abcdef";
        assert!(with(long).is_ok() && with("").is_ok());

        let pattern = Warning::WebhookWithoutMount {
            webhook: "website".into(),
            mounts: "/premium/*".into(),
        };
        let unset = Warning::WebhookSecretUnset {
            webhook: "website".into(),
            var: "HOOK".into(),
        };
        let warnings = c.warnings(|_| None);
        assert!(
            warnings.contains(&unset) && warnings.contains(&pattern),
            "{warnings:?}"
        );
        assert!(!c.warnings(|_| Some(long.into())).contains(&unset));
    }
}
