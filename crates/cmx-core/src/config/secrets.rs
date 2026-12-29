//! `server.secrets_file`: the hashes of the passwords the config names,
//! in a TOML file of its own that is read again on reload.
//!
//! ```toml
//! CMX_SOURCE_LIVE = '$argon2id$v=19$m=19456,t=2,p=1$…'
//! ```
//!
//! No message quotes a value.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::{Config, ConfigError, is_env_name, shown_var};
use crate::password::{Hashed, PREFIX};

/// Far above any real file.
const MAX_FILE: u64 = 1024 * 1024;

/// The secrets file's contents: name → hash. Not printed by `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretsFile(BTreeMap<String, String>);

impl std::fmt::Debug for SecretsFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretsFile({} secrets)", self.0.len())
    }
}

impl SecretsFile {
    /// Reads and checks `path`. Everything in it must be a usable hash, used or not.
    fn read(path: &Path) -> Result<Self, String> {
        let io = |e: std::io::Error| e.to_string();
        // Asked first: opening a named pipe would wait for its other end.
        if !std::fs::metadata(path).map_err(io)?.is_file() {
            return Err("not a file".to_owned());
        }
        let file = std::fs::File::open(path).map_err(io)?;
        let mode = file.metadata().map_err(io)?.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            return Err(format!(
                "every user of this machine can use it (mode {mode:04o}): run chmod o= on it"
            ));
        }
        let mut text = String::new();
        file.take(MAX_FILE + 1)
            .read_to_string(&mut text)
            .map_err(io)?;
        if text.len() as u64 > MAX_FILE {
            return Err("too large".to_owned());
        }
        Self::parse(&text)
    }

    /// Checks the file's text. The error says what is wrong without quoting a value.
    pub fn parse(text: &str) -> Result<Self, String> {
        let table: toml::Table = toml::from_str(text).map_err(|e| {
            // Only the line: the parser's message can quote it.
            let at = e.span().map_or(0, |s| s.start).min(text.len());
            let before = text.as_bytes().get(..at).unwrap_or_default();
            let line = before.iter().filter(|b| **b == b'\n').count() + 1;
            format!("line {line}: expected NAME = 'hash', each name once")
        })?;
        let mut out = BTreeMap::new();
        for (name, value) in table {
            if !is_env_name(&name) {
                return Err(format!(
                    "{:?} is not a name (letters, digits and _, not starting with a digit)",
                    shown_var(&name)
                ));
            }
            let shown = shown_var(&name);
            let toml::Value::String(hash) = value else {
                return Err(format!("{shown}: expected a hash in quotes"));
            };
            Hashed::parse(&hash).map_err(|e| format!("{shown}: {e}"))?;
            out.insert(name, hash);
        }
        Ok(Self(out))
    }

    /// The hash stored under `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// Names whose hash differs between `self` and `new`, or is in only one of them.
    pub fn changed<'a>(&'a self, new: &'a Self) -> Vec<&'a str> {
        let names: std::collections::BTreeSet<&String> =
            self.0.keys().chain(new.0.keys()).collect();
        names
            .into_iter()
            .filter(|n| self.0.get(*n) != new.0.get(*n))
            .map(String::as_str)
            .collect()
    }
}

impl Config {
    /// Reads `server.secrets_file` (empty without one) and checks every secret the config names,
    /// wherever it is: set in one place only, and a hash that can be used if it is one.
    pub fn secrets_file(
        &self,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<SecretsFile, ConfigError> {
        let invalid = |m: String| ConfigError::Invalid(m);
        let file = match &self.server.secrets_file {
            Some(path) => SecretsFile::read(path)
                .map_err(|e| invalid(format!("server.secrets_file {}: {e}", path.display())))?,
            None => SecretsFile::default(),
        };
        for (purpose, var) in self.secret_env_vars() {
            let Some(value) = env(var).filter(|v| !v.is_empty()) else {
                continue;
            };
            let shown = shown_var(var);
            if file.get(var).is_some() {
                return Err(invalid(format!(
                    "{purpose}: {shown} is set both in server.secrets_file and in the environment; remove one"
                )));
            }
            if value.starts_with(PREFIX) {
                Hashed::parse(&value).map_err(|e| invalid(format!("{purpose} ({shown}): {e}")))?;
            }
        }
        self.check_relay_passwords(&env, &|name| file.get(name).is_some())?;
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHRzb21lc2FsdA$iWh06vD8Fy27wf9npn6FXWiCX4K6pW6Ue1Bnzz07Z8A";

    #[test]
    fn holds_hashes_by_name_and_never_shows_a_value() {
        let f = SecretsFile::parse(&format!("# notes\nA_1 = '{HASH}'\n")).unwrap();
        assert_eq!(f.get("A_1"), Some(HASH));
        assert_eq!(f.get("B"), None);
        assert_eq!(format!("{f:?}"), "SecretsFile(1 secrets)");
        assert_eq!(SecretsFile::parse("").unwrap(), SecretsFile::default());

        for (text, says) in [
            ("A = 'SuperSecretPw123'", "A: not an Argon2id hash"),
            ("A = SuperSecretPw123", "line 1"),
            ("\nA = 'SuperSecretPw123", "line 2"),
            ("SuperSecretPw123", "line 1"),
            ("A = 5", "A: expected a hash"),
            ("A = ['SuperSecretPw123']", "A: expected a hash"),
            ("'SuperSecretPw123!' = 'x'", "is not a name"),
            ("SuperSecretPw123 = 'x'", "Sup…: not an Argon2id hash"),
            ("[a]\nb = 'SuperSecretPw123'", "Sup"),
        ] {
            let e = SecretsFile::parse(text).unwrap_err();
            assert!(!e.contains("SuperSecretPw123"), "{e}");
            if says != "Sup" {
                assert!(e.contains(says), "{text}: {e}");
            }
        }
        let twice = format!("A = '{HASH}'\nA = '{HASH}'\n");
        assert!(SecretsFile::parse(&twice).unwrap_err().contains("line 2"));
    }

    #[test]
    fn says_what_changed() {
        let of = |t: &str| SecretsFile::parse(&t.replace('#', &format!("'{HASH}'"))).unwrap();
        let other = HASH.replace("t=1", "t=2");
        let old = of("A = #\nB = #\nC = #\n");
        let new = of(&format!("A = #\nB = '{other}'\nD = #\n"));
        assert_eq!(old.changed(&new), ["B", "C", "D"]);
        assert!(old.changed(&old).is_empty());
    }

    #[test]
    fn a_file_others_can_read_or_a_name_set_twice_is_refused() {
        let path = std::env::temp_dir().join(format!("cmx-secrets-{}", std::process::id()));
        std::fs::write(&path, format!("PW = '{HASH}'\n")).unwrap();
        let mode = |m| std::fs::set_permissions(&path, PermissionsExt::from_mode(m)).unwrap();
        let cfg = Config::parse(&format!(
            "[server]\nsecrets_file = {path:?}\n[[listen]]\naddress = \"127.0.0.1:0\"\n\
             [[mount]]\npath = \"/a\"\nsource_password_env = \"PW\"\n"
        ))
        .unwrap();
        for m in [0o644, 0o604, 0o602] {
            mode(m);
            let e = cfg.secrets_file(|_| None).unwrap_err().to_string();
            assert!(e.contains("every user"), "{m:o}: {e}");
        }
        for m in [0o600, 0o640] {
            mode(m);
            assert_eq!(cfg.secrets_file(|_| None).unwrap().get("PW"), Some(HASH));
        }
        let e = cfg
            .secrets_file(|_| Some("SuperSecretPw123".into()))
            .unwrap_err()
            .to_string();
        assert!(e.contains("PW is set both"), "{e}");
        assert!(!e.contains("SuperSecretPw123"), "{e}");
        // Set but empty is the same as not set.
        assert!(cfg.secrets_file(|_| Some(String::new())).is_ok());

        std::fs::remove_file(&path).unwrap();
        let e = cfg.secrets_file(|_| None).unwrap_err().to_string();
        assert!(
            e.contains("secrets_file") && e.contains("No such file"),
            "{e}"
        );
    }

    #[test]
    fn a_variable_may_hold_a_hash_too_and_a_damaged_one_is_refused() {
        let cfg = Config::parse(
            "[server]\nadmin_password_env = \"PW\"\n[[listen]]\naddress = \"127.0.0.1:0\"\n",
        )
        .unwrap();
        assert!(cfg.secrets_file(|_| Some(HASH.into())).is_ok());
        assert!(
            cfg.secrets_file(|_| Some("a plain password".into()))
                .is_ok()
        );
        // Not taken for a password that happens to look like a hash.
        let cut = HASH.get(..60).map(str::to_owned);
        let e = cfg.secrets_file(|_| cut.clone()).unwrap_err().to_string();
        assert!(e.contains("admin password (PW)"), "{e}");
    }
}
