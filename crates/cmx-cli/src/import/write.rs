//! The text of the new config, and trying parts of it with the server's own parser.

use std::fmt::Write as _;

use cmx_core::config::{Config, ConfigError};
use toml::Value;

use super::map::Relay;

/// Settings of one table, in order.
pub(super) type Settings = Vec<(&'static str, Value)>;

pub(super) fn table(head: &str, values: &Settings) -> String {
    let mut out = format!("{head}\n");
    for (key, value) in values {
        let _ = writeln!(out, "{key} = {value}");
    }
    out
}

/// Why the server would refuse `config`.
pub(super) fn problem(config: &str) -> Option<String> {
    match Config::parse(config) {
        Ok(_) => None,
        Err(ConfigError::Invalid(why)) => Some(why),
        Err(ConfigError::Parse(e)) => Some(e.to_string()),
        Err(e) => Some(e.to_string()),
    }
}

const LISTEN: &str = "[[listen]]\naddress = \"127.0.0.1:1\"\n";

/// Why the server would refuse `tables` in a config that is fine otherwise.
pub(super) fn table_problem(tables: &str) -> Option<String> {
    problem(&format!("{tables}{LISTEN}"))
}

/// Why the server would refuse a mount with this path and these settings.
pub(super) fn mount_problem(path: &str, values: &Settings) -> Option<String> {
    let mut all = vec![("path", Value::from(path))];
    all.extend(values.iter().cloned());
    let why = table_problem(&table("[[mount]]", &all))?;
    let own = format!("{path}: ");
    Some(why.strip_prefix(&own).map_or(why.clone(), str::to_owned))
}

/// Why the server would refuse a mount with this `[mount.callback]`.
pub(super) fn callback_problem(callback: &Settings) -> Option<String> {
    let private: Settings = vec![
        ("path", "/a".into()),
        ("access", "private".into()),
        ("auth", vec!["callback"].into()),
        ("require_tls", false.into()),
    ];
    let mount = table("[[mount]]", &private);
    let why = table_problem(&format!("{mount}{}", table("[mount.callback]", callback)))?;
    Some(why.trim_start_matches("/a: ").to_owned())
}

/// The `[mount.relay]` table.
pub(super) fn relay(relay: &Relay) -> String {
    let mut values: Settings = vec![("url", relay.url.as_str().into())];
    if let Some((user, variable)) = &relay.login {
        values.push(("username", user.as_str().into()));
        values.push(("password_env", variable.as_str().into()));
    }
    if relay.on_demand {
        values.push(("on_demand", true.into()));
    }
    table("[mount.relay]", &values)
}

/// Why the server would refuse this relay on the mount `path`.
pub(super) fn relay_problem(path: &str, one: &Relay) -> Option<String> {
    let mount = table("[[mount]]", &vec![("path", path.into())]);
    let why = table_problem(&format!("{mount}{}", relay(one)))?;
    let own = format!("{path}: ");
    Some(why.strip_prefix(&own).map_or(why.clone(), str::to_owned))
}

/// A line for systemd's `EnvironmentFile`, which a shell reads the same way.
pub(super) fn environment_line(name: &str, value: &str) -> String {
    if !value.contains('\'') {
        return format!("{name}='{value}'\n");
    }
    let mut quoted = String::new();
    for c in value.chars() {
        if matches!(c, '"' | '\\' | '$' | '`') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    format!("{name}=\"{quoted}\"\n")
}
