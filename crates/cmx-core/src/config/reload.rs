//! Config reload (spec "Operations": `SIGHUP` applies changes without dropping listeners; a
//! change that would drop a mount is reported before it applies).
//!
//! [`plan`] compares the running config with a new one, key by key (on their resolved TOML
//! form), and returns the config to apply plus a report. Everything applies live except `server.workers`, `server.state_dir` and
//! `server.control_socket` (they need a restart); a removed
//! mount is flagged, since it closes that mount's source and listeners.

use std::collections::BTreeMap;

use toml::Value;

use super::{Config, ConfigError};

/// One changed setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// What changed, e.g. `limits.max_listeners`, `mount /live: icy_name`, `listen 0.0.0.0:9000`.
    pub what: String,
    /// `old → new` in TOML syntax (`-` for absent).
    pub detail: String,
    /// Applied (`false`: it couldn't be, e.g. a new listener whose address is taken).
    pub applied: bool,
    /// Drops connections (a removed mount closes its source, listeners and SSE clients).
    pub drops: bool,
}

/// What a reload will do.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// The config to switch to.
    pub config: Config,
    /// Every changed setting, in report order.
    pub changes: Vec<Change>,
}

fn show(v: Option<&Value>) -> String {
    match v {
        None => "-".to_owned(),
        Some(Value::String(s)) => format!("{s:?}"),
        Some(other) => other.to_string(),
    }
}

/// Every leaf that differs between two tables, as `(dotted.path, old, new)`.
fn diff_values(
    prefix: &str,
    old: Option<&Value>,
    new: Option<&Value>,
    out: &mut Vec<(String, String, String)>,
) {
    match (old, new) {
        (Some(Value::Table(a)), Some(Value::Table(b))) => {
            let keys: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for k in keys {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                diff_values(&path, a.get(k), b.get(k), out);
            }
        }
        (a, b) if a != b => {
            let show = |v| {
                let text = show(v);
                // A password put there by mistake is not shown.
                match text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
                    Some(var) if prefix.ends_with("_password_env") => {
                        format!("\"{}\"", super::shown_var(var))
                    }
                    _ => text,
                }
            };
            out.push((prefix.to_owned(), show(a), show(b)));
        }
        _ => {}
    }
}

/// The resolved TOML table of `cfg`.
fn table(cfg: &Config) -> Result<toml::Table, ConfigError> {
    let text = cfg
        .to_effective_toml()
        .map_err(|e| ConfigError::Invalid(format!("cannot serialise the config: {e}")))?;
    super::from_toml(&text)
}

/// Users of a mount that stays private: added, removed, or with another secret.
fn listener_changes(old: &super::MountConfig, new: &super::MountConfig) -> Vec<Change> {
    if !old.is_private() || !new.is_private() {
        return Vec::new();
    }
    let (a, b): (BTreeMap<_, _>, BTreeMap<_, _>) = (old.users().collect(), new.users().collect());
    let names: std::collections::BTreeSet<&str> = a.keys().chain(b.keys()).copied().collect();
    let change = |name: &str| {
        let (detail, drops) = match (a.get(name), b.get(name)) {
            (x, y) if x == y => return None,
            (None, _) => ("added", false),
            (_, None) => ("removed: disconnected", true),
            _ => ("has another secret: disconnected", true),
        };
        Some(Change {
            what: format!("mount {}: listener {name:?}", new.path),
            detail: detail.to_owned(),
            applied: true,
            drops,
        })
    };
    names.into_iter().filter_map(change).collect()
}

/// Plans switching from `old` to `new` (both valid).
pub fn plan(old: &Config, new: &Config) -> Result<Plan, ConfigError> {
    let (a, b) = (table(old)?, table(new)?);
    let mut changes = Vec::new();

    for section in ["server", "limits", "api", "audit"] {
        let mut d = Vec::new();
        diff_values(section, a.get(section), b.get(section), &mut d);
        for (what, o, n) in d {
            // Threads are started, and these files opened, once.
            let restart = matches!(
                what.as_str(),
                "server.workers" | "server.state_dir" | "server.control_socket"
            );
            changes.push(Change {
                detail: if restart {
                    format!("{o} → {n} (needs a restart)")
                } else {
                    format!("{o} → {n}")
                },
                what,
                applied: !restart,
                drops: false,
            });
        }
    }

    let mut d = Vec::new();
    diff_values("tls", a.get("tls"), b.get("tls"), &mut d);
    for (what, o, n) in d {
        changes.push(Change {
            what,
            detail: format!("{o} → {n} (new connections)"),
            applied: true,
            drops: false,
        });
    }

    // Listeners by address: added, removed, or changed in place.
    let by_address = |c: &Config| -> BTreeMap<String, Value> {
        c.listen
            .iter()
            .filter_map(|l| Some((l.address.to_string(), Value::try_from(l).ok()?)))
            .collect()
    };
    let (la, lb) = (by_address(old), by_address(new));
    for addr in la
        .keys()
        .chain(lb.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        match (la.get(addr), lb.get(addr)) {
            (Some(_), None) => changes.push(Change {
                what: format!("listen {addr}"),
                detail: "removed: stops accepting; open connections play on".into(),
                applied: true,
                drops: false,
            }),
            (None, Some(_)) => changes.push(Change {
                what: format!("listen {addr}"),
                detail: "added".into(),
                applied: true,
                drops: false,
            }),
            (x, y) => {
                let mut d = Vec::new();
                diff_values("", x, y, &mut d);
                for (key, o, n) in d {
                    changes.push(Change {
                        what: format!("listen {addr}: {key}"),
                        detail: format!("{o} → {n} (new connections)"),
                        applied: true,
                        drops: false,
                    });
                }
            }
        }
    }

    // Mounts by path.
    for m in &old.mounts {
        let Some(n) = new.mounts.iter().find(|n| n.path == m.path) else {
            changes.push(Change {
                what: format!("mount {}", m.path),
                detail: "removed: its source, listeners and metadata clients are disconnected"
                    .into(),
                applied: true,
                drops: true,
            });
            continue;
        };
        // Apart from the rest: its URL is not shown as it is, nor are the names of secrets, which
        // may be passwords by mistake.
        let without_relay = |m: &super::MountConfig| {
            let mut m = m.clone();
            m.relay = None;
            m.auth.clear();
            m.basic = None;
            Value::try_from(m).ok()
        };
        if m.relay != n.relay {
            let detail = match (&m.relay, &n.relay) {
                (None, Some(r)) => format!("added: {}", r.url),
                (Some(r), None) => format!("removed: {}", r.url),
                (o, n) => {
                    let url = |r: &Option<super::RelayConfig>| {
                        r.as_ref().map(|r| r.url.to_string()).unwrap_or_default()
                    };
                    format!("{} → {} (the relay reconnects)", url(o), url(n))
                }
            };
            changes.push(Change {
                what: format!("mount {}: relay", m.path),
                detail,
                applied: true,
                drops: false,
            });
        }
        changes.extend(listener_changes(m, n));
        let (mv, nv) = (without_relay(m), without_relay(n));
        let mut d = Vec::new();
        diff_values("", mv.as_ref(), nv.as_ref(), &mut d);
        for (key, o, nn) in d {
            let detail = match key.as_str() {
                "fallback" => format!("{o} → {nn} (listeners re-check where they play)"),
                "buffer" => format!("{o} → {nn} (a smaller buffer drops the oldest audio)"),
                k if k.ends_with("_password_env") => format!(
                    "{o} → {nn} (read now; an environment variable's new value needs a restart, server.secrets_file is read on every reload)"
                ),
                "access" if n.is_private() => {
                    format!("{o} → {nn} (its listeners are disconnected and have to log in)")
                }
                _ => format!("{o} → {nn} (new connections and source sessions)"),
            };
            let drops = key == "access" && n.is_private();
            changes.push(Change {
                what: format!("mount {}: {key}", m.path),
                detail,
                applied: true,
                drops,
            });
        }
    }
    for n in &new.mounts {
        if !old.mounts.iter().any(|m| m.path == n.path) {
            changes.push(Change {
                what: format!("mount {}", n.path),
                detail: "added".into(),
                applied: true,
                drops: false,
            });
        }
    }
    let mut config = new.clone();
    // The running value stays, so the next reload reports the change again.
    config.server.workers = old.server.workers;
    Ok(Plan { config, changes })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[server]
name = "A"
[limits]
max_listeners = 100
[[listen]]
address = "0.0.0.0:8080"
[[listen]]
address = "0.0.0.0:8000"
roles = ["sources"]
[[mount]]
path = "/live"
icy_name = "Live"
[[mount]]
path = "/auto"
"#;

    fn cfg(text: &str) -> Config {
        Config::parse(text).unwrap()
    }

    fn whats(p: &Plan) -> Vec<(String, bool)> {
        p.changes
            .iter()
            .map(|c| (c.what.clone(), c.applied))
            .collect()
    }

    #[test]
    fn workers_need_a_restart() {
        let new = BASE.replace("name = \"A\"", "name = \"A\"\nworkers = 2");
        let p = plan(&cfg(BASE), &cfg(&new)).unwrap();
        assert_eq!(whats(&p), [("server.workers".to_owned(), false)]);
        assert_eq!(p.changes[0].detail, "- → 2 (needs a restart)");
        assert_eq!(p.config.server.workers, None);
        // Asked again on the next reload: still not applied.
        let again = plan(&p.config, &cfg(&new)).unwrap();
        assert_eq!(whats(&again), [("server.workers".to_owned(), false)]);
    }

    #[test]
    fn nothing_changed() {
        let p = plan(&cfg(BASE), &cfg(BASE)).unwrap();
        assert!(p.changes.is_empty());
        assert_eq!(p.config, cfg(BASE));
    }

    #[test]
    fn live_changes_are_applied() {
        let new = BASE
            .replace("name = \"A\"", "name = \"B\"")
            .replace("max_listeners = 100", "max_listeners = 50")
            .replace(
                "icy_name = \"Live\"",
                "icy_name = \"Live!\"\ncors_origins = []",
            )
            .replace(
                "address = \"0.0.0.0:8000\"\nroles = [\"sources\"]",
                "address = \"0.0.0.0:9000\"\nroles = [\"sources\"]",
            )
            .replace(
                "address = \"0.0.0.0:8080\"",
                "address = \"0.0.0.0:8080\"\nallow_cidrs = [\"10.0.0.0/8\"]",
            );
        let p = plan(&cfg(BASE), &cfg(&new)).unwrap();
        let w = whats(&p);
        for expected in [
            "server.name",
            "limits.max_listeners",
            "listen 0.0.0.0:8000",
            "listen 0.0.0.0:9000",
            "listen 0.0.0.0:8080: allow_cidrs",
            "mount /live: icy_name",
            "mount /live: cors_origins",
        ] {
            assert!(
                w.contains(&(expected.to_owned(), true)),
                "{expected}: {w:?}"
            );
        }
        assert_eq!(p.config, cfg(&new), "everything applies");
        let name = p.changes.iter().find(|c| c.what == "server.name").unwrap();
        assert_eq!(name.detail, "\"A\" → \"B\"");
    }

    #[test]
    fn who_loses_a_private_mount_is_told() {
        let private = |users: &str| {
            let on = format!(
                "icy_name = \"Live\"\naccess = \"private\"\nauth = [\"basic\"]\n[mount.basic.users]\n{users}"
            );
            cfg(&BASE.replace("icy_name = \"Live\"", &on))
        };
        let seen = |old: &Config, new: &Config| -> Vec<(String, bool)> {
            let p = plan(old, new).unwrap();
            assert!(!format!("{:?}", p.changes).contains("SuperSecretPw1"));
            p.changes.into_iter().map(|c| (c.what, c.drops)).collect()
        };
        let old = private("ana = \"A\"\nbo = \"B\"\ncy = \"C\"");
        let new = private("ana = \"A\"\nbo = \"SuperSecretPw1\"\ndi = \"D\"");
        let listener = |n: &str, drops| (format!("mount /live: listener {n:?}"), drops);
        assert_eq!(
            seen(&old, &new),
            [
                listener("bo", true),
                listener("cy", true),
                listener("di", false)
            ]
        );
        let access = |drops| ("mount /live: access".to_owned(), drops);
        assert!(seen(&cfg(BASE), &new).contains(&access(true)));
        assert!(seen(&new, &cfg(BASE)).contains(&access(false)));
    }

    #[test]
    fn mounts_come_and_go() {
        let new = BASE
            .replace(
                "path = \"/auto\"\n",
                "path = \"/auto\"\nbuffer = \"20s\"\n[[mount]]\npath = \"/new\"\n",
            )
            .replace(
                "icy_name = \"Live\"",
                "icy_name = \"Live\"\nfallback = \"/auto\"",
            );
        let p = plan(&cfg(BASE), &cfg(&new)).unwrap();
        let w = whats(&p);
        for what in ["mount /new", "mount /live: fallback", "mount /auto: buffer"] {
            assert!(w.contains(&(what.to_owned(), true)), "{what}: {w:?}");
        }
        assert!(p.changes.iter().all(|c| !c.drops));
        assert_eq!(p.config, cfg(&new));

        // A removed mount is flagged: it drops connections.
        let new = BASE.replace("[[mount]]\npath = \"/auto\"\n", "");
        let p = plan(&cfg(BASE), &cfg(&new)).unwrap();
        assert_eq!(whats(&p), [("mount /auto".to_owned(), true)]);
        assert!(p.changes[0].drops);
        assert_eq!(p.config.mounts.len(), 1);
    }
}
