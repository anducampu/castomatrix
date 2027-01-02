//! Config reload (spec "Operations": `SIGHUP` applies changes without dropping listeners; a
//! change that would drop a mount is reported before it applies).
//!
//! [`plan`] compares the running config with a new one, key by key (on their resolved TOML
//! form), and returns the config to apply plus a report. Everything applies live except `server.workers`, `server.state_dir` and
//! `server.control_socket` (they need a restart); a removed
//! mount is flagged, since it closes that mount's source and listeners.

use std::collections::BTreeMap;

use toml::Value;

use super::{AuthMethod, Config, ConfigError};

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

/// Who may sign tokens, and for what. A key that stays keeps its listeners.
fn token_changes(old: &Config, new: &Config) -> Vec<Change> {
    let (a, b) = (&old.listener_tokens, &new.listener_tokens);
    let mut changes = Vec::new();
    let mut changed = |what: String, detail: String, drops| {
        changes.push(Change {
            what,
            detail,
            applied: true,
            drops,
        });
    };
    if let (Some(a), Some(b)) = (a, b) {
        for (name, o, n) in [
            ("audience", &a.audience, &b.audience),
            ("max_ttl", &a.max_ttl.to_string(), &b.max_ttl.to_string()),
        ] {
            if o != n {
                changed(
                    format!("listener_tokens.{name}"),
                    format!("{o:?} → {n:?} (new connections)"),
                    false,
                );
            }
        }
    }
    let keys = |t: &Option<super::ListenerTokensConfig>| -> BTreeMap<String, super::ListenerKey> {
        let keys = t.iter().flat_map(|t| &t.keys);
        keys.map(|k| (k.id.clone(), k.clone())).collect()
    };
    let (a, b) = (keys(a), keys(b));
    let ids: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    for id in ids {
        let (detail, drops) = match (a.get(id), b.get(id)) {
            (None, _) => ("added", false),
            (Some(_), None) => ("removed: its listeners are disconnected", true),
            (Some(o), Some(n)) if o.public_key != n.public_key => {
                ("is another key: its listeners are disconnected", true)
            }
            (Some(o), Some(n)) if o.mounts == n.mounts => continue,
            (Some(o), Some(n)) if n.covers(o) => ("may open more mounts", false),
            _ => (
                "may open other mounts: its listeners elsewhere are disconnected",
                true,
            ),
        };
        changed(
            format!("listener_tokens.key {id}"),
            detail.to_owned(),
            drops,
        );
    }
    changes
}

/// What the tiers open.
fn tier_changes(old: &Config, new: &Config) -> Vec<Change> {
    let by_name = |c: &Config| -> BTreeMap<String, super::TierConfig> {
        c.tiers
            .iter()
            .map(|t| (t.name.clone(), t.clone()))
            .collect()
    };
    let (a, b) = (by_name(old), by_name(new));
    let names: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let change = |name: &String| {
        let (detail, drops) = match (a.get(name), b.get(name)) {
            (None, _) => ("added", false),
            (Some(_), None) => ("removed: those who came with it are disconnected", true),
            (Some(o), Some(n)) if o == n => return None,
            (Some(o), Some(n)) if n.covers(o) => ("opens more mounts", false),
            _ => (
                "opens other mounts: those who came with it are disconnected elsewhere",
                true,
            ),
        };
        Some(Change {
            what: format!("tier {name}"),
            detail: detail.to_owned(),
            applied: true,
            drops,
        })
    };
    names.into_iter().filter_map(change).collect()
}

/// Who is told what happens.
fn webhook_changes(old: &Config, new: &Config) -> Vec<Change> {
    let find = |c: &Config, name: &str| c.webhooks.iter().find(|w| w.name == name).cloned();
    let all = old.webhooks.iter().chain(&new.webhooks);
    let names: std::collections::BTreeSet<&str> = all.map(|w| w.name.as_str()).collect();
    let change = |name: &str| {
        let detail = match (find(old, name), find(new, name)) {
            (None, _) => "added".to_owned(),
            (Some(_), None) => "removed: what waits for it is thrown away".to_owned(),
            (Some(o), Some(n)) if o == n => return None,
            (Some(o), Some(n)) if o.url != n.url => format!("{} → {}", o.url, n.url),
            _ => "changed".to_owned(),
        };
        Some(Change {
            what: format!("webhook {name}"),
            detail,
            applied: true,
            drops: false,
        })
    };
    names.into_iter().filter_map(change).collect()
}

/// Ways to log in to a mount that stays private.
fn auth_change(old: &super::MountConfig, new: &super::MountConfig) -> Option<Change> {
    if old.auth == new.auth || !old.is_private() || !new.is_private() {
        return None;
    }
    let names = |m: &super::MountConfig| {
        let names: Vec<&str> = m.auth.iter().map(|a| a.as_str()).collect();
        names.join(", ")
    };
    // Users with a password are reported one by one.
    let gone: Vec<&str> = [
        (AuthMethod::Token, "a token"),
        (AuthMethod::Key, "a listen key"),
        (AuthMethod::Callback, "the backend's consent"),
    ]
    .into_iter()
    .filter(|(way, _)| old.takes(*way) && !new.takes(*way))
    .map(|(_, with)| with)
    .collect();
    let drops = !gone.is_empty();
    let more = if drops {
        format!(" (those with {} are disconnected)", gone.join(" or "))
    } else {
        String::new()
    };
    Some(Change {
        what: format!("mount {}: auth", new.path),
        detail: format!("{} → {}{more}", names(old), names(new)),
        applied: true,
        drops,
    })
}

/// Another backend, or other settings for the same one. That there is one at all is a change of `auth`.
fn callback_change(old: &super::MountConfig, new: &super::MountConfig) -> Option<Change> {
    let (a, b) = (old.asks()?, new.asks()?);
    if a == b {
        return None;
    }
    let drops = !a.is_same_backend(b);
    Some(Change {
        what: format!("mount {}: callback", new.path),
        detail: if drops {
            format!(
                "{} → {} (another backend, or asked in another way: those whom it let in are disconnected)",
                a.url, b.url
            )
        } else {
            "changed (new connections)".to_owned()
        },
        applied: true,
        drops,
    })
}

/// Whether listen keys may come over plain HTTP.
fn require_tls_change(old: &super::MountConfig, new: &super::MountConfig) -> Option<Change> {
    if old.require_tls == new.require_tls || !old.is_private() || !new.is_private() {
        return None;
    }
    let detail = if new.require_tls {
        "false → true (those who came over plain HTTP are disconnected)"
    } else {
        "true → false (listen keys, and logins for a callback in Icecast's format, are taken over plain HTTP too)"
    };
    Some(Change {
        what: format!("mount {}: require_tls", new.path),
        detail: detail.to_owned(),
        applied: true,
        drops: new.require_tls,
    })
}

/// Plans switching from `old` to `new` (both valid).
pub fn plan(old: &Config, new: &Config) -> Result<Plan, ConfigError> {
    let (a, b) = (table(old)?, table(new)?);
    let mut changes = Vec::new();

    for section in ["server", "limits", "api", "audit", "statistics", "sessions"] {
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

    changes.extend(token_changes(old, new));
    changes.extend(tier_changes(old, new));
    changes.extend(webhook_changes(old, new));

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
            m.require_tls = true;
            m.basic = None;
            m.callback = None;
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
        changes.extend(auth_change(m, n));
        changes.extend(require_tls_change(m, n));
        changes.extend(callback_change(m, n));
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
                "max_streams" | "on_limit" | "user_group" | "enforce_expiry" | "on_denied"
                | "on_too_many" | "preview_every" => {
                    format!("{o} → {nn} (new connections)")
                }
                "preview" if n.preview.is_none() => {
                    format!("{o} → {nn} (listeners without a login are disconnected)")
                }
                "preview" => format!("{o} → {nn} (new connections)"),
                "access" if n.is_private() => {
                    format!("{o} → {nn} (its listeners are disconnected and have to log in)")
                }
                _ => format!("{o} → {nn} (new connections and source sessions)"),
            };
            let ends = key == "access" || key == "preview" && n.preview.is_none();
            let drops = ends && n.is_private();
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

    #[test]
    fn keys_for_listener_tokens() {
        const ED: &str = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
        const OTHER: &str = "MCowBQYDK2VwAyEAy0E4v9tWXHokjLUeokzRvLCGdbLH0TpQtGEADuboZjY=";
        let key = |id: &str, key: &str, more: &str| {
            format!(
                "[[listener_tokens.key]]\nid = \"{id}\"\nalgorithm = \"EdDSA\"\npublic_key = \"{key}\"\n{more}\n"
            )
        };
        let with = |audience: &str, keys: &str, auth: &str| {
            cfg(&format!(
                "{BASE}[[mount]]\npath = \"/p\"\naccess = \"private\"\nauth = [{auth}]\n[mount.basic.users]\na = \"A\"\n[listener_tokens]\naudience = \"{audience}\"\n{keys}"
            ))
        };
        let both = "\"token\", \"basic\"";
        let one = |more: &str| with("x", &key("k1", ED, more), both);
        let old = one("mounts = [\"/p\", \"/q/*\"]");
        let what = |new: &Config| {
            let p = plan(&old, new).unwrap();
            let changes = p.changes.iter().map(|c| (c.what.clone(), c.drops));
            changes.collect::<Vec<_>>()
        };
        let k1 = |drops| vec![("listener_tokens.key k1".to_owned(), drops)];
        assert_eq!(what(&old), []);
        assert_eq!(what(&one("")), k1(false), "no limit any more");
        assert_eq!(what(&one("mounts = [\"/*\"]")), k1(false));
        assert_eq!(what(&one("mounts = [\"/p\", \"/q/a\"]")), k1(true));
        let other = with("x", &key("k1", OTHER, "mounts = [\"/p\", \"/q/*\"]"), both);
        assert_eq!(what(&other), k1(true));
        let renamed = with("x", &key("k2", ED, ""), both);
        let k2 = ("listener_tokens.key k2".to_owned(), false);
        assert_eq!(what(&renamed), [k1(true)[0].clone(), k2]);
        let more = "mounts = [\"/p\", \"/q/*\"]";
        let audience = with("y", &key("k1", ED, more), both);
        assert_eq!(
            what(&audience),
            [("listener_tokens.audience".to_owned(), false)]
        );
        let basic = with("x", &key("k1", ED, more), "\"basic\"");
        assert_eq!(what(&basic), [("mount /p: auth".to_owned(), true)]);
        // And back.
        let p = plan(&basic, &old).unwrap();
        assert_eq!(p.changes.len(), 1);
        assert_eq!(p.changes[0].detail, "basic → token, basic");
        assert!(!p.changes[0].drops);
    }
}
