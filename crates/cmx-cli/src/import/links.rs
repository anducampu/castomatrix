//! What ties mounts to others: relays, fallbacks, mounts named outside the file; and the result.

use std::fmt::Write as _;

use cmx_core::config::{Limits, RelayUrl};
use cmx_core::password;
use toml::Value;

use super::map::{Login, Map, Mount, Relay, env_part, shown};
use super::write::{self, Settings};
use super::xml::Item;
use super::{ImportError, Imported, Secret};

impl Map<'_> {
    pub(super) fn relays(&mut self) -> Result<(), ImportError> {
        let root = self.root;
        let all_on_demand = root.get("relays-on-demand").is_some_and(Item::is_on);
        for relay in root.items().filter(|i| i.name() == "relay") {
            let upstream = relay.get("upstream");
            let login_from = upstream.unwrap_or(relay);
            for item in relay.items() {
                match item.name() {
                    "server" | "port" | "mount" | "local-mount" | "username" | "password"
                    | "on-demand" | "upstream" => {}
                    "relay-shoutcast-metadata" | "enable" => self.nothing(item),
                    _ => self.unknown(item, "<relay>"),
                }
            }
            for item in upstream.into_iter().flat_map(Item::items) {
                match item.name() {
                    "uri" | "username" | "password" => {}
                    _ => self.unknown(item, "<upstream>"),
                }
            }
            let text = |name: &str| {
                let t = relay.get(name)?.text().trim().to_owned();
                (!t.is_empty()).then_some(t)
            };
            let address = match upstream.and_then(|u| u.get("uri")) {
                Some(uri) => uri.text().trim().to_owned(),
                None => {
                    let Some(server) = text("server") else {
                        self.important(relay, "a relay without a server is left out");
                        continue;
                    };
                    let server = match server.parse::<std::net::Ipv6Addr>() {
                        Ok(ip) => format!("[{ip}]"),
                        Err(_) => server,
                    };
                    let port = text("port").unwrap_or_else(|| "8000".into());
                    let mount = text("mount").unwrap_or_else(|| "/".into());
                    let slash = if mount.starts_with('/') { "" } else { "/" };
                    format!("http://{server}:{port}{slash}{mount}")
                }
            };
            let url = match address.parse::<RelayUrl>() {
                Ok(url) => url,
                Err(why) => {
                    // The address may hold a login: it isn't shown.
                    self.important(
                        relay,
                        format!("a relay is left out: its address can't be used ({why})"),
                    );
                    continue;
                }
            };
            let local = text("local-mount").unwrap_or_else(|| {
                let target = url.target();
                target.split('?').next().unwrap_or_default().to_owned()
            });
            if let Login::Other(why) = self.login(&local) {
                self.left_out_private(Some(relay.line()), &local, &why);
                continue;
            }
            let at = match self.index.get(&local) {
                Some(at) => *at,
                None => {
                    if !self.add_mount(&local, None, Some(relay.line()))? {
                        continue;
                    }
                    self.mounts.len() - 1
                }
            };
            if self.mounts.get(at).is_none_or(|m| m.relay.is_some()) {
                self.important(
                    relay,
                    format!("{} has two relays: only the first is used", shown(&local)),
                );
                continue;
            }
            let on_demand = relay.get("on-demand").map_or(all_on_demand, Item::is_on);
            let login = self.relay_login(login_from, &local);
            let relayed = Relay {
                url: address,
                login,
                on_demand,
            };
            if let Some(why) = write::relay_problem(&local, &relayed) {
                self.important(
                    relay,
                    format!("the relay of {} is left out: {why}", shown(&local)),
                );
                continue;
            }
            if let Some(m) = self.mounts.get_mut(at) {
                m.relay = Some(relayed);
            }
        }
        Ok(())
    }

    fn relay_login(&mut self, from: Item, path: &str) -> Option<(String, String)> {
        let (user, password) = (from.get("username"), from.get("password"));
        let at = user.or(password)?;
        let usable = user.zip(password).map(|(u, p)| (u.text(), p.text()));
        let usable = usable.filter(|(u, p)| {
            let fine = |t: &str| !t.is_empty() && !t.chars().any(char::is_control);
            fine(u) && fine(p) && !u.contains(':') && !p.starts_with(password::PREFIX)
        });
        let Some((user, password)) = usable else {
            self.important(
                at,
                format!(
                    "the relay of {} has no usable user name and password: it won't log in",
                    shown(path)
                ),
            );
            return None;
        };
        let name = self.free_name(&format!("CMX_RELAY_{}", env_part(path)));
        self.environment.push(Secret {
            name: name.clone(),
            password: Some(password),
        });
        Some((user, name))
    }

    /// Mounts from `--mount` and `--status`.
    pub(super) fn named_elsewhere(&mut self) -> Result<(), ImportError> {
        for path in self.options.mounts {
            if let Some(why) = write::mount_problem(path, &Settings::new()) {
                return Err(ImportError::Mount(why));
            }
            self.add_named(path, "--mount")?;
        }
        let Some(status) = self.options.status else {
            return Ok(());
        };
        for path in status_mounts(status).ok_or(ImportError::Status)? {
            self.add_named(&path, "--status")?;
        }
        Ok(())
    }

    fn add_named(&mut self, path: &str, from: &str) -> Result<(), ImportError> {
        if self.index.contains_key(path) {
            return Ok(());
        }
        if let Login::Other(why) = self.login(path) {
            // The file's own block has said so already.
            if !self.logins.contains_key(path) || from == "--mount" {
                self.left_out_private(None, path, &why);
            }
            return Ok(());
        }
        self.add_mount(path, None, None).map(|_| ())
    }

    /// Icecast looks for a fallback when it needs one; here it must be a mount, without loops.
    pub(super) fn fallbacks(&mut self) -> Result<(), ImportError> {
        let mut at = 0;
        // A mount added here may have a fallback too, from the defaults.
        while let Some(mount) = self.mounts.get_mut(at) {
            at += 1;
            let Some((to, line)) = mount.wants.take() else {
                continue;
            };
            let path = mount.path.clone();
            let refuse = |map: &mut Self, why: &str| {
                map.add(
                    line,
                    true,
                    format!(
                        "{}: its fallback {} is left out: {why}",
                        shown(&path),
                        shown(&to)
                    ),
                );
            };
            if to == path {
                refuse(self, "it is the mount itself");
                continue;
            }
            match self.login(&to) {
                Login::Nobody => {}
                Login::Other(_) => {
                    refuse(self, "that mount is left out");
                    continue;
                }
                // Nobody is asked again there.
                Login::Callback(there) => {
                    let decides = |c: &Settings| {
                        let keys = ["url", "allow_header"];
                        keys.map(|k| c.iter().find(|(key, _)| *key == k).cloned())
                    };
                    let same = match self.login(&path) {
                        Login::Callback(here) => decides(&here) == decides(&there),
                        _ => false,
                    };
                    if !same {
                        refuse(
                            self,
                            "its listeners have to be let in by a backend that isn't asked here",
                        );
                        continue;
                    }
                }
            }
            if !self.index.contains_key(&to) {
                if !self.add_mount(&to, None, line)? {
                    refuse(self, "that can't be a mount");
                    continue;
                }
                self.add(
                    line,
                    true,
                    format!("{} was added, as the fallback of {}. If it is a file and not a mount: files are planned for v0.4", shown(&to), shown(&path)),
                );
            }
            if self.leads_to(&to, &path) {
                refuse(self, "it leads back to the mount itself");
                continue;
            }
            let target = self.index.get(&to).and_then(|i| self.mounts.get_mut(*i));
            if let Some(relay) = target.and_then(|m| m.relay.as_mut())
                && relay.on_demand
            {
                relay.on_demand = false;
                self.add(
                    line,
                    false,
                    format!(
                        "the relay of {} is always connected, not on demand, as it is a fallback",
                        shown(&to)
                    ),
                );
            }
            if let Some(m) = self.mounts.get_mut(at - 1) {
                m.fallback = Some(to);
            }
        }
        Ok(())
    }

    /// Whether the fallbacks from `path` on reach `end`. There are no loops yet, so this ends.
    fn leads_to(&self, path: &str, end: &str) -> bool {
        let mut next = Some(path);
        while let Some(path) = next {
            if path == end {
                return true;
            }
            let mount = self.index.get(path).and_then(|i| self.mounts.get(*i));
            next = mount.and_then(|m| m.fallback.as_deref());
        }
        false
    }

    /// `--relay-from`: every mount without a relay gets one.
    pub(super) fn relay_from(&mut self) -> Result<(), ImportError> {
        let Some(from) = self.options.relay_from else {
            return Ok(());
        };
        let wrong = |why: String| ImportError::RelayFrom(why);
        let base: RelayUrl = from.parse().map_err(|e| wrong(format!("{e}")))?;
        if base.target() != "/" {
            return Err(wrong("only the server's address, without a mount".into()));
        }
        let base = from.trim_end_matches('/');
        let mut refused = Vec::new();
        for mount in self.mounts.iter_mut().filter(|m| m.relay.is_none()) {
            let relay = Relay {
                url: format!("{base}{}", mount.path),
                login: None,
                on_demand: false,
            };
            match write::relay_problem(&mount.path, &relay) {
                None => mount.relay = Some(relay),
                Some(why) => refused.push(format!("{} has no relay: {why}", shown(&mount.path))),
            }
        }
        for text in refused {
            self.add(None, true, text);
        }
        self.add(
            None,
            true,
            "if the old server runs on this machine too, change the ports in the [[listen]] blocks: both can't use the same".into(),
        );
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        server: &Settings,
        limits: &Settings,
        burst: &Settings,
        sockets: &str,
    ) -> Result<Imported, ImportError> {
        let limit = limits.iter().find(|(k, _)| *k == "max_listeners");
        let limit = limit
            .and_then(|(_, v)| v.as_integer())
            .or_else(|| i64::try_from(Limits::default().max_listeners).ok())
            .unwrap_or(i64::MAX);
        for mount in &mut self.mounts {
            // More than the whole server takes is no limit.
            let above = |v: &Value| v.as_integer().is_some_and(|n| n > limit);
            mount
                .settings
                .retain(|(k, v)| *k != "max_listeners" || !above(v));
        }
        let mut config = "# Made by `castomatrix import` from an icecast.xml. Every setting: castomatrix.example.toml.\n\n".to_owned();
        config += &write::table("[server]", server);
        for (head, values) in [("[limits]", limits), ("[defaults.mount]", burst)] {
            if !values.is_empty() {
                config.push('\n');
                config += &write::table(head, values);
            }
        }
        config.push('\n');
        config += sockets.trim_end();
        config.push('\n');
        for (path, login) in &self.logins {
            if let Login::Other(why) = login {
                let _ = write!(
                    config,
                    "\n# {} is not here: its <authentication> can't be converted ({}).\n",
                    shown(path),
                    why.replace(char::is_control, " ")
                );
            }
        }
        for mount in &self.mounts {
            config.push('\n');
            config += &mount_text(mount);
        }
        if let Some(why) = write::problem(&config) {
            return Err(ImportError::Output(why));
        }
        self.notes
            .sort_by_key(|n| (!n.important, n.line.is_none(), n.line));
        Ok(Imported {
            config,
            mounts: self.mounts.len(),
            secrets: self.secrets,
            environment: self.environment,
            notes: self.notes,
        })
    }
}

fn mount_text(mount: &Mount) -> String {
    let mut values: Settings = vec![("path", mount.path.as_str().into())];
    if let Some(name) = &mount.password {
        values.push(("source_password_env", name.as_str().into()));
    }
    if let Some(to) = &mount.fallback {
        values.push(("fallback", to.as_str().into()));
    }
    values.extend(
        mount
            .settings
            .iter()
            .filter(|(k, _)| mount.fallback.is_some() || *k != "fallback_override")
            .cloned(),
    );
    let mut out = write::table("[[mount]]", &values);
    if let Some(callback) = &mount.callback {
        out += &write::table("[mount.callback]", callback);
    }
    if let Some(relay) = &mount.relay {
        out += &write::relay(relay);
    }
    out
}

/// The mounts in an Icecast's `/status-json.xsl`: `source` is missing, an object or a list
/// (observed). `None` if it isn't one.
fn status_mounts(json: &str) -> Option<Vec<String>> {
    let status: serde_json::Value = serde_json::from_str(json).ok()?;
    let sources = match status.get("icestats")?.get("source") {
        None => return Some(Vec::new()),
        Some(serde_json::Value::Array(list)) => list.iter().collect(),
        Some(one) => vec![one],
    };
    let path = |source: &serde_json::Value| {
        let url = source.get("listenurl")?.as_str()?;
        let (_, rest) = url.split_once("://")?;
        let (_, path) = rest.split_once('/')?;
        Some(format!("/{path}"))
    };
    Some(sources.into_iter().filter_map(path).collect())
}
