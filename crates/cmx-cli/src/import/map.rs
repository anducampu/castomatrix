//! Which setting becomes what. Anything without a counterpart ends up in the notes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use cmx_core::config::{Limits, RelayUrl};
use cmx_core::password;
use toml::Value;

use super::write::{self, Settings};
use super::xml::Item;
use super::{ImportError, Imported, MAX_MOUNTS, Note, Options, Secret};

/// Most `<listen-socket>` blocks converted.
const MAX_SOCKETS: usize = 64;
/// Longest password carried over, as in `hash-password`.
const MAX_PASSWORD: usize = 1024;

/// The mount every other one takes settings from, and a mount's own block.
#[derive(Clone, Copy, Default)]
struct Blocks<'a> {
    own: Option<Item<'a>>,
    defaults: Option<Item<'a>>,
}

impl<'a> Blocks<'a> {
    /// A setting missing in the mount's block comes from the defaults (observed).
    fn get(&self, name: &str) -> Option<Item<'a>> {
        let own = self.own.and_then(|b| b.get(name));
        own.or_else(|| self.defaults.and_then(|b| b.get(name)))
    }
}

pub(super) struct Relay {
    pub(super) url: String,
    /// User name, and the variable with the password.
    pub(super) login: Option<(String, String)>,
    pub(super) on_demand: bool,
}

/// How the listeners of a mount log in.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Login {
    Nobody,
    /// Its backend is asked: `[mount.callback]`.
    Callback(Settings),
    /// In a way that isn't converted, and why not.
    Other(String),
}

pub(super) struct Mount {
    pub(super) path: String,
    pub(super) password: Option<String>,
    pub(super) settings: Settings,
    /// The mount to fall back to, and the line that says so.
    pub(super) wants: Option<(String, Option<u32>)>,
    pub(super) fallback: Option<String>,
    pub(super) relay: Option<Relay>,
    pub(super) callback: Option<Settings>,
}

pub(super) struct Map<'a> {
    pub(super) options: &'a Options<'a>,
    pub(super) root: Item<'a>,
    /// `<mount type="default">`.
    pub(super) defaults: Option<Item<'a>>,
    pub(super) notes: Vec<Note>,
    /// Settings that mean nothing to this server.
    pub(super) nothing: BTreeSet<String>,
    pub(super) secrets: Vec<Secret>,
    pub(super) environment: Vec<Secret>,
    pub(super) names: BTreeSet<String>,
    /// Names of the passwords shared by several mounts, if used yet.
    pub(super) shared: BTreeMap<&'static str, String>,
    pub(super) mounts: Vec<Mount>,
    /// Paths of `mounts`, and where they are.
    pub(super) index: BTreeMap<String, usize>,
    /// The mounts with an `<authentication>` of their own.
    pub(super) logins: BTreeMap<String, Login>,
    /// For those without one (observed).
    pub(super) default_login: Login,
}

/// `text` for a message: quoted, control characters escaped, not endless.
pub(super) fn shown(text: &str) -> String {
    let mut short: String = text.chars().take(80).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    format!("{short:?}")
}

impl<'a> Map<'a> {
    pub(super) fn new(options: &'a Options<'a>, root: Item<'a>) -> Self {
        let is_default = |i: &Item| i.name() == "mount" && i.attribute("type") == Some("default");
        Self {
            options,
            root,
            defaults: root.items().find(is_default),
            notes: Vec::new(),
            nothing: BTreeSet::new(),
            secrets: Vec::new(),
            environment: Vec::new(),
            names: BTreeSet::new(),
            shared: BTreeMap::new(),
            mounts: Vec::new(),
            index: BTreeMap::new(),
            logins: BTreeMap::new(),
            default_login: root
                .items()
                .find(is_default)
                .and_then(|d| d.get("authentication"))
                .map_or(Login::Nobody, login),
        }
    }

    pub(super) fn add(&mut self, line: Option<u32>, important: bool, text: String) {
        self.notes.push(Note {
            line,
            important,
            text,
        });
    }

    pub(super) fn note(&mut self, item: Item, text: impl Into<String>) {
        self.add(Some(item.line()), false, text.into());
    }

    pub(super) fn important(&mut self, item: Item, text: impl Into<String>) {
        self.add(Some(item.line()), true, text.into());
    }

    pub(super) fn nothing(&mut self, item: Item) {
        self.nothing.insert(item.name().to_owned());
    }

    pub(super) fn unknown(&mut self, item: Item, place: &str) {
        let name = shown(item.name());
        self.important(
            item,
            format!("{name} in {place} is not known to this import, and not converted"),
        );
    }

    pub(super) fn convert(mut self) -> Result<Imported, ImportError> {
        let root = self.root;
        let mut server: Settings = vec![(
            "secrets_file",
            Value::from(self.options.secrets_file.to_string_lossy().into_owned()),
        )];
        let mut limits = Settings::new();
        let mut burst = Settings::new();
        let mut admin = None;
        for item in root.items() {
            match item.name() {
                "location" => self.server_setting(&mut server, "location", item),
                "admin" => self.server_setting(&mut server, "admin_contact", item),
                "limits" => self.limits(item, &mut limits, &mut burst),
                "authentication" => self.logins(item, &mut admin),
                "paths" => self.paths(item, &mut limits),
                "listen-socket" | "mount" | "relay" | "relays-on-demand" => {}
                "hostname" | "server-id" | "logging" | "security" => self.nothing(item),
                "fileserve" => self.note(item, "static files are not served (planned for v0.4)"),
                "directory" | "yp-directory" => self.note(
                    item,
                    "the station is not announced to a directory (planned for v0.4)",
                ),
                "http-headers" => {
                    self.note(item, "own response headers are not supported; web sites may read now-playing data by default (cors_origins)");
                }
                "master-server" => self.important(
                    item,
                    "taking over all mounts of a master server is not supported: name them with --mount and use --relay-from",
                ),
                name if name.starts_with("master-") => self.nothing(item),
                _ => self.unknown(item, "the file"),
            }
        }
        if let Some(item) = admin {
            let name = self.secret("CMX_ADMIN_PASSWORD", item, "the admin password");
            server.push(("admin_password_env", name.into()));
        }

        let sockets = self.sockets();
        self.listed_mounts()?;
        self.relays()?;
        self.named_elsewhere()?;
        self.fallbacks()?;
        self.relay_from()?;
        if self.mounts.is_empty() {
            self.add(
                None,
                true,
                "there are no mounts, so no encoder can connect. Icecast opens them as encoders come; here they must be named: use --mount or --status".into(),
            );
        } else if self.options.mounts.is_empty() && self.options.status.is_none() {
            self.add(
                None,
                false,
                "only mounts in the file were converted. Encoders could open others on Icecast: add them with --mount or --status".into(),
            );
        }
        if !self.nothing.is_empty() {
            let names: Vec<_> = std::mem::take(&mut self.nothing).into_iter().collect();
            self.add(
                None,
                false,
                format!("not needed here: {}", names.join(", ")),
            );
        }
        self.finish(&server, &limits, &burst, &sockets)
    }

    fn server_setting(&mut self, server: &mut Settings, key: &'static str, item: Item) {
        let one = vec![(key, Value::from(item.text().trim()))];
        if let Some(why) = write::table_problem(&write::table("[server]", &one)) {
            self.note(item, format!("{} left out: {why}", item.name()));
            return;
        }
        server.retain(|(k, _)| *k != key);
        server.extend(one);
    }

    fn limits(&mut self, limits: Item, out: &mut Settings, burst: &mut Settings) {
        for item in limits.items() {
            let name = item.name();
            let new: Settings = match (name, item.number()) {
                ("clients", Some(n)) => {
                    let least = i64::try_from(Limits::default().max_connections);
                    let mut new = vec![("max_listeners", Value::from(n))];
                    if least.is_ok_and(|least| n > least) {
                        new.push(("max_connections", n.into()));
                    }
                    new
                }
                ("header-timeout", Some(n)) => {
                    vec![("header_timeout", format!("{n}s").into())]
                }
                ("source-timeout", Some(n)) => {
                    vec![("source_idle_timeout", format!("{n}s").into())]
                }
                ("burst-on-connect" | "burst-size", Some(0)) => {
                    *burst = vec![("burst", "0s".into())];
                    continue;
                }
                ("burst-on-connect", Some(_)) => continue,
                ("burst-size" | "queue-size", Some(_)) => {
                    self.bytes(item);
                    continue;
                }
                ("sources" | "threadpool" | "client-timeout" | "body-timeout", _) => {
                    self.nothing(item);
                    continue;
                }
                (
                    "clients" | "header-timeout" | "source-timeout" | "burst-on-connect"
                    | "burst-size" | "queue-size",
                    None,
                ) => {
                    self.note(item, format!("{name} is not a number; the default is used"));
                    continue;
                }
                _ => {
                    self.unknown(item, "<limits>");
                    continue;
                }
            };
            if let Some(why) = write::table_problem(&write::table("[limits]", &new)) {
                self.note(item, format!("{name} left at its default: {why}"));
                continue;
            }
            out.retain(|(k, _)| new.iter().all(|(n, _)| n != k));
            out.extend(new);
        }
    }

    fn bytes(&mut self, item: Item) {
        let ours = if item.name() == "queue-size" {
            "buffer (10s)"
        } else {
            "burst (2s)"
        };
        self.note(
            item,
            format!(
                "{} is in bytes, and here it is a time: the default of {ours} is used",
                item.name()
            ),
        );
    }

    fn logins(&mut self, logins: Item<'a>, admin: &mut Option<Item<'a>>) {
        for item in logins.items() {
            match item.name() {
                "source-password" | "relay-user" | "relay-password" => {
                    if item.name() != "source-password" {
                        self.nothing(item);
                    }
                }
                "admin-password" => *admin = Some(item),
                "admin-user" => {
                    if item.text() != "admin" {
                        let user = shown(&item.text());
                        self.important(
                            item,
                            format!("the admin user is always \"admin\" here, not {user}"),
                        );
                    }
                }
                "role" => self.important(
                    item,
                    "access rules (<role>) are not converted: if they keep listeners out, take those mounts out of the new config",
                ),
                _ => self.unknown(item, "<authentication>"),
            }
        }
    }

    fn paths(&mut self, paths: Item, limits: &mut Settings) {
        for item in paths.items() {
            match item.name() {
                // Observed (2.4.4): one address per line, exactly as written; read again when it changes.
                "deny-ip" if item.text().trim().starts_with('/') => {
                    limits.retain(|(k, _)| *k != "deny_cidrs_file");
                    limits.push(("deny_cidrs_file", item.text().trim().into()));
                    self.note(
                        item,
                        "the file of deny-ip is used as it is: read at start and on a reload, not by itself. It has to be there, with an address or a network (192.0.2.0/24) on each line, or the server doesn't start",
                    );
                }
                "deny-ip" => self.important(
                    item,
                    "deny-ip is not converted, because it is no absolute path: everybody may connect. Name the file in limits.deny_cidrs_file",
                ),
                "allow-ip" => self.important(
                    item,
                    "allow-ip is not converted: everybody may connect. Put its addresses into allow_cidrs, of each [[listen]] block or of the mounts",
                ),
                "x-forwarded-for" => self.important(
                    item,
                    "behind a proxy, set server.trusted_proxies to its address, or every listener seems to come from there",
                ),
                "alias" => self.note(item, "an alias is not converted: listeners must use the mount's own name"),
                // Used by the sockets with TLS.
                "ssl-certificate" | "tls-certificate" => {}
                "basedir" | "logdir" | "webroot" | "adminroot" | "pidfile" | "mime-types"
                | "ssl-allowed-ciphers" => self.nothing(item),
                _ => self.unknown(item, "<paths>"),
            }
        }
    }

    /// The name of a new secret made from `item`.
    fn secret(&mut self, name: &str, item: Item, what: &str) -> String {
        let name = self.free_name(name);
        let text = item.text();
        let unusable = if text.is_empty() {
            Some("is empty")
        } else if text.len() > MAX_PASSWORD
            || text.chars().any(char::is_control)
            || text.starts_with(password::PREFIX)
        {
            Some("can't be used here")
        } else if password::is_well_known(&text) {
            Some("is a well-known default")
        } else {
            None
        };
        if let Some(why) = unusable {
            self.important(
                item,
                format!("{what} {why}: a new one was made ({name}, shown below)"),
            );
        } else if let Some(why) = password::weakness(&text) {
            self.important(
                item,
                format!("{what} is weak ({why}): kept, better change it ({name})"),
            );
        }
        if unusable.is_none() && text.trim() != text {
            self.important(
                item,
                format!("{what} has spaces around it, which belong to it"),
            );
        }
        self.secrets.push(Secret {
            name: name.clone(),
            password: unusable.is_none().then_some(text),
        });
        name
    }

    pub(super) fn free_name(&mut self, name: &str) -> String {
        let mut free = name.to_owned();
        let mut n = 2;
        while !self.names.insert(free.clone()) {
            free = format!("{name}_{n}");
            n += 1;
        }
        free
    }

    fn sockets(&mut self) -> String {
        let root = self.root;
        let certificate = root
            .items()
            .filter(|i| i.name() == "paths")
            .flat_map(Item::items)
            .rfind(|i| matches!(i.name(), "ssl-certificate" | "tls-certificate"));
        let mut tls = String::new();
        let mut out = String::new();
        let blocks: Vec<_> = root
            .items()
            .filter(|i| i.name() == "listen-socket")
            .collect();
        for (i, socket) in blocks.iter().enumerate() {
            if i >= MAX_SOCKETS {
                self.important(
                    *socket,
                    "too many sockets: this one and the rest are left out",
                );
                break;
            }
            for item in socket.items() {
                match item.name() {
                    "port" | "bind-address" | "ssl" | "tls" => {}
                    "shoutcast-mount" | "shoutcast-compat" => self.important(
                        item,
                        "encoders that speak the Shoutcast protocol can't connect (Icecast takes them on this port and the next); set them to Icecast",
                    ),
                    _ => self.unknown(item, "<listen-socket>"),
                }
            }
            let host = match socket.get("bind-address").map(|b| b.text()) {
                None => Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                Some(b) if b.trim().is_empty() => Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                Some(b) if b.trim() == "localhost" => Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                Some(b) => b.trim().parse().map_err(|_| b),
            };
            let port = socket
                .get("port")
                .and_then(Item::number)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0);
            let (host, port) = match (host, port) {
                (Ok(host), Some(port)) => (host, port),
                (Err(host), _) => {
                    self.important(
                        *socket,
                        format!(
                            "this socket is left out: {} is not an IP address",
                            shown(&host)
                        ),
                    );
                    continue;
                }
                (_, None) => {
                    self.important(*socket, "this socket is left out: it has no valid port");
                    continue;
                }
            };
            let mut values: Settings =
                vec![("address", SocketAddr::new(host, port).to_string().into())];
            let mut with_tls = tls.clone();
            let Some(encrypted) = wants_tls(*socket) else {
                self.important(
                    *socket,
                    format!("port {port} is left out: its TLS setting is not known to this import, and it must not become unencrypted"),
                );
                continue;
            };
            if encrypted {
                let Some(file) = certificate else {
                    self.important(
                        *socket,
                        format!("port {port} is left out: it uses TLS, and there is no <ssl-certificate>"),
                    );
                    continue;
                };
                if tls.is_empty() {
                    let path = file.text().trim().to_owned();
                    self.important(
                        file,
                        format!("the service must be able to read the certificate {} (docs/DEPLOY.md), or let it get one by itself with [tls.acme]", shown(&path)),
                    );
                    // One file holds both.
                    let both = vec![("cert", Value::from(path.as_str())), ("key", path.into())];
                    with_tls = write::table("[[tls.certificate]]", &both) + "\n";
                }
                values.push(("tls", "on".into()));
            }
            let block = write::table("[[listen]]", &values) + "\n";
            if let Some(why) = write::problem(&format!("{with_tls}{out}{block}")) {
                self.important(*socket, format!("port {port} is left out: {why}"));
                continue;
            }
            tls = with_tls;
            out += &block;
        }
        if out.is_empty() {
            // Nothing in the file is taken as leave to open a port to everybody.
            let (address, what) = if blocks.is_empty() {
                (
                    "0.0.0.0:8000",
                    "there is no <listen-socket>: the new config listens on port 8000",
                )
            } else {
                (
                    "127.0.0.1:8000",
                    "no <listen-socket> could be converted: the new config listens on port 8000, for this machine only. Set the address in [[listen]]",
                )
            };
            self.add(None, true, what.into());
            out = write::table("[[listen]]", &vec![("address", address.into())]) + "\n";
        }
        tls + &out
    }

    fn listed_mounts(&mut self) -> Result<(), ImportError> {
        let defaults = self.defaults;
        let blocks: Vec<Item<'a>> = self.root.items().filter(|i| i.name() == "mount").collect();
        let is_default = |b: &Item| b.attribute("type") == Some("default");
        let mut names = BTreeSet::new();
        // Before any mount is made: a second block of the same name may be the one with the login.
        for block in &blocks {
            let Some(path) = block.get("mount-name").map(|n| n.text()) else {
                continue;
            };
            let twice = names.contains(&path);
            if let Some(item) = block.get("authentication") {
                let login = if twice {
                    Login::Other("there are several blocks of this mount".into())
                } else {
                    login(item)
                };
                self.logins.insert(path.clone(), login);
            } else if twice && self.logins.contains_key(&path) {
                let why = "there are several blocks of this mount".into();
                self.logins.insert(path.clone(), Login::Other(why));
            }
            names.insert(path);
        }
        let mut seen = BTreeSet::new();
        for block in &blocks {
            if is_default(block) {
                if defaults.is_some_and(|d| d != *block) {
                    self.note(*block, "a second block of defaults: only the first is used");
                } else {
                    self.describe(*block, "the defaults of all mounts");
                }
                continue;
            }
            if let Some(kind) = block.attribute("type").filter(|t| *t != "normal") {
                self.important(
                    *block,
                    format!("a mount of type {} is left out", shown(kind)),
                );
                continue;
            }
            let Some(path) = block.get("mount-name").map(|n| n.text()) else {
                self.important(*block, "a mount without <mount-name> is left out");
                continue;
            };
            if !path.starts_with('/') {
                self.note(
                    *block,
                    format!("the mount {} is left out: without a / at the start, Icecast doesn't use this block either", shown(&path)),
                );
                continue;
            }
            if !seen.insert(path.clone()) {
                self.note(
                    *block,
                    format!("{} is listed twice: Icecast uses the first block, and so does the new config", shown(&path)),
                );
                continue;
            }
            if let Login::Other(why) = self.login(&path) {
                self.left_out_private(Some(block.line()), &path, &why);
                continue;
            }
            self.describe(*block, &shown(&path));
            let line = Some(block.line());
            self.add_mount(&path, Some(*block), line)?;
        }
        Ok(())
    }

    pub(super) fn login(&self, path: &str) -> Login {
        self.logins.get(path).unwrap_or(&self.default_login).clone()
    }

    pub(super) fn left_out_private(&mut self, line: Option<u32>, path: &str, why: &str) {
        self.add(
            line,
            true,
            format!("{} is left out: its listeners or encoders log in through an <authentication> that can't be converted ({why}), and without it everybody would get in", shown(path)),
        );
    }

    /// What is not converted in a `<mount>` block.
    fn describe(&mut self, block: Item, whose: &str) {
        for item in block.items() {
            let name = item.name();
            match name {
                "mount-name" | "password" | "max-listeners" | "fallback-mount" | "stream-name"
                | "stream-description" | "stream-url" | "genre" | "mp3-metadata-interval" => {}
                "fallback-override" => {
                    if item.number().is_none() && item.is_on() {
                        self.note(item, format!("{whose}: fallback-override is on, as in Icecast 2.5; 2.4 takes only 1, and had it off"));
                    }
                }
                "username" => {
                    if item.text() != "source" {
                        let user = shown(&item.text());
                        self.important(item, format!("{whose}: encoders must log in as \"source\", not {user}"));
                    }
                }
                "authentication" => {
                    if let Login::Other(why) = self.login("") {
                        self.important(item, format!("the defaults of all mounts have an <authentication> that can't be converted ({why}): every mount without one of its own is left out"));
                    }
                }
                "hidden" => {
                    if item.is_on() {
                        self.important(item, format!("{whose}: mounts can't be hidden; this one is on the status page"));
                    }
                }
                "no-mount" => {
                    if item.is_on() {
                        self.important(item, format!("{whose}: no-mount is not supported; listeners can play it directly"));
                    }
                }
                "max-listener-duration" => {
                    if item.number() != Some(0) {
                        self.important(item, format!("{whose}: the time a listener may stay is not limited"));
                    }
                }
                "fallback-when-full" => {
                    if item.is_on() {
                        self.note(item, format!("{whose}: a full mount refuses listeners, it doesn't send them to the fallback"));
                    }
                }
                "intro" => self.note(item, format!("{whose}: intro files are not supported (planned for v0.4)")),
                "dump-file" => self.note(item, format!("{whose}: the stream is not recorded to a file")),
                "on-connect" | "on-disconnect" | "event-bindings" => {
                    self.note(item, format!("{whose}: {name} is not run; a [[webhook]] with on_air and off_air can tell your website instead"));
                }
                "charset" => self.note(
                    item,
                    format!("{whose}: titles are UTF-8; an encoder that sends another charset has to name it with each title"),
                ),
                "public" => {
                    if item.is_on() {
                        self.note(item, format!("{whose}: not announced to a directory (planned for v0.4)"));
                    }
                }
                "http-headers" => self.note(item, format!("{whose}: own response headers are not supported")),
                "burst-size" => {
                    if item.number() != Some(0) {
                        self.bytes(item);
                    }
                }
                "queue-size" => self.bytes(item),
                "bitrate" | "type" | "subtype" => self.nothing(item),
                _ => self.unknown(item, whose),
            }
        }
    }

    /// Adds the mount `path`; `false` if it can't be one.
    pub(super) fn add_mount(
        &mut self,
        path: &str,
        own: Option<Item<'a>>,
        line: Option<u32>,
    ) -> Result<bool, ImportError> {
        let blocks = Blocks {
            own,
            defaults: self.defaults,
        };
        if let Some(why) = write::mount_problem(path, &Settings::new()) {
            self.add(line, true, format!("{} is left out: {why}", shown(path)));
            return Ok(false);
        }
        if self.mounts.len() >= MAX_MOUNTS {
            return Err(ImportError::TooManyMounts);
        }
        let password = self.mount_password(path, &blocks);
        let mut settings = Settings::new();
        let callback = match self.login(path) {
            Login::Callback(callback) => {
                settings.extend([
                    ("access", "private".into()),
                    ("auth", vec!["callback"].into()),
                    // Their radios get in there.
                    ("require_tls", false.into()),
                ]);
                self.say_callback(line, path, &callback);
                Some(callback)
            }
            // Those don't come here.
            Login::Nobody | Login::Other(_) => None,
        };
        for (theirs, ours) in [
            ("stream-name", "icy_name"),
            ("genre", "icy_genre"),
            ("stream-description", "icy_description"),
            ("stream-url", "icy_url"),
        ] {
            if let Some(item) = blocks.get(theirs) {
                let text = item.text().trim().to_owned();
                if !text.is_empty() {
                    self.mount_setting(&mut settings, path, item, ours, text.into());
                }
            }
        }
        if let Some(item) = blocks.get("max-listeners") {
            match item.number() {
                // No limit (observed).
                Some(n) if n < 0 => {}
                Some(n) => {
                    if n == 0 {
                        self.note(item, format!("{}: max-listeners 0 lets nobody in, as in Icecast 2.4; 2.5 has no limit then", shown(path)));
                    }
                    // Compared with the server's own limit in `finish`, when it is known.
                    settings.push(("max_listeners", n.into()));
                }
                None => self.note(
                    item,
                    format!("{}: max-listeners is not a number", shown(path)),
                ),
            }
        }
        if let Some(item) = blocks.get("mp3-metadata-interval") {
            match item.number() {
                Some(n) => self.mount_setting(&mut settings, path, item, "metaint", n.into()),
                None => self.note(
                    item,
                    format!("{}: mp3-metadata-interval is not a number", shown(path)),
                ),
            }
        }
        if blocks.get("burst-size").and_then(Item::number) == Some(0) {
            settings.push(("burst", "0s".into()));
        }
        let wants = blocks
            .get("fallback-mount")
            .map(|f| (f.text().trim().to_owned(), Some(f.line())))
            .filter(|(f, _)| !f.is_empty());
        if wants.is_some() {
            // Missing means off there, and on here.
            let back = blocks.get("fallback-override").is_some_and(Item::is_on);
            settings.push(("fallback_override", back.into()));
        }
        self.index.insert(path.to_owned(), self.mounts.len());
        self.mounts.push(Mount {
            path: path.to_owned(),
            password,
            settings,
            wants,
            fallback: None,
            relay: None,
            callback,
        });
        Ok(true)
    }

    fn say_callback(&mut self, line: Option<u32>, path: &str, callback: &Settings) {
        let urls = callback.iter().filter(|(k, _)| k.ends_with("url"));
        let urls: Vec<RelayUrl> = urls.filter_map(|(_, v)| v.as_str()?.parse().ok()).collect();
        let mut text = format!(
            "{}: its backend decides about listeners as before ([mount.callback]), also over plain HTTP, where logins can be read on the way",
            shown(path)
        );
        if urls.iter().any(|u| !u.is_https()) {
            text += ". It is asked over http://, which works only on this machine or in a private network: otherwise nobody gets in until the address is https://";
        }
        if urls.iter().any(|u| u.target().contains('?')) {
            text += ". If there is a secret in its address, it is in the new config now: let nobody else read that file";
        }
        self.add(line, true, text);
    }

    fn mount_setting(
        &mut self,
        settings: &mut Settings,
        path: &str,
        item: Item,
        key: &'static str,
        value: Value,
    ) {
        let one = vec![(key, value)];
        match write::mount_problem(path, &one) {
            Some(why) => self.note(
                item,
                format!("{}: {} left out: {why}", shown(path), item.name()),
            ),
            None => settings.extend(one),
        }
    }

    /// The name of the password for encoders: the mount's own, that of the defaults, or the global one.
    fn mount_password(&mut self, path: &str, blocks: &Blocks) -> Option<String> {
        if let Some(own) = blocks.own.and_then(|b| b.get("password")) {
            let what = format!("the source password of {}", shown(path));
            let name = format!("CMX_SOURCE_{}", env_part(path));
            return Some(self.secret(&name, own, &what));
        }
        let (item, name, what) = match blocks.defaults.and_then(|b| b.get("password")) {
            Some(item) => (
                item,
                "CMX_SOURCE_DEFAULT",
                "the source password of the defaults",
            ),
            None => {
                let global = self
                    .root
                    .items()
                    .filter(|i| i.name() == "authentication")
                    .filter_map(|a| a.get("source-password"))
                    .next_back()?;
                (global, "CMX_SOURCE", "the source password")
            }
        };
        if let Some(name) = self.shared.get(name) {
            return Some(name.clone());
        }
        let given = self.secret(name, item, what);
        self.shared.insert(name, given.clone());
        Some(given)
    }
}

/// What an `<authentication>` of a mount becomes. The names of the options are in every icecast.xml that uses
/// them; what they do was observed (`tests/fixtures/observed/icecast-2.4.4`, "URL authentication").
fn login(item: Item) -> Login {
    let other = |why: String| Login::Other(why);
    match item.attribute("type") {
        Some("url") => {}
        Some(kind) => {
            return other(format!(
                "type {}: make the users anew, docs/DEPLOY.md",
                shown(kind)
            ));
        }
        None => return other("it has no type".into()),
    }
    let mut callback: Settings = vec![("format", "icecast".into())];
    for option in item.items() {
        let name = option
            .attribute("name")
            .filter(|_| option.name() == "option");
        let Some(name) = name else {
            return other(format!("<{}> in it", option.name().escape_default()));
        };
        let value = option.attribute("value").unwrap_or_default().trim();
        let key = match name {
            "listener_add" => "url",
            "listener_remove" => "remove_url",
            "auth_header" => "allow_header",
            "timelimit_header" => "time_limit_header",
            _ => return other(format!("option {}", shown(name))),
        };
        if callback.iter().any(|(k, _)| *k == key) {
            return other(format!("option {} is there twice", shown(name)));
        }
        if value.is_empty() {
            continue;
        }
        if key.ends_with("url")
            && let Err(why) = value.parse::<RelayUrl>()
        {
            // The address may hold a secret: it isn't shown.
            return other(format!("the address in {name} can't be used: {why}"));
        }
        let value = match key {
            "time_limit_header" => value.trim_end_matches(':').trim_end(),
            _ => value,
        };
        callback.push((key, value.into()));
    }
    if !callback.iter().any(|(k, _)| *k == "url") {
        return other("it has no listener_add".into());
    }
    match write::callback_problem(&callback) {
        Some(why) => other(why),
        None => Login::Callback(callback),
    }
}

/// Whether a socket is for TLS. `None`: it says something about TLS that isn't understood.
/// `<tls>` and words for yes are 2.5.0's (observed; 2.4.4 serves such a port unencrypted).
fn wants_tls(socket: Item) -> Option<bool> {
    let mut on = false;
    for item in socket.items() {
        match item.name() {
            "ssl" | "tls" => {
                let text = item.text().trim().to_ascii_lowercase();
                match text.as_str() {
                    "" | "0" | "no" | "false" | "off" => {}
                    "1" | "yes" | "true" | "on" => on = true,
                    _ => return None,
                }
            }
            name if name.starts_with("ssl") || name.starts_with("tls") => return None,
            _ => {}
        }
    }
    Some(on)
}

/// `/live.mp3` as part of a variable's name: `LIVE_MP3`.
pub(super) fn env_part(path: &str) -> String {
    let name: String = path
        .trim_matches('/')
        .chars()
        .take(60)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if name.is_empty() {
        "MOUNT".into()
    } else {
        name
    }
}
