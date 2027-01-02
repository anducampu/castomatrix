//! Typed configuration loaded from `castomatrix.toml` (spec "Configuration model").
//!
//! The file is read into a *file layer* where every per-mount setting is optional. Each mount
//! is then resolved: its own value, else `[defaults.mount]`, else the built-in default. The
//! result, [`Config`], is what the server uses and what `check-config --print-effective`
//! prints. That printed form parses back to the same [`Config`], but for the queries of relay
//! URLs, which are not printed.

pub mod access;
pub mod callback;
mod denied;
pub mod listener_tokens;
pub mod net;
pub mod relay;
pub mod reload;
pub mod secrets;
pub mod tier;
pub mod tls;
pub mod units;
pub mod webhook;

use std::collections::HashSet;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::password::{PREFIX, weakness};

pub use access::{AuthMethod, BasicConfig};
pub use callback::{CallbackConfig, CallbackFail, CallbackFormat};
pub use listener_tokens::{ListenerKey, ListenerTokensConfig};
pub use net::{
    Cidr, ListenAddress, ListenConfig, NetError, Networks, ProxyProtocol, Role, Tls, TrustedProxy,
    read_cidr_file,
};
pub use relay::{RelayConfig, RelayUrl};
pub use secrets::SecretsFile;
pub use tier::{MAX_STREAMS, OnLimit, TierConfig};
pub use tls::{
    AcmeChallenge, AcmeConfig, CertificateFiles, DnsConfig, DnsProvider, KeyAlgorithm, MinTls,
    TlsConfig,
};
pub use units::{ByteSize, Duration, UnitError};
pub use webhook::{WebhookConfig, WebhookEvent};

/// Why a config file could not be loaded.
#[derive(Debug, Error)]
pub enum ConfigError {
    // The cause is exposed as `source()`, not repeated in the message, so error reporters
    // that print the chain (anyhow) show it once.
    /// The file could not be read.
    #[error("cannot read config file")]
    Io(#[from] std::io::Error),
    /// The file is not valid TOML, or a value has the wrong type or an unknown key.
    #[error("invalid config")]
    Parse(#[source] ParseError),
    /// The values parse but break a rule (a limit, a duplicate path, a missing listener...).
    #[error("invalid config: {0}")]
    Invalid(String),
}

/// Where and why a config file does not parse. Unlike the TOML parser's own error it does not
/// quote the line: a password typed into the file by mistake must not end up in a log.
#[derive(Debug, Error)]
#[error("line {line}: {message}")]
pub struct ParseError {
    line: usize,
    message: String,
}

impl ParseError {
    fn new(text: &str, e: &toml::de::Error) -> Self {
        let at = e.span().map_or(0, |s| s.start).min(text.len());
        let before = text.as_bytes().get(..at).unwrap_or_default();
        let line = before.iter().filter(|b| **b == b'\n').count();
        let key = text
            .lines()
            .nth(line)
            .and_then(|l| l.split('=').next())
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let message = e.message();
        // "unknown field" names the key; other messages may quote the value.
        let secret = ["pass", "secret", "token"].iter().any(|w| key.contains(w));
        let message = if secret && !message.starts_with("unknown field") {
            "this value is not valid here (a secret is named by its environment variable, as a quoted string)"
                .to_owned()
        } else {
            message.trim().to_owned()
        };
        Self {
            line: line + 1,
            message,
        }
    }
}

/// Parses TOML, see [`ParseError`].
fn from_toml<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, ConfigError> {
    toml::from_str(text).map_err(|e| ConfigError::Parse(ParseError::new(text, &e)))
}

/// True for a usable environment variable name.
pub fn is_env_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// A secret's variable name for messages. Names that don't look like one (upper case) may be
/// the password itself, put there by mistake: only their start is shown.
pub fn shown_var(name: &str) -> std::borrow::Cow<'_, str> {
    let plain = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
    if name.chars().all(plain) {
        name.into()
    } else {
        format!("{}…", name.chars().take(3).collect::<String>()).into()
    }
}

/// The resolved configuration.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Config {
    /// `[server]`: station identity, admin password, trusted proxies.
    pub server: ServerConfig,
    /// `[limits]`: connection counts, timeouts, auth lockout.
    pub limits: Limits,
    /// `[api]`: the REST API.
    #[serde(skip_serializing_if = "ApiConfig::is_default")]
    pub api: ApiConfig,
    /// `[audit]`: the audit log.
    #[serde(skip_serializing_if = "AuditConfig::is_default")]
    pub audit: AuditConfig,
    /// `[statistics]`: how long people listened.
    #[serde(skip_serializing_if = "StatisticsConfig::is_default")]
    pub statistics: StatisticsConfig,
    /// `[sessions]`: a record for each listener who left.
    #[serde(skip_serializing_if = "SessionsConfig::is_default")]
    pub sessions: SessionsConfig,
    /// `[tls]`: certificates, for the listeners with `tls`.
    #[serde(skip_serializing_if = "TlsConfig::is_default")]
    pub tls: TlsConfig,
    /// `[listener_tokens]`: whose signed tokens open private mounts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listener_tokens: Option<ListenerTokensConfig>,
    /// `[[tier]]`: what the plans of a platform open.
    #[serde(rename = "tier", skip_serializing_if = "Vec::is_empty")]
    pub tiers: Vec<TierConfig>,
    /// `[[webhook]]`: who is told what happens.
    #[serde(rename = "webhook", skip_serializing_if = "Vec::is_empty")]
    pub webhooks: Vec<WebhookConfig>,
    /// Network listeners (`[[listen]]`).
    pub listen: Vec<ListenConfig>,
    /// Mounts with every setting resolved.
    #[serde(rename = "mount")]
    pub mounts: Vec<MountConfig>,
}

/// `[server]`: station-wide settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Station-wide name used when a mount does not set one.
    #[serde(default = "default_name")]
    pub name: String,
    /// Environment variable holding the admin password (never the password itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_password_env: Option<String>,
    /// File with the Argon2id hashes of the passwords that the `*_password_env` settings name
    /// ([`secrets`]). A name is looked up here and in the environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_file: Option<std::path::PathBuf>,
    /// Directory of the state file (access tokens), read at start only. Default:
    /// `/var/lib/castomatrix`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<std::path::PathBuf>,
    /// Unix socket for `castomatrix token`, read at start only. Default:
    /// `/run/castomatrix/control.sock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_socket: Option<std::path::PathBuf>,
    /// Start even when a configured password is weak (spec "Security model"). Off by default.
    #[serde(default)]
    pub allow_weak_passwords: bool,
    /// Contact shown as `admin` in `/status-json.xsl` (usually an e-mail address). Public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_contact: Option<String>,
    /// Where the station is, shown as `location` in `/status-json.xsl`. Public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Default `trusted_proxies` for TCP listeners (spec "Deploying behind Cloudflare"):
    /// CIDRs and `"cloudflare"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<TrustedProxy>,
    /// File with Cloudflare's IP ranges, one CIDR per line, for the `"cloudflare"` preset
    /// (`scripts/update-cloudflare-ips.sh` fetches them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_ips_file: Option<std::path::PathBuf>,
    /// Threads that serve listeners (listener shards), read at start
    /// only. Unset: [`default_workers`]. One more thread does everything else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<usize>,
}

/// `[api]`: the REST API (docs/SPEC.md "Operations and observability").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Refuse access tokens that come over plain HTTP, except from this machine or through a trusted
    /// proxy whose client used HTTPS. Not for the metadata endpoints.
    #[serde(default = "yes")]
    pub require_tls: bool,
}

fn yes() -> bool {
    true
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self { require_tls: true }
    }
}

impl ApiConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `[audit]`: who was on air, who changed what and which logins were refused, in files of their own
/// under `server.state_dir` (docs/SPEC.md "Security model").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditConfig {
    /// On where there is a state directory.
    pub enabled: bool,
    /// Older days are deleted.
    pub keep_days: u32,
    /// Of all files together. The oldest go first.
    pub max_size: ByteSize,
    /// How much of a client's address is kept.
    pub addresses: Addresses,
}

/// How much of an address goes into the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Addresses {
    Full,
    /// Its network: the first 24 bits of an IPv4 address, 48 of an IPv6 address.
    Short,
    Off,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            keep_days: 90,
            max_size: ByteSize::from_bytes(100_000_000),
            addresses: Addresses::Full,
        }
    }
}

impl AuditConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn problem(&self) -> Option<String> {
        if !(1..=3650).contains(&self.keep_days) {
            return Some(format!(
                "audit.keep_days must be 1 to 3650, not {}",
                self.keep_days
            ));
        }
        // Less would not hold a day; the rest of the disk is not checked.
        if !(1_000_000..=1 << 40).contains(&self.max_size.as_bytes()) {
            return Some("audit.max_size must be 1MB to 1024GiB".to_owned());
        }
        None
    }
}

/// `[statistics]`: how long people listened, by mount and hour, in a file of its own under `server.state_dir`
/// (docs/SPEC.md "Accounting"). Nothing in it is about a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StatisticsConfig {
    /// On where there is a state directory.
    pub enabled: bool,
    /// Older hours are deleted.
    pub hours_keep_days: u32,
    /// Older songs are deleted.
    pub songs_keep_days: u32,
}

impl Default for StatisticsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            hours_keep_days: 730,
            songs_keep_days: 90,
        }
    }
}

impl StatisticsConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn problem(&self) -> Option<String> {
        [
            ("hours_keep_days", self.hours_keep_days),
            ("songs_keep_days", self.songs_keep_days),
        ]
        .into_iter()
        .find(|(_, days)| !(1..=3650).contains(days))
        .map(|(name, days)| format!("statistics.{name} must be 1 to 3650, not {days}"))
    }
}

/// `[sessions]`: who listened to what and for how long, a line for each, in files of their own under
/// `server.state_dir` (docs/SPEC.md "Accounting"). Personal data, so only if the station wants it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SessionsConfig {
    pub enabled: bool,
    /// Older days are deleted.
    pub keep_days: u32,
    /// Of all files together. The oldest go first.
    pub max_size: ByteSize,
    /// How much of a listener's address is kept.
    pub addresses: ListenerAddresses,
}

/// How much of a listener's address goes into a session record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerAddresses {
    /// A hash that is the same for one address on one day, and that nobody can turn back.
    Hashed,
    Full,
    /// Its network, as in [`Addresses::Short`].
    Short,
    Off,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            keep_days: 30,
            max_size: ByteSize::from_bytes(1_000_000_000),
            addresses: ListenerAddresses::Hashed,
        }
    }
}

impl SessionsConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn problem(&self) -> Option<String> {
        let days = self.keep_days;
        if !(1..=3650).contains(&days) {
            return Some(format!("sessions.keep_days must be 1 to 3650, not {days}"));
        }
        (!(1_000_000..=1 << 40).contains(&self.max_size.as_bytes()))
            .then(|| "sessions.max_size must be 1MB to 1024GiB".to_owned())
    }
}

/// `[limits]`: global limits and timeouts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Listeners across all mounts.
    #[serde(default = "default_max_listeners")]
    pub max_listeners: usize,
    /// Open connections of any kind, including ones still sending headers, so a connection
    /// flood can't exhaust file descriptors. Must be at least `max_listeners`.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Time a client has to send its request headers (slowloris protection).
    #[serde(default = "default_header_timeout")]
    pub header_timeout: Duration,
    /// A source that sends nothing for this long is disconnected.
    #[serde(default = "default_source_idle_timeout")]
    pub source_idle_timeout: Duration,
    /// A source that goes on sending, but no audio, for this long is disconnected, so that its
    /// listeners can move to the fallback. `source_idle_timeout` is used if that is longer.
    #[serde(default = "default_source_no_audio_timeout")]
    pub source_no_audio_timeout: Duration,
    /// Wrong logins (source and admin) one client IP may make within `auth_failure_window`
    /// before it is locked out for `auth_lockout`. IPv6 addresses count per `/64`. `0`
    /// turns the lockout off.
    #[serde(default = "default_auth_max_failures")]
    pub auth_max_failures: u32,
    /// The period over which wrong logins are counted.
    #[serde(default = "default_auth_window")]
    pub auth_failure_window: Duration,
    /// How long a locked-out IP is refused, whatever credentials it sends.
    #[serde(default = "default_auth_lockout")]
    pub auth_lockout: Duration,
    /// Metadata push-channel (SSE) connections one client IP may hold open (IPv6: per `/64`).
    /// Push clients also count towards `max_listeners` and each mount's `max_listeners`.
    /// `0`: no per-IP limit.
    #[serde(default = "default_max_push_per_ip")]
    pub max_push_per_ip: usize,
    /// Open connections one client IP may have (IPv6: per `/64`, and four times as many per `/48`),
    /// counted apart on `[[listen]]` blocks without the `listeners` role. `0`: no limit.
    #[serde(default = "default_connections_per_ip")]
    pub max_connections_per_ip: u32,
    /// New connections per second of one client IP, once it has used up as many as it may have
    /// open. `0`: no limit.
    #[serde(default = "default_new_connections_per_ip")]
    pub max_new_connections_per_ip: u32,
    /// New connections per second of everybody together on `[[listen]]` blocks with the
    /// `listeners` role. More wait their turn. `0`: no limit.
    #[serde(default)]
    pub max_new_connections: u32,
    /// Networks without limits per IP, such as those of relays and monitoring.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_ip_limits: Vec<Cidr>,
    /// Networks that may not connect, on no port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_cidrs: Vec<Cidr>,
    /// More of them: a file with one network per line, read at startup and on every reload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deny_cidrs_file: Option<std::path::PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: default_name(),
            admin_password_env: None,
            secrets_file: None,
            state_dir: None,
            control_socket: None,
            allow_weak_passwords: false,
            admin_contact: None,
            location: None,
            trusted_proxies: Vec::new(),
            cloudflare_ips_file: None,
            workers: None,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_listeners: default_max_listeners(),
            max_connections: default_max_connections(),
            header_timeout: default_header_timeout(),
            source_idle_timeout: default_source_idle_timeout(),
            source_no_audio_timeout: default_source_no_audio_timeout(),
            auth_max_failures: default_auth_max_failures(),
            auth_failure_window: default_auth_window(),
            auth_lockout: default_auth_lockout(),
            max_push_per_ip: default_max_push_per_ip(),
            max_connections_per_ip: default_connections_per_ip(),
            max_new_connections_per_ip: default_new_connections_per_ip(),
            max_new_connections: 0,
            no_ip_limits: Vec::new(),
            deny_cidrs: Vec::new(),
            deny_cidrs_file: None,
        }
    }
}

/// Defines the per-mount settings once and generates from that list:
/// - [`MountSettings`], the resolved values;
/// - `MountLayer`, the `[defaults.mount]` table where every setting is optional;
/// - `RawMount`, a `[[mount]]` table: identity fields plus every setting, optional.
///
/// `$ctx` names the [`Limits`] value and `$profile` the mount's resolved
/// [`LatencyProfile`]; default expressions may use both. `latency_profile` itself is resolved
/// first, so the profile can supply defaults for other settings.
macro_rules! mount_settings {
    ($ctx:ident, $profile:ident => $( $(#[$doc:meta])* $name:ident : $ty:ty = $default:expr ),* $(,)?) => {
        /// Per-mount settings after inheritance (spec "Configuration model").
        #[derive(Debug, Clone, PartialEq, Serialize)]
        pub struct MountSettings {
            /// Preset for latency-related defaults (spec "Delivery outputs" → latency).
            pub latency_profile: LatencyProfile,
            $( $(#[$doc])* pub $name: $ty, )*
        }

        /// `[defaults.mount]`: values every mount inherits. Identity fields (`path`,
        /// `fallback`, passwords) are not allowed here.
        #[derive(Debug, Clone, Default, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct MountLayer {
            latency_profile: Option<LatencyProfile>,
            $( $name: Option<$ty>, )*
        }

        /// One `[[mount]]` table as written in the file.
        #[derive(Debug, Clone, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawMount {
            path: String,
            source_password_env: Option<String>,
            metadata_password_env: Option<String>,
            fallback: Option<String>,
            #[serde(default)]
            auth: Vec<AuthMethod>,
            require_tls: Option<bool>,
            max_streams: Option<u32>,
            #[serde(default)]
            on_limit: OnLimit,
            user_group: Option<String>,
            #[serde(default)]
            enforce_expiry: bool,
            on_denied: Option<String>,
            on_too_many: Option<String>,
            preview: Option<Duration>,
            preview_every: Option<Duration>,
            basic: Option<BasicConfig>,
            callback: Option<CallbackConfig>,
            relay: Option<RelayConfig>,
            latency_profile: Option<LatencyProfile>,
            $( $name: Option<$ty>, )*
        }

        impl RawMount {
            fn resolve(self, defaults: &MountLayer, $ctx: &Limits) -> MountConfig {
                let $profile = self
                    .latency_profile
                    .or(defaults.latency_profile)
                    .unwrap_or_default();
                MountConfig {
                    path: self.path,
                    source_password_env: self.source_password_env,
                    metadata_password_env: self.metadata_password_env,
                    fallback: self.fallback,
                    auth: self.auth,
                    require_tls: self.require_tls.unwrap_or(true),
                    max_streams: self.max_streams,
                    on_limit: self.on_limit,
                    user_group: self.user_group,
                    enforce_expiry: self.enforce_expiry,
                    on_denied: self.on_denied,
                    on_too_many: self.on_too_many,
                    preview: self.preview,
                    preview_every: self.preview_every,
                    basic: self.basic,
                    callback: self.callback,
                    relay: self.relay,
                    settings: MountSettings {
                        latency_profile: $profile,
                        $( $name: self
                            .$name
                            .or_else(|| defaults.$name.clone())
                            .unwrap_or_else(|| $default), )*
                    },
                }
            }
        }
    };
}

mount_settings! { limits, profile =>
    /// Listeners on this mount. Default: the global `limits.max_listeners`.
    max_listeners: usize = limits.max_listeners,
    /// Audio kept in the ring buffer. Decides slow-client tolerance and the largest burst.
    buffer: Duration = Duration::from_secs(10),
    /// Audio sent at once to a new listener, for fast start. Must not exceed `buffer`.
    /// Default from the latency profile: 2s (`standard`), 500ms (`low`).
    burst: Duration = profile.burst(),
    /// Frames are grouped into chunks of about this length before fan-out (spec "Data
    /// path"). Default from the latency profile: 100ms (`standard`), 20ms (`low`).
    chunk_duration: Duration = profile.chunk_duration(),
    /// Kernel send buffer per listener socket (`SO_SNDBUF`; Linux doubles it). Small, so
    /// audio waits in the shared ring and slow clients are detected (spec "Data path").
    /// Default from the latency profile: 64KiB (`standard`), 32KiB (`low`).
    send_buffer: ByteSize = profile.send_buffer(),
    /// `TCP_NOTSENT_LOWAT` per listener socket: unsent bytes the kernel queues before the
    /// socket stops being writable. Default: 16KiB (`standard`), 8KiB (`low`).
    notsent_lowat: ByteSize = profile.notsent_lowat(),
    /// A listener that falls behind the ring is skipped forward; after this many skips, each
    /// within 10 minutes of the last, it is disconnected (spec "Delivery outputs" → slow
    /// clients).
    max_lag_skips: u32 = 3,
    /// Minimum time between metadata updates on this mount; `"0s"` disables the limit.
    metadata_rate_limit: Duration = Duration::from_secs(1),
    /// Start a new Ogg chain with fresh comments on each metadata change (Opus, Vorbis, FLAC).
    ogg_chain_on_metadata: bool = true,
    /// Use titles carried inside the source stream (Ogg/FLAC comments, ID3 in MP3/AAC), unless
    /// the metadata API or `updinfo` set one during the source's session (they win).
    inband_metadata: bool = true,
    /// ICY metadata interval in bytes (`icy-metaint`), MP3 and AAC only.
    metaint: usize = 16_000,
    /// Send ICY titles in Latin-1 for legacy radios (characters outside it transliterated:
    /// `ș`→`s`, `’`→`'`; others `?`). JSON and Ogg comments stay UTF-8.
    icy_latin1: bool = false,
    /// `icy-name` sent to listeners; overrides the source's `ice-name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    icy_name: Option<String> = None,
    /// `icy-genre`; overrides the source's `ice-genre`.
    #[serde(skip_serializing_if = "Option::is_none")]
    icy_genre: Option<String> = None,
    /// `icy-description`; overrides the source's `ice-description`.
    #[serde(skip_serializing_if = "Option::is_none")]
    icy_description: Option<String> = None,
    /// `icy-url` (station web site); overrides the source's `ice-url`. `http(s)://` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    icy_url: Option<String> = None,
    /// Whether a new source may replace the connected one (DJ handover) instead of being refused
    /// with `403`: `false`, `true` (its priority is the same or higher) or `"higher"`.
    takeover: Takeover = Takeover::Never,
    /// Listeners moved to a fallback move back up the chain as soon as a mount before it is
    /// live again (Icecast's `fallback-override`). Off: they stay on the fallback while it is
    /// live, until they reconnect. Applies to listeners that asked for this mount.
    fallback_override: bool = true,
    /// Relay a stream whose codec is not recognised, as opaque bytes (no burst alignment, no
    /// metadata). Off: such sources are refused.
    allow_unknown_format: bool = false,
    /// Serve listeners and the metadata channels over plain HTTP, HTTPS or both.
    transport: Transport = Transport::Any,
    /// Send clients that come over plain HTTP to HTTPS (`307`).
    redirect_to_https: RedirectToHttps = RedirectToHttps::Never,
    /// Accept Icecast-style `GET /admin/metadata?mode=updinfo` on this mount.
    allow_updinfo: bool = true,
    /// Origins allowed to read the JSON metadata channels from a browser. `["*"]`: any web
    /// site; `[]`: none. Otherwise exact origins such as `"https://radio.example.com"`.
    cors_origins: Vec<String> = vec!["*".to_owned()],
    /// Networks that may listen here and read the metadata channels. Empty: everybody. Not for
    /// sources, and not where the mount only plays as a fallback.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow_cidrs: Vec<Cidr> = Vec::new(),
    /// Networks that may not, also if `allow_cidrs` has them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deny_cidrs: Vec<Cidr> = Vec::new(),
    /// `public`, or `private`: listeners log in, and the mount is on no public list.
    access: Access = Access::Public,
}

/// Latency preset for a mount (spec "Delivery outputs" → latency).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LatencyProfile {
    /// Fast start, a couple of seconds behind live.
    #[default]
    Standard,
    /// Under a second of server-added delay, for talkback and monitoring.
    Low,
}

impl LatencyProfile {
    /// Default `burst` for this profile.
    pub const fn burst(self) -> Duration {
        match self {
            Self::Standard => Duration::from_secs(2),
            Self::Low => Duration::from_millis(500),
        }
    }

    /// Default `send_buffer` for this profile.
    pub const fn send_buffer(self) -> ByteSize {
        match self {
            Self::Standard => ByteSize::from_bytes(64 * 1024),
            Self::Low => ByteSize::from_bytes(32 * 1024),
        }
    }

    /// Default `notsent_lowat` for this profile.
    pub const fn notsent_lowat(self) -> ByteSize {
        match self {
            Self::Standard => ByteSize::from_bytes(16 * 1024),
            Self::Low => ByteSize::from_bytes(8 * 1024),
        }
    }

    /// Default `chunk_duration` for this profile.
    pub const fn chunk_duration(self) -> Duration {
        match self {
            // 100 ms (decided 2026-11-19, docs/BENCHMARKS.md): half the CPU of 50 ms, at
            // most 50 ms more delay. Kept after the network benchmark (2026-11-22, spec "Data path").
            Self::Standard => Duration::from_millis(100),
            Self::Low => Duration::from_millis(20),
        }
    }
}

/// What a mount is served over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// Plain HTTP and HTTPS.
    #[default]
    Any,
    /// HTTPS; plain HTTP is redirected (`redirect_to_https`) or refused.
    HttpsOnly,
    /// Plain HTTP.
    HttpOnly,
}

/// Which new source may replace the one on air. The priority belongs to the access token; a source
/// password counts as 50.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Takeover {
    /// `false`: none.
    #[default]
    Never,
    /// `true`: one with the same priority or a higher one.
    SameOrHigher,
    /// `"higher"`: one with a higher priority.
    Higher,
}

impl Serialize for Takeover {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Never => s.serialize_bool(false),
            Self::SameOrHigher => s.serialize_bool(true),
            Self::Higher => s.serialize_str("higher"),
        }
    }
}

impl<'de> Deserialize<'de> for Takeover {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Value;
        impl serde::de::Visitor<'_> for Value {
            type Value = Takeover;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("true, false or \"higher\"")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Takeover, E> {
                Ok(if v {
                    Takeover::SameOrHigher
                } else {
                    Takeover::Never
                })
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Takeover, E> {
                match v {
                    "higher" => Ok(Takeover::Higher),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(v), &self)),
                }
            }
        }
        d.deserialize_any(Value)
    }
}

/// Which clients of a mount are sent from plain HTTP to HTTPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectToHttps {
    /// None.
    #[default]
    Never,
    /// Browsers. Old radios that can't follow a redirect to HTTPS stay on HTTP.
    Browsers,
    /// All.
    Always,
}

/// Who may listen to a mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Anyone.
    #[default]
    Public,
    /// Listeners need a credential (spec "Listener authentication").
    Private,
}

/// Longest `icy_name` / `icy_genre` / `icy_description` / `icy_url`, in characters.
pub const MAX_ICY_TEXT: usize = 256;

/// Smallest and largest allowed `send_buffer`.
const SEND_BUFFER_RANGE: (ByteSize, ByteSize) = (
    ByteSize::from_bytes(4 * 1024),
    ByteSize::from_bytes(16 * 1024 * 1024),
);

/// Smallest and largest allowed `chunk_duration`.
const CHUNK_RANGE: (Duration, Duration) = (Duration::from_millis(5), Duration::from_secs(1));

/// One mount with every setting resolved. Serialised flat, the way a `[[mount]]` table is
/// written; it is never deserialised directly (the file goes through `RawMount`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MountConfig {
    /// Path such as `/live`.
    pub path: String,
    /// Environment variable holding this mount's source password. When unset (or the variable
    /// is empty at runtime) the mount accepts no sources: secure by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_password_env: Option<String>,
    /// Environment variable holding a password that may update metadata on this mount but
    /// cannot publish audio (spec "Sending metadata").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_password_env: Option<String>,
    /// Mount to move listeners to when the source drops. Chains are allowed (`/a → /b → /c`),
    /// loops are rejected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    #[serde(flatten)]
    pub settings: MountSettings,
    /// How listeners log in to a private mount.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub auth: Vec<AuthMethod>,
    /// `false`: listen keys, and only those, are also taken over plain HTTP, where anybody on the
    /// way can read them. For old radios.
    #[serde(skip_serializing_if = "std::clone::Clone::clone")]
    pub require_tls: bool,
    /// Streams that one user may play at once, unless their token or the backend says otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u32>,
    /// Who goes when it is more.
    #[serde(skip_serializing_if = "OnLimit::is_default")]
    pub on_limit: OnLimit,
    /// Users are counted together with those of the other mounts in the same group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_group: Option<String>,
    /// A stream ends when the token or listen key that it came with expires.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub enforce_expiry: bool,
    /// What listeners hear who are refused: `401`, or a public mount.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_denied: Option<String>,
    /// The same for users with too many streams: `429`, or a public mount.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_too_many: Option<String>,
    /// How long somebody without a login may listen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<Duration>,
    /// After how long the same player at the same address may do so again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_every: Option<Duration>,
    /// The users of a private mount.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic: Option<BasicConfig>,
    /// Who decides about the listeners of a private mount, if this server doesn't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback: Option<CallbackConfig>,
    /// Pulls the stream from another server while no encoder publishes here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayConfig>,
}

impl RawMount {
    /// A private mount doesn't get `cors_origins = ["*"]` from `[defaults.mount]` or the built-in
    /// default.
    fn without_open_cors(mut self, defaults: &MountLayer) -> Self {
        let access = self.access.or(defaults.access).unwrap_or_default();
        let inherited = defaults.cors_origins.as_ref();
        let open = inherited.is_none_or(|list| list.iter().any(|o| o == "*"));
        if access == Access::Private && self.cors_origins.is_none() && open {
            self.cors_origins = Some(Vec::new());
        }
        self
    }
}

/// The file as written, before inheritance.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    server: ServerConfig,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    api: ApiConfig,
    #[serde(default)]
    audit: AuditConfig,
    #[serde(default)]
    statistics: StatisticsConfig,
    #[serde(default)]
    sessions: SessionsConfig,
    #[serde(default)]
    tls: TlsConfig,
    listener_tokens: Option<ListenerTokensConfig>,
    #[serde(default, rename = "tier")]
    tiers: Vec<TierConfig>,
    #[serde(default, rename = "webhook")]
    webhooks: Vec<WebhookConfig>,
    #[serde(default)]
    listen: Vec<ListenConfig>,
    #[serde(default)]
    defaults: RawDefaults,
    #[serde(default, rename = "mount")]
    mounts: Vec<RawMount>,
}

/// `[defaults]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaults {
    #[serde(default)]
    mount: MountLayer,
}

/// Something worth telling the operator that does not stop the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A secret is neither in the environment nor in the secrets file, or empty.
    SecretUnset { purpose: String, var: String },
    /// A secret is weak. The value itself is never included.
    WeakPassword {
        purpose: String,
        var: String,
        reason: &'static str,
    },
    /// A relay's password is not in the environment, or empty: it logs in without one.
    RelayPasswordUnset { mount: String, var: String },
    /// The secret for `[tls.acme.dns]` is not in the environment, or empty: no certificate.
    DnsSecretUnset { var: String },
    /// A relay sends its password unencrypted.
    RelayPasswordInClear { mount: String },
    /// A public listen port that a proxied Cloudflare record cannot reach.
    CloudflarePort { addr: std::net::SocketAddr },
    /// Everybody in the mount's `allow_cidrs` is in its `deny_cidrs` too.
    MountForNobody { mount: String },
    /// Listeners of a private mount need HTTPS, and no `[[listen]]` block for listeners has it.
    PrivateWithoutHttps { mount: String },
    /// A private mount takes listen keys over plain HTTP.
    KeysOverHttp { mount: String },
    /// The secret for a mount's backend is not in the environment: questions go without it.
    CallbackSecretUnset { mount: String, var: String },
    /// The secret of a webhook is not in the environment: it is told nothing.
    WebhookSecretUnset { webhook: String, var: String },
    /// A webhook is for mounts that there aren't.
    WebhookWithoutMount { webhook: String, mounts: String },
    /// Everybody gets in while the mount's backend doesn't answer.
    CallbackFailsOpen { mount: String },
    /// A private mount with Icecast's callback format takes every login over plain HTTP.
    LoginsOverHttp { mount: String },
    /// Who comes without a login hears another mount, and is never asked for one.
    LoginNotAskedFor { mount: String },
    /// Two signing keys for different mounts, whose users are counted together.
    SharedUsers { keys: (String, String) },
    /// The mount's name ends like an endpoint of the REST API.
    MountLikeEndpoint { mount: String },
    /// Every client may name any address as its own in forwarding headers.
    TrustsEveryone { listen: String },
    /// `[tls]` has certificates, but no `[[listen]]` block uses TLS.
    UnusedCertificates,
    /// The ACME authority connects to this port, and no open `[[listen]]` block is on it.
    AcmeUnreachable { port: u16 },
    /// No `[[listen]]` block serves this role, so that part of the server is unreachable.
    RoleUnserved { role: Role },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretUnset { purpose, var } => {
                let var = shown_var(var);
                write!(f, "{purpose}: {var} is not set (as an environment variable or in server.secrets_file)")
            }
            Self::WeakPassword {
                purpose,
                var,
                reason,
            } => write!(f, "{purpose} ({}) is weak: {reason}", shown_var(var)),
            Self::RelayPasswordUnset { mount, var } => write!(
                f,
                "mount {mount} relay password: the environment variable {} is not set; the relay will not log in",
                shown_var(var)
            ),
            Self::DnsSecretUnset { var } => write!(
                f,
                "tls.acme.dns secret: the environment variable {} is not set; there will be no certificate",
                shown_var(var)
            ),
            Self::RelayPasswordInClear { mount } => write!(
                f,
                "mount {mount}: the relay sends its password unencrypted; use an https:// URL if the server has one"
            ),
            Self::CloudflarePort { addr } => write!(
                f,
                "listen address {addr}: Cloudflare does not proxy port {}; behind a proxied \
                 record use 80, 443, 8080 or 8443",
                addr.port()
            ),
            Self::MountForNobody { mount } => write!(
                f,
                "mount {mount}: deny_cidrs has everybody that allow_cidrs lets in, so nobody can listen"
            ),
            Self::PrivateWithoutHttps { mount } => write!(
                f,
                "mount {mount} is private, which needs HTTPS: no [[listen]] block for listeners has tls or a trusted proxy, so only this machine can listen"
            ),
            Self::KeysOverHttp { mount } => write!(
                f,
                "mount {mount}: require_tls = false lets listen keys in over plain HTTP, where anybody on the way can read them; give each old radio a key of its own, for this mount only"
            ),
            Self::CallbackSecretUnset { mount, var } => write!(
                f,
                "mount {mount} callback secret: the environment variable {} is not set; the backend will be asked without it",
                shown_var(var)
            ),
            Self::WebhookSecretUnset { webhook, var } => write!(
                f,
                "webhook {webhook}: the environment variable {} is not set; without the secret nothing is sent",
                shown_var(var)
            ),
            Self::WebhookWithoutMount { webhook, mounts } => {
                write!(f, "webhook {webhook}: there is no mount {mounts}")
            }
            Self::CallbackFailsOpen { mount } => write!(
                f,
                "mount {mount}: callback_fail = \"allow\" lets everybody in while the backend doesn't answer"
            ),
            Self::LoginsOverHttp { mount } => write!(
                f,
                "mount {mount}: require_tls = false takes names and passwords over plain HTTP, where anybody on the way can read them; that is for old radios, everybody else should get https:// links"
            ),
            Self::LoginNotAskedFor { mount } => write!(
                f,
                "mount {mount}: with on_denied or preview nobody is asked for a user name and password, and most players send those only when asked; links with a ticket or token work"
            ),
            Self::SharedUsers { keys: (a, b) } => write!(
                f,
                "listener_tokens: keys {a} and {b} sign for different mounts; if those belong to two stations, give each its own user_group, or a user of one counts as the user of the other with the same ID"
            ),
            Self::MountLikeEndpoint { mount } => write!(
                f,
                "mount {mount}: its name ends like a part of the REST API, where its path is /api/v1/mounts{mount}/- (with /- at the end)"
            ),
            Self::TrustsEveryone { listen } => write!(
                f,
                "listen address {listen}: trusted_proxies covers every address, so any client can claim to be another one (lockout and per-IP limits don't hold)"
            ),
            Self::UnusedCertificates => f.write_str(
                "[tls] has certificates, but no [[listen]] block has tls = \"on\" or \"auto\": they are not used",
            ),
            Self::AcmeUnreachable { port } => write!(
                f,
                "[tls.acme]: the certificate authority connects to port {port}, and no [[listen]] block open to everyone answers {} there; this works only if a router or proxy passes that port on to one that does",
                if *port == 80 { "plain HTTP" } else { "HTTPS" }
            ),
            Self::RoleUnserved { role } => {
                write!(
                    f,
                    "no [[listen]] block has the {role:?} role",
                    role = role.to_string()
                )
            }
        }
    }
}

/// Endings of a mount's path that the REST API would read as something else (`cmx-api` has the same
/// list).
pub const ENDPOINT_NAMES: [&str; 4] = ["/source", "/listeners", "/history", "/-"];

/// Ports Cloudflare proxies on HTTP(S) records (spec "Deploying behind Cloudflare").
const CLOUDFLARE_PORTS: &[u16] = &[
    80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880,
];

impl Config {
    /// Cloudflare's ranges from `[server] cloudflare_ips_file`, if any listener uses the
    /// `"cloudflare"` preset; `Ok(None)` otherwise. Read at startup (and on reload).
    pub fn cloudflare_ips(&self) -> Result<Option<Vec<Cidr>>, ConfigError> {
        let used = self.listen.iter().any(|l| {
            l.trusted(&self.server.trusted_proxies)
                .contains(&TrustedProxy::Cloudflare)
        });
        match (&self.server.cloudflare_ips_file, used) {
            (Some(path), true) => read_cidr_file(path)
                .map(Some)
                .map_err(|e| ConfigError::Invalid(format!("server.cloudflare_ips_file: {e}"))),
            _ => Ok(None),
        }
    }

    /// Everybody in `limits.deny_cidrs` and its file. Read at startup and on reload.
    pub fn denied(&self) -> Result<Networks, ConfigError> {
        let mut all = self.limits.deny_cidrs.clone();
        if let Some(path) = &self.limits.deny_cidrs_file {
            let more = net::read_networks(path)
                .map_err(|e| ConfigError::Invalid(format!("limits.deny_cidrs_file: {e}")))?;
            all.extend(more);
        }
        Ok(all.into_iter().collect())
    }

    /// True if any listener speaks TLS, so that the certificates are needed.
    pub fn uses_tls(&self) -> bool {
        self.listen.iter().any(|l| l.tls != Tls::Off)
    }

    /// The port to send a client of `listen` to for HTTPS: `tls.public_port`, else the same port if
    /// it speaks TLS, else that of the first listener that does.
    pub fn https_port(&self, listen: &ListenConfig) -> Option<u16> {
        let port = |l: &ListenConfig| match l.address {
            ListenAddress::Tcp(addr) if l.tls != Tls::Off => Some(addr.port()),
            _ => None,
        };
        let mut public = self.listen.iter().filter(|l| l.has(Role::Listeners));
        self.tls
            .public_port
            .or_else(|| port(listen))
            .or_else(|| public.find_map(port))
    }

    /// Reads and validates a config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    /// Parses and validates config text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = from_toml(text)?;
        let limits = raw.limits;
        let mounts = raw
            .mounts
            .into_iter()
            .map(|m| {
                m.without_open_cors(&raw.defaults.mount)
                    .resolve(&raw.defaults.mount, &limits)
            })
            .collect();
        let mut listen = raw.listen;
        for (i, l) in listen.iter_mut().enumerate() {
            for name in &mut l.hostnames {
                *name = net::normalize_hostname(name).ok_or_else(|| {
                    ConfigError::Invalid(format!("listen[{i}]: {name:?} is not a host name"))
                })?;
            }
        }
        let mut tls = raw.tls;
        for (name, age) in std::mem::take(&mut tls.hsts) {
            let host = net::normalize_hostname(&name).filter(|h| !h.starts_with("*."));
            let host = host.ok_or_else(|| {
                ConfigError::Invalid(format!("tls.hsts: {name:?} is not a single host name"))
            })?;
            tls.hsts.insert(host, age);
        }
        for name in tls.acme.iter_mut().flat_map(|a| &mut a.domains) {
            let host =
                net::normalize_hostname(name).filter(|h| h.parse::<std::net::IpAddr>().is_err());
            *name = host.ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "tls.acme: {name:?} is not a host name (IP addresses can't be requested)"
                ))
            })?;
        }
        let config = Self {
            server: raw.server,
            limits,
            api: raw.api,
            audit: raw.audit,
            statistics: raw.statistics,
            sessions: raw.sessions,
            tls,
            listener_tokens: raw.listener_tokens,
            tiers: raw.tiers,
            webhooks: raw.webhooks,
            listen,
            mounts,
        };
        config.validate()?;
        Ok(config)
    }

    /// The resolved config as TOML, with every inherited value written out.
    pub fn to_effective_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string(self)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        if let Some(problem) = self
            .tls
            .problem()
            .or_else(|| self.audit.problem())
            .or_else(|| self.statistics.problem())
            .or_else(|| self.sessions.problem())
            .or_else(|| self.webhook_problem())
        {
            return invalid(problem);
        }
        for (name, path) in [
            ("state_dir", &self.server.state_dir),
            ("control_socket", &self.server.control_socket),
        ] {
            if path.as_ref().is_some_and(|p| !p.is_absolute()) {
                return invalid(format!("server.{name} must be an absolute path"));
            }
        }
        self.validate_listen()?;
        for (purpose, var) in self.secret_env_vars() {
            if !is_env_name(var) {
                // Not echoed: it may be the password itself.
                return invalid(format!(
                    "{purpose}: the value is the name of a secret, and this one is not an environment variable name (letters, digits and _, not starting with a digit)"
                ));
            }
        }
        if let Some(w) = self.server.workers
            && !(1..=MAX_WORKERS).contains(&w)
        {
            return invalid(format!(
                "server.workers must be 1 to {MAX_WORKERS}, not {w}"
            ));
        }
        // `server.name` is sent as the `icy-name` header when a mount sets none.
        if let Some(problem) = icy_text_problem(&self.server.name) {
            return invalid(format!("server.name {problem}"));
        }
        for (key, value) in [
            ("admin_contact", &self.server.admin_contact),
            ("location", &self.server.location),
        ] {
            if let Some(problem) = value.as_deref().and_then(icy_text_problem) {
                return invalid(format!("server.{key} {problem}"));
            }
        }
        if self.limits.max_connections > MAX_CONNECTIONS {
            return invalid(format!(
                "limits.max_connections ({}) is above the most supported ({MAX_CONNECTIONS})",
                self.limits.max_connections
            ));
        }
        if self.limits.max_connections < self.limits.max_listeners {
            return invalid(format!(
                "limits.max_connections ({}) must be at least limits.max_listeners ({})",
                self.limits.max_connections, self.limits.max_listeners
            ));
        }
        let l = &self.limits;
        for (key, value, (least, most)) in [
            ("header_timeout", l.header_timeout, HEADER_TIMEOUT_RANGE),
            (
                "source_idle_timeout",
                l.source_idle_timeout,
                SOURCE_TIMEOUT_RANGE,
            ),
            (
                "source_no_audio_timeout",
                l.source_no_audio_timeout,
                SOURCE_TIMEOUT_RANGE,
            ),
            ("auth_failure_window", l.auth_failure_window, AUTH_RANGE),
            ("auth_lockout", l.auth_lockout, AUTH_RANGE),
        ] {
            if value < least || value > most {
                return invalid(format!(
                    "limits.{key} ({value}) must be between {least} and {most}"
                ));
            }
        }
        let mut seen = HashSet::new();
        for mount in &self.mounts {
            let path = &mount.path;
            let s = &mount.settings;
            if !path.starts_with('/') || path.len() < 2 {
                return invalid(format!(
                    "mount path {path:?} must start with '/' and have a name"
                ));
            }
            if let Err(e) = crate::path::check_path(path) {
                return invalid(format!("mount path {path:?}: {e}"));
            }
            if let Some(reason) = crate::path::reserved_reason(path) {
                return invalid(format!("mount path {path:?} {reason}"));
            }
            if !seen.insert(path.as_str()) {
                return invalid(format!("duplicate mount {path}"));
            }
            if s.metaint < METAINT_RANGE.0 || s.metaint > METAINT_RANGE.1 {
                return invalid(format!(
                    "{path}: metaint must be between {} and {}",
                    METAINT_RANGE.0, METAINT_RANGE.1
                ));
            }
            if s.buffer.is_zero() {
                return invalid(format!("{path}: buffer must be greater than 0s"));
            }
            if s.buffer > MAX_BUFFER {
                return invalid(format!(
                    "{path}: buffer ({}) must be at most {MAX_BUFFER}: it is kept in memory, and a source can fill it at 1.25 MB per second",
                    s.buffer
                ));
            }
            if s.burst > s.buffer {
                return invalid(format!(
                    "{path}: burst ({}) must not exceed buffer ({})",
                    s.burst, s.buffer
                ));
            }
            if s.chunk_duration < CHUNK_RANGE.0 || s.chunk_duration > CHUNK_RANGE.1 {
                return invalid(format!(
                    "{path}: chunk_duration ({}) must be between {} and {}",
                    s.chunk_duration, CHUNK_RANGE.0, CHUNK_RANGE.1
                ));
            }
            if s.chunk_duration > s.buffer {
                return invalid(format!(
                    "{path}: chunk_duration ({}) must not exceed buffer ({})",
                    s.chunk_duration, s.buffer
                ));
            }
            if s.send_buffer < SEND_BUFFER_RANGE.0 || s.send_buffer > SEND_BUFFER_RANGE.1 {
                return invalid(format!(
                    "{path}: send_buffer ({}) must be between {} and {}",
                    s.send_buffer, SEND_BUFFER_RANGE.0, SEND_BUFFER_RANGE.1
                ));
            }
            if s.notsent_lowat.as_bytes() == 0 || s.notsent_lowat > s.send_buffer {
                return invalid(format!(
                    "{path}: notsent_lowat ({}) must be greater than 0 and at most send_buffer ({})",
                    s.notsent_lowat, s.send_buffer
                ));
            }
            if s.metadata_rate_limit > MAX_RATE_LIMIT {
                return invalid(format!(
                    "{path}: metadata_rate_limit ({}) must be at most {MAX_RATE_LIMIT}",
                    s.metadata_rate_limit
                ));
            }
            if s.max_lag_skips == 0 {
                return invalid(format!("{path}: max_lag_skips must be at least 1"));
            }
            // Spec "Receiving metadata": private mounts never use `*`, so a page on any site
            // can't read a premium stream's now-playing with a listener's credentials.
            if s.access == Access::Private && s.cors_origins.iter().any(|o| o == "*") {
                return invalid(format!(
                    "{path}: a private mount can't allow every origin (cors_origins = [\"*\"]); list the allowed origins or set []"
                ));
            }
            for (field, value) in [
                ("icy_name", &s.icy_name),
                ("icy_genre", &s.icy_genre),
                ("icy_description", &s.icy_description),
                ("icy_url", &s.icy_url),
            ] {
                if let Some(value) = value
                    && let Some(problem) = icy_text_problem(value)
                {
                    return invalid(format!("{path}: {field} {problem}"));
                }
            }
            if let Some(url) = &s.icy_url
                && (!(url.starts_with("https://") || url.starts_with("http://"))
                    || url.contains(' '))
            {
                return invalid(format!(
                    "{path}: icy_url {url:?} must be an http:// or https:// URL"
                ));
            }
            validate_cors(path, &s.cors_origins)?;
            if s.redirect_to_https != RedirectToHttps::Never {
                if s.transport == Transport::HttpOnly {
                    return invalid(format!(
                        "{path}: redirect_to_https can't be used with transport = \"http_only\""
                    ));
                }
                if self.listen.iter().all(|l| self.https_port(l).is_none()) {
                    return invalid(format!(
                        "{path}: redirect_to_https needs a [[listen]] block with the listeners role and tls, or tls.public_port if a proxy does the TLS"
                    ));
                }
            }
            if s.max_listeners > self.limits.max_listeners {
                return invalid(format!(
                    "{path}: max_listeners ({}) exceeds limits.max_listeners ({})",
                    s.max_listeners, self.limits.max_listeners
                ));
            }
        }
        for mount in &self.mounts {
            if let Some(fb) = &mount.fallback
                && (fb == &mount.path || !seen.contains(fb.as_str()))
            {
                return invalid(format!(
                    "{}: fallback {fb} must be another configured mount",
                    mount.path
                ));
            }
        }
        for mount in &self.mounts {
            self.check_fallback_chain(mount)?;
        }
        self.validate_access()?;
        self.validate_relays()
    }

    fn validate_listen(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        if self.listen.is_empty() {
            return invalid(
                "at least one [[listen]] block is required, e.g. [[listen]] address = \"0.0.0.0:8080\""
                    .into(),
            );
        }
        for (i, l) in self.listen.iter().enumerate() {
            let at = format!("listen[{i}] ({})", l.address);
            if l.roles.is_empty() {
                return invalid(format!("{at}: roles must not be empty"));
            }
            let unique: HashSet<_> = l.roles.iter().collect();
            if unique.len() != l.roles.len() {
                return invalid(format!("{at}: a role is listed twice"));
            }
            let unix = matches!(l.address, ListenAddress::Unix(_));
            if l.tls != Tls::Off && unix {
                return invalid(format!(
                    "{at}: tls needs a TCP address; the proxy behind a Unix socket does the TLS"
                ));
            }
            if l.tls != Tls::Off && self.tls.certificates.is_empty() && self.tls.acme.is_none() {
                return invalid(format!(
                    "{at}: tls needs a certificate: add a [[tls.certificate]] block with cert and key, or [tls.acme]"
                ));
            }
            if let ListenAddress::Unix(path) = &l.address {
                let len = path.as_os_str().len();
                if len > MAX_UNIX_PATH {
                    return invalid(format!(
                        "{at}: a Unix socket path can have {MAX_UNIX_PATH} bytes, this one has {len}"
                    ));
                }
            }
            let trusted = l.trusted(&self.server.trusted_proxies);
            if unix && !l.allow_cidrs.is_empty() {
                return invalid(format!(
                    "{at}: allow_cidrs needs a TCP address; a Unix socket has no IP peer"
                ));
            }
            if unix && trusted.iter().any(|t| *t != TrustedProxy::Unix) {
                return invalid(format!(
                    "{at}: a Unix socket has no IP peer; use trusted_proxies = [\"unix\"] to believe its peers' forwarding headers"
                ));
            }
            if !unix && trusted.contains(&TrustedProxy::Unix) {
                return invalid(format!(
                    "{at}: \"unix\" in trusted_proxies is for Unix-socket listeners"
                ));
            }
            if l.require_trusted_proxy && (unix || trusted.is_empty()) {
                return invalid(format!(
                    "{at}: require_trusted_proxy needs a TCP listener with trusted_proxies"
                ));
            }
            if l.proxy_protocol != ProxyProtocol::Off && trusted.is_empty() {
                return invalid(format!(
                    "{at}: proxy_protocol needs trusted_proxies: the load balancer's address, or \"unix\" on a Unix socket"
                ));
            }
            if trusted.contains(&TrustedProxy::Cloudflare)
                && self.server.cloudflare_ips_file.is_none()
            {
                return invalid(format!(
                    "{at}: the \"cloudflare\" preset needs [server] cloudflare_ips_file"
                ));
            }
            for (j, other) in self.listen.iter().enumerate().skip(i + 1) {
                let clash = match (&l.address, &other.address) {
                    (ListenAddress::Tcp(a), ListenAddress::Tcp(b)) => net::tcp_binds_clash(*a, *b),
                    (ListenAddress::Unix(a), ListenAddress::Unix(b)) => a == b,
                    _ => false,
                };
                if clash {
                    return invalid(format!(
                        "{at} and listen[{j}] ({}) would bind the same socket",
                        other.address
                    ));
                }
            }
        }
        Ok(())
    }

    /// Follows the fallback chain from `start`, rejecting loops such as `/a → /b → /a`.
    fn check_fallback_chain(&self, start: &MountConfig) -> Result<(), ConfigError> {
        let mut visited = vec![start.path.as_str()];
        let mut next = start.fallback.as_deref();
        while let Some(path) = next {
            if visited.contains(&path) {
                visited.push(path);
                return Err(ConfigError::Invalid(format!(
                    "fallback loop: {}",
                    visited.join(" -> ")
                )));
            }
            visited.push(path);
            next = self.mount(path).and_then(|m| m.fallback.as_deref());
        }
        Ok(())
    }

    /// Looks up a configured mount by path.
    pub fn mount(&self, path: &str) -> Option<&MountConfig> {
        self.mounts.iter().find(|m| m.path == path)
    }

    /// Every environment variable the config names as a secret, with what it is for
    /// (e.g. `("mount /live source password", "CMX_SOURCE_LIVE")`). Values are never read here.
    pub fn secret_env_vars(&self) -> Vec<(String, &str)> {
        let mut vars = Vec::new();
        if let Some(var) = self.server.admin_password_env.as_deref() {
            vars.push(("admin password".to_owned(), var));
        }
        for mount in &self.mounts {
            if let Some(var) = mount.source_password_env.as_deref() {
                vars.push((format!("mount {} source password", mount.path), var));
            }
            if let Some(var) = mount.metadata_password_env.as_deref() {
                vars.push((format!("mount {} metadata password", mount.path), var));
            }
            for (_, var) in mount.users() {
                vars.push((format!("mount {} listener password", mount.path), var));
            }
        }
        vars
    }

    /// Problems worth reporting that do not make the config invalid. `env` looks up a secret
    /// by name (injected so tests need not touch the process environment).
    /// Secret values are inspected for strength but never copied into a warning.
    pub fn warnings(&self, env: impl Fn(&str) -> Option<String>) -> Vec<Warning> {
        let mut out = Vec::new();
        for (purpose, var) in self.secret_env_vars() {
            match env(var).filter(|v| !v.is_empty()) {
                None => out.push(Warning::SecretUnset {
                    purpose,
                    var: var.to_owned(),
                }),
                // A hash doesn't tell how strong its password is.
                Some(value) if value.starts_with(PREFIX) => {}
                Some(value) => {
                    if let Some(reason) = weakness(&value) {
                        out.push(Warning::WeakPassword {
                            purpose,
                            var: var.to_owned(),
                            reason,
                        });
                    }
                }
            }
        }
        self.sent_secret_warnings(&env, &mut out);
        for l in &self.listen {
            if let ListenAddress::Tcp(addr) = l.address
                && l.has(Role::Listeners)
                && !addr.ip().is_loopback()
                && !CLOUDFLARE_PORTS.contains(&addr.port())
            {
                out.push(Warning::CloudflarePort { addr });
            }
        }
        for l in &self.listen {
            let everyone = l
                .trusted(&self.server.trusted_proxies)
                .iter()
                .any(|t| matches!(t, TrustedProxy::Net(c) if c.is_everything()));
            if everyone {
                out.push(Warning::TrustsEveryone {
                    listen: l.address.to_string(),
                });
            }
        }
        for m in &self.mounts {
            let like = |end: &str| m.path.len() > end.len() && m.path.ends_with(end);
            if ENDPOINT_NAMES.iter().any(|e| like(e)) {
                out.push(Warning::MountLikeEndpoint {
                    mount: m.path.clone(),
                });
            }
        }
        for m in &self.mounts {
            let (allow, deny) = (&m.settings.allow_cidrs, &m.settings.deny_cidrs);
            if !allow.is_empty() && allow.iter().all(|a| deny.iter().any(|d| d.covers(a))) {
                out.push(Warning::MountForNobody {
                    mount: m.path.clone(),
                });
            }
        }
        self.denied_warnings(&mut out);
        if let Some((a, b)) = self.shared_users() {
            out.push(Warning::SharedUsers {
                keys: (a.to_owned(), b.to_owned()),
            });
        }
        if !self.has_https_for_listeners() {
            for m in self.mounts.iter().filter(|m| m.is_private()) {
                // Radios can come all the same.
                let over_http = |a: &AuthMethod| {
                    *a == AuthMethod::Key || *a == AuthMethod::Callback && m.asks_over_http()
                };
                if m.require_tls || !m.auth.iter().all(over_http) {
                    out.push(Warning::PrivateWithoutHttps {
                        mount: m.path.clone(),
                    });
                }
            }
        }
        for m in self
            .mounts
            .iter()
            .filter(|m| !m.require_tls && m.takes(AuthMethod::Key))
        {
            out.push(Warning::KeysOverHttp {
                mount: m.path.clone(),
            });
        }
        let any = !self.tls.certificates.is_empty() || self.tls.acme.is_some();
        if !self.uses_tls() && any {
            out.push(Warning::UnusedCertificates);
        } else if let Some(acme) = &self.tls.acme {
            let (port, without) = match acme.challenge {
                AcmeChallenge::Http01 => (80, Tls::On),
                AcmeChallenge::TlsAlpn01 => (443, Tls::Off),
                // Nobody connects.
                AcmeChallenge::Dns01 => (0, Tls::On),
            };
            // Open to the authority, which connects from anywhere.
            let reachable = self.listen.iter().any(|l| {
                matches!(l.address, ListenAddress::Tcp(a) if a.port() == port)
                    && l.tls != without
                    && l.allow_cidrs.is_empty()
                    && !l.require_trusted_proxy
            });
            if !reachable && port != 0 {
                out.push(Warning::AcmeUnreachable { port });
            }
        }
        for role in [Role::Listeners, Role::Sources] {
            if !self.listen.iter().any(|l| l.has(role)) {
                out.push(Warning::RoleUnserved { role });
            }
        }
        out
    }
}

/// Why an `icy-*` header value is unusable, or `None` if it is fine.
fn icy_text_problem(value: &str) -> Option<String> {
    if value.trim().is_empty() {
        Some("must not be empty (leave it out instead)".into())
    } else if value.chars().any(char::is_control) {
        Some("must not contain control characters or line breaks".into())
    } else if value.chars().count() > MAX_ICY_TEXT {
        Some(format!("is longer than {MAX_ICY_TEXT} characters"))
    } else {
        None
    }
}

/// Checks `cors_origins`: `["*"]`, `[]`, or exact `scheme://host[:port]` origins.
fn validate_cors(path: &str, origins: &[String]) -> Result<(), ConfigError> {
    let invalid = |msg: String| Err(ConfigError::Invalid(msg));
    if origins.iter().any(|o| o == "*") {
        if origins.len() > 1 {
            return invalid(format!(
                "{path}: cors_origins: \"*\" already allows every origin; list it alone"
            ));
        }
        return Ok(());
    }
    for origin in origins {
        if !is_origin(origin) {
            return invalid(format!(
                "{path}: cors_origins: {origin:?} is not an origin (use e.g. \"https://radio.example.com\" with no path)"
            ));
        }
    }
    Ok(())
}

/// True for an exact web origin: `http(s)://` + host name or IP + optional port, lowercase,
/// no path, query or trailing slash.
fn is_origin(text: &str) -> bool {
    let Some(rest) = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"))
    else {
        return false;
    };
    if rest.is_empty() || rest != rest.to_ascii_lowercase() {
        return false;
    }
    // `rfind(':')` is a char boundary (ASCII); a bracketed IPv6 host without port ends in `]`.
    let (host, port) = match rest.rfind(':') {
        Some(i) if !rest.ends_with(']') => (&rest[..i], Some(&rest[i + 1..])),
        _ => (rest, None),
    };
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|p| p > 0)
    });
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => {
            host.parse::<std::net::Ipv4Addr>().is_ok()
                || (!host.starts_with("*.") && net::normalize_hostname(host).is_some())
        }
    };
    port_ok && host_ok
}

fn default_name() -> String {
    "Castomatrix".into()
}
/// Most listener threads `server.workers` accepts.
pub const MAX_WORKERS: usize = 1024;
/// Most listener threads by default, however many cores there are. Measured 2026-12-24
/// (`docs/BENCHMARKS.md`): at 15,000 loopback listeners one used 62% of a core, two 69%, four and
/// eight about 110% for the same delivery; two leave a second core of headroom.
pub const DEFAULT_MAX_WORKERS: usize = 2;

/// Listener threads when `server.workers` is not set: one per core the process may use, at most
/// [`DEFAULT_MAX_WORKERS`].
pub fn default_workers(cores: usize) -> usize {
    cores.clamp(1, DEFAULT_MAX_WORKERS)
}

fn default_max_listeners() -> usize {
    10_000
}
/// Shortest timeout that still lets a client on a slow link send anything.
const HEADER_TIMEOUT_RANGE: (Duration, Duration) =
    (Duration::from_millis(100), Duration::from_secs(300));
const SOURCE_TIMEOUT_RANGE: (Duration, Duration) =
    (Duration::from_millis(100), Duration::from_secs(86_400));
/// Counting wrong logins, and the lockout after them.
const AUTH_RANGE: (Duration, Duration) =
    (Duration::from_millis(1), Duration::from_secs(30 * 86_400));
/// A title held back longer than this would be of no use.
const MAX_RATE_LIMIT: Duration = Duration::from_secs(3600);

/// `metaint` accepted: blocks closer than this would be mostly metadata; players give up on
/// streams without one for long.
const METAINT_RANGE: (usize, usize) = (256, 1024 * 1024);

/// Longest Unix socket path Linux takes (`sun_path` is 108 bytes with the final NUL).
const MAX_UNIX_PATH: usize = 107;

/// Longest `buffer`.
const MAX_BUFFER: Duration = Duration::from_secs(300);

/// Highest `limits.max_connections` accepted: far above what one process can serve, and far
/// below what the connection semaphore can hold.
pub const MAX_CONNECTIONS: usize = 10_000_000;

fn default_max_connections() -> usize {
    20_000
}
fn default_header_timeout() -> Duration {
    Duration::from_secs(5)
}
/// Encoders may send a track's cover art before its audio, no faster than audio.
fn default_source_no_audio_timeout() -> Duration {
    Duration::from_secs(60)
}
fn default_source_idle_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_auth_max_failures() -> u32 {
    5
}
fn default_auth_window() -> Duration {
    Duration::from_secs(600)
}
fn default_connections_per_ip() -> u32 {
    500
}
fn default_new_connections_per_ip() -> u32 {
    50
}
fn default_max_push_per_ip() -> usize {
    // A browser opens one per tab; room for a household or a small office behind one NAT.
    32
}
fn default_auth_lockout() -> Duration {
    Duration::from_secs(600)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../../castomatrix.example.toml");

    const LISTEN: &str = "[[listen]]\naddress = \"127.0.0.1:8080\"\n";

    fn parse(body: &str) -> Result<Config, ConfigError> {
        Config::parse(&format!("{LISTEN}{body}"))
    }

    fn err(body: &str) -> String {
        // Message plus cause, as an error reporter would print it.
        let e = parse(body).unwrap_err();
        match std::error::Error::source(&e) {
            Some(cause) => format!("{e}: {cause}"),
            None => e.to_string(),
        }
    }

    #[test]
    fn workers_are_optional_and_bounded() {
        assert_eq!(parse("").unwrap().server.workers, None);
        assert_eq!(
            parse("[server]\nworkers = 2\n").unwrap().server.workers,
            Some(2)
        );
        for bad in ["0", "1025"] {
            let e = err(&format!("[server]\nworkers = {bad}\n"));
            assert!(e.contains("server.workers must be 1 to 1024"), "{e}");
        }
        let e = err("[server]\nworkers = -1\n");
        assert!(e.contains("line 4") && e.contains("usize"), "{e}");
        // Unset stays unset in the effective config: the default depends on the machine.
        let text = parse("").unwrap().to_effective_toml().unwrap();
        assert!(!text.contains("workers"), "{text}");
    }

    #[test]
    fn default_workers_follow_the_cores_up_to_two() {
        for (cores, workers) in [(0, 1), (1, 1), (2, 2), (3, 2), (4, 2), (28, 2), (256, 2)] {
            assert_eq!(default_workers(cores), workers, "{cores} cores");
        }
    }

    /// A password typed where it doesn't belong must not reach the terminal or the journal.
    #[test]
    fn errors_and_warnings_never_quote_a_misplaced_password() {
        for body in [
            "[[mount]]\npath = \"/a\"\nsource_password = 'SuperSecretPw123'\n",
            "[[mount]]\npath = \"/a\"\nsource_password_env = 'SuperSecretPw123!'\n",
            "[[mount]]\npath = \"/a\"\nsource_password_env = SuperSecretPw123\n",
            "[[mount]]\npath = \"/a\"\nsource_password_env = ['SuperSecretPw123']\n",
            "[server]\nadmin_password_env = 'SuperSecretPw123 x'\n",
            "[server]\nadmin_password_env = 'A=SuperSecretPw123'\n",
            "[server]\nadmin_password_env = ''\n",
        ] {
            let e = err(body);
            assert!(!e.contains("SecretPw"), "{e}");
        }
        let e = err("[[mount]]\npath = \"/a\"\nsource_password_env = 8675309\n");
        assert!(!e.contains("8675309") && e.contains("line "), "{e}");
        // One that could be a name: not shown in full.
        let c =
            parse("[[mount]]\npath = \"/a\"\nsource_password_env = 'SuperSecretPw123'\n").unwrap();
        let w: Vec<String> = c
            .warnings(|_| None)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(w.iter().any(|w| w.contains("Sup…")), "{w:?}");
        assert!(!w.iter().any(|w| w.contains("SecretPw")), "{w:?}");
        // Other errors still say where and what.
        let e = err("[limits]\nmax_listeners = \"many\"\n");
        assert!(e.contains("line ") && e.contains("many"), "{e}");
    }

    #[test]
    fn values_out_of_range_are_refused() {
        let mount = |l: &str| err(&format!("[[mount]]\npath = \"/a\"\n{l}\n"));
        assert!(mount("buffer = \"1h\"").contains("at most"));
        assert!(mount("metaint = 1").contains("metaint"));
        assert!(mount("metaint = 9223372036854775807").contains("metaint"));
        assert!(err("[limits]\nheader_timeout = \"1ms\"\n").contains("header_timeout"));
        assert!(err("[limits]\nsource_idle_timeout = \"1ms\"\n").contains("source_idle_timeout"));
        for (key, bad, good) in [
            ("header_timeout", "10m", "5m"),
            ("source_idle_timeout", "25h", "24h"),
            ("source_no_audio_timeout", "0s", "100ms"),
            ("auth_failure_window", "31d", "30d"),
            ("auth_lockout", "0s", "1ms"),
        ] {
            assert!(err(&format!("[limits]\n{key} = \"{bad}\"\n")).contains(key));
            assert!(parse(&format!("[limits]\n{key} = \"{good}\"\n")).is_ok());
        }
        assert!(mount("metadata_rate_limit = \"2h\"").contains("metadata_rate_limit"));
        let long = format!("[[listen]]\naddress = \"unix:/{}\"\n", "x".repeat(110));
        assert!(err(&long).contains("Unix socket path"));
        let c = parse("[server]\ntrusted_proxies = [\"0.0.0.0/0\"]\n").unwrap();
        assert!(
            c.warnings(|_| None)
                .iter()
                .any(|w| matches!(w, Warning::TrustsEveryone { .. }))
        );
    }

    #[test]
    fn example_config_is_valid() {
        let config = Config::parse(EXAMPLE).expect("example config must parse");
        assert!(!config.mounts.is_empty());
    }

    #[test]
    fn mount_inherits_own_then_defaults_then_builtin() {
        let c = parse(
            r#"
            [limits]
            max_listeners = 500
            [defaults.mount]
            burst = "1s"
            metaint = 8192
            [[mount]]
            path = "/a"
            metaint = 4096
            [[mount]]
            path = "/b"
        "#,
        )
        .unwrap();
        let a = &c.mount("/a").unwrap().settings;
        let b = &c.mount("/b").unwrap().settings;
        assert_eq!(a.metaint, 4096, "own value wins");
        assert_eq!(b.metaint, 8192, "then [defaults.mount]");
        assert_eq!(a.burst, Duration::from_secs(1));
        assert_eq!(a.buffer, Duration::from_secs(10), "then built-in");
        assert_eq!(a.max_listeners, 500, "built-in default follows limits");
        assert!(!b.icy_latin1);
    }

    #[test]
    fn identity_fields_are_not_allowed_in_defaults() {
        for field in [
            "path = \"/x\"",
            "fallback = \"/x\"",
            "source_password_env = \"X\"",
        ] {
            let e = err(&format!("[defaults.mount]\n{field}\n"));
            assert!(e.contains("unknown field"), "{field}: {e}");
        }
    }

    #[test]
    fn rejects_unknown_fields_and_bad_units() {
        assert!(err("[[mount]]\npath = \"/a\"\nbrust = \"1s\"\n").contains("unknown field"));
        assert!(err("[[mount]]\npath = \"/a\"\nburst = 2\n").contains("write \"2s\""));
        assert!(err("[limits]\nheader_timeout = \"5 sec\"\n").contains("is not a duration"));
        assert!(err("[limits]\nheader_timeout_ms = 5000\n").contains("unknown field"));
    }

    #[test]
    fn rejects_burst_larger_than_buffer() {
        let e = err("[[mount]]\npath = \"/a\"\nbuffer = \"2s\"\nburst = \"3s\"\n");
        assert!(e.contains("burst (3s) must not exceed buffer (2s)"), "{e}");
        assert!(parse("[[mount]]\npath = \"/a\"\nbuffer = \"2s\"\nburst = \"2s\"\n").is_ok());
        assert!(parse("[[mount]]\npath = \"/a\"\nburst = \"0s\"\n").is_ok());
    }

    #[test]
    fn max_connections_must_cover_listeners() {
        let c = parse("").unwrap();
        assert_eq!(c.limits.max_connections, 20_000);
        assert_eq!(c.limits.auth_max_failures, 5);
        assert_eq!(c.limits.auth_lockout, Duration::from_secs(600));
        assert_eq!(c.limits.max_push_per_ip, 32);
        assert!(parse("[limits]\nmax_push_per_ip = 0\n").is_ok());
        let e = err("[limits]\nmax_listeners = 100\nmax_connections = 99\n");
        assert!(e.contains("must be at least limits.max_listeners"), "{e}");
        assert!(parse("[limits]\nmax_listeners = 100\nmax_connections = 100\n").is_ok());
        // Not so large that the connection semaphore would panic at startup or on reload.
        let e = err("[limits]\nmax_connections = 3000000000000000000\n");
        assert!(e.contains("above the most supported"), "{e}");
        assert!(parse(&format!("[limits]\nmax_connections = {MAX_CONNECTIONS}\n")).is_ok());
    }

    #[test]
    fn rejects_zero_durations_and_excess_listeners() {
        assert!(
            err("[[mount]]\npath = \"/a\"\nbuffer = \"0s\"\nburst = \"0s\"\n").contains("buffer")
        );
        assert!(err("[limits]\nheader_timeout = \"0s\"\n").contains("header_timeout"));
        assert!(err("[limits]\nsource_idle_timeout = \"0ms\"\n").contains("source_idle_timeout"));
        assert!(err("[limits]\nauth_failure_window = \"0s\"\n").contains("auth_failure_window"));
        assert!(err("[limits]\nauth_lockout = \"0s\"\n").contains("auth_lockout"));
        assert!(parse("[limits]\nauth_max_failures = 0\n").is_ok());
        let e = err("[limits]\nmax_listeners = 10\n[[mount]]\npath = \"/a\"\nmax_listeners = 11\n");
        assert!(e.contains("exceeds limits.max_listeners"), "{e}");
    }

    #[test]
    fn rejects_unroutable_and_reserved_mount_paths() {
        for (p, expected) in [
            ("/a b", "character outside"),
            ("/a/../b", "'..' segment"),
            ("/live/", "empty"),
            ("/status-json.xsl", "built-in endpoint"),
            ("/admin/x", "under /admin"),
            ("/api", "under /api"),
            ("/live/metadata", "metadata channels"),
        ] {
            let e = err(&format!("[[mount]]\npath = \"{p}\"\n"));
            assert!(e.contains(expected), "{p}: {e}");
        }
    }

    #[test]
    fn rejects_duplicate_mounts_and_bad_paths() {
        assert!(
            err("[[mount]]\npath = \"/live\"\n[[mount]]\npath = \"/live\"\n").contains("duplicate")
        );
        assert!(err("[[mount]]\npath = \"live\"\n").contains("must start with '/'"));
        assert!(err("[[mount]]\npath = \"/\"\n").contains("must start with '/'"));
    }

    #[test]
    fn rejects_fallback_loop() {
        let e = err(r#"
            [[mount]]
            path = "/a"
            fallback = "/b"
            [[mount]]
            path = "/b"
            fallback = "/c"
            [[mount]]
            path = "/c"
            fallback = "/a"
        "#);
        assert!(e.contains("/a -> /b -> /c -> /a"), "{e}");
    }

    #[test]
    fn accepts_fallback_chain() {
        assert!(
            parse(
                r#"
            [[mount]]
            path = "/a"
            fallback = "/b"
            [[mount]]
            path = "/b"
            fallback = "/c"
            [[mount]]
            path = "/c"
        "#
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_unknown_fallback() {
        assert!(err("[[mount]]\npath = \"/live\"\nfallback = \"/missing\"\n").contains("fallback"));
    }

    #[test]
    fn lists_secret_env_vars() {
        let config = Config::parse(EXAMPLE).unwrap();
        let vars: Vec<&str> = config
            .secret_env_vars()
            .into_iter()
            .map(|(_, v)| v)
            .collect();
        assert_eq!(
            vars,
            [
                "CMX_ADMIN_PASSWORD",
                "CMX_SOURCE_LIVE",
                "CMX_METADATA_LIVE",
                "CMX_SOURCE_AUTODJ",
                "CMX_SOURCE_STUDIO"
            ]
        );
    }

    #[test]
    fn warns_about_unset_and_weak_secrets_without_values() {
        let c = Config::parse(
            r#"
            [server]
            admin_password_env = "ADMIN"
            [[listen]]
            address = "127.0.0.1:8080"
            [[mount]]
            path = "/a"
            source_password_env = "SRC_A"
            [[mount]]
            path = "/b"
            source_password_env = "SRC_B"
            [[mount]]
            path = "/c"
            source_password_env = "SRC_C"
        "#,
        )
        .unwrap();
        let env = |var: &str| match var {
            "ADMIN" => Some("HackMe".to_owned()),
            "SRC_A" => Some("short-pw".to_owned()),
            "SRC_B" => Some(String::new()),
            "SRC_C" => Some("a-long-enough-password".to_owned()),
            _ => None,
        };
        let warnings = c.warnings(env);
        assert_eq!(
            warnings,
            [
                Warning::WeakPassword {
                    purpose: "admin password".into(),
                    var: "ADMIN".into(),
                    reason: "it is a well-known default",
                },
                Warning::WeakPassword {
                    purpose: "mount /a source password".into(),
                    var: "SRC_A".into(),
                    reason: "shorter than 12 characters",
                },
                Warning::SecretUnset {
                    purpose: "mount /b source password".into(),
                    var: "SRC_B".into(),
                },
            ]
        );
        let text: String = warnings.iter().map(|w| format!("{w}\n")).collect();
        for secret in ["HackMe", "short-pw"] {
            assert!(!text.contains(secret), "secret value leaked: {text}");
        }
    }

    #[test]
    fn password_length_counts_characters_not_bytes() {
        assert!(weakness("ăîșțâăîșțâă").is_some(), "11 chars");
        assert!(weakness("ăîșțâăîșțâăî").is_none(), "12 chars");
    }

    #[test]
    fn warns_about_ports_cloudflare_cannot_proxy() {
        let c = Config::parse(
            r#"
            [[listen]]
            address = "0.0.0.0:8000"
            [[listen]]
            address = "0.0.0.0:8080"
            [[listen]]
            address = "127.0.0.1:9000"
            [[listen]]
            address = "[::]:2053"
            [[listen]]
            address = "10.0.0.5:8001"
            roles = ["sources", "admin"]
        "#,
        )
        .unwrap();
        let addrs: Vec<String> = c
            .warnings(|_| None)
            .into_iter()
            .filter_map(|w| match w {
                Warning::CloudflarePort { addr } => Some(addr.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(
            addrs,
            ["0.0.0.0:8000"],
            "loopback, proxied ports and non-listener roles are fine"
        );
    }

    #[test]
    fn new_mount_settings_have_documented_defaults() {
        let c = parse("[[mount]]\npath = \"/a\"\n").unwrap();
        let s = &c.mount("/a").unwrap().settings;
        assert_eq!(s.latency_profile, LatencyProfile::Standard);
        assert_eq!(s.burst, Duration::from_secs(2));
        assert_eq!(s.chunk_duration, Duration::from_millis(100));
        assert_eq!(s.send_buffer, ByteSize::from_bytes(64 * 1024));
        assert_eq!(s.notsent_lowat, ByteSize::from_bytes(16 * 1024));
        assert_eq!(s.max_lag_skips, 3);
        assert_eq!(s.metadata_rate_limit, Duration::from_secs(1));
        assert!(s.ogg_chain_on_metadata);
        assert!(s.inband_metadata);
        assert!(!s.icy_latin1);
        assert!(s.allow_updinfo);
        assert!(s.takeover == Takeover::Never && !s.allow_unknown_format);
        assert!(s.fallback_override);
        assert_eq!(s.cors_origins, ["*"]);
        assert_eq!(s.access, Access::Public);
        assert!(s.icy_name.is_none() && s.icy_url.is_none());
    }

    #[test]
    fn takeover_is_true_false_or_higher() {
        let with = |v: &str| parse(&format!("[[mount]]\npath = \"/a\"\ntakeover = {v}\n"));
        for (text, value) in [
            ("false", Takeover::Never),
            ("true", Takeover::SameOrHigher),
            ("\"higher\"", Takeover::Higher),
        ] {
            assert_eq!(
                with(text).unwrap().mount("/a").unwrap().settings.takeover,
                value
            );
            let shown = toml::Value::try_from(value).unwrap().to_string();
            assert_eq!(shown, text);
        }
        for bad in ["\"Higher\"", "\"true\"", "\"\"", "1", "[]"] {
            let e = with(bad).unwrap_err();
            let e = std::error::Error::source(&e).map_or(String::new(), ToString::to_string);
            assert!(e.contains("true, false or \"higher\""), "{bad}: {e}");
        }
    }

    #[test]
    fn latency_profile_supplies_defaults_but_explicit_values_win() {
        let c = parse(
            r#"
            [defaults.mount]
            latency_profile = "low"
            [[mount]]
            path = "/talkback"
            [[mount]]
            path = "/custom"
            burst = "1s"
            [[mount]]
            path = "/normal"
            latency_profile = "standard"
        "#,
        )
        .unwrap();
        let t = &c.mount("/talkback").unwrap().settings;
        assert_eq!(t.latency_profile, LatencyProfile::Low);
        assert_eq!(t.send_buffer, ByteSize::from_bytes(32 * 1024));
        assert_eq!(t.notsent_lowat, ByteSize::from_bytes(8 * 1024));
        assert_eq!(t.burst, Duration::from_millis(500));
        assert_eq!(t.chunk_duration, Duration::from_millis(20));
        let custom = &c.mount("/custom").unwrap().settings;
        assert_eq!(
            custom.burst,
            Duration::from_secs(1),
            "explicit wins over profile"
        );
        assert_eq!(custom.chunk_duration, Duration::from_millis(20));
        let n = &c.mount("/normal").unwrap().settings;
        assert_eq!(
            n.burst,
            Duration::from_secs(2),
            "mount profile beats defaults profile"
        );
    }

    #[test]
    fn icy_overrides_are_inherited_and_checked() {
        let c = parse(
            r#"
            [defaults.mount]
            icy_genre = "Jazz"
            icy_url = "https://radio.example.com"
            [[mount]]
            path = "/a"
            icy_name = "Radio A"
        "#,
        )
        .unwrap();
        let s = &c.mount("/a").unwrap().settings;
        assert_eq!(s.icy_name.as_deref(), Some("Radio A"));
        assert_eq!(s.icy_genre.as_deref(), Some("Jazz"));
        for (body, expected) in [
            ("icy_name = \"\"", "must not be empty"),
            ("icy_name = \"a\\nb\"", "control characters"),
            ("icy_genre = \"   \"", "must not be empty"),
            ("icy_url = \"ftp://x\"", "http:// or https://"),
            ("icy_url = \"javascript:alert(1)\"", "http:// or https://"),
        ] {
            let e = err(&format!("[[mount]]\npath = \"/a\"\n{body}\n"));
            assert!(e.contains(expected), "{body}: {e}");
        }
        let long = "x".repeat(MAX_ICY_TEXT + 1);
        assert!(
            err(&format!(
                "[[mount]]\npath = \"/a\"\nicy_description = \"{long}\"\n"
            ))
            .contains("longer than")
        );
    }

    #[test]
    fn status_contact_fields_are_checked() {
        let c = parse("[server]\nadmin_contact = \"a@b.c\"\nlocation = \"Iași\"\n").unwrap();
        assert_eq!(c.server.admin_contact.as_deref(), Some("a@b.c"));
        assert_eq!(c.server.location.as_deref(), Some("Iași"));
        assert!(err("[server]\nlocation = \"a\\nb\"\n").contains("server.location"));
        assert!(err("[server]\nadmin_contact = \"\"\n").contains("server.admin_contact"));
    }

    #[test]
    fn server_name_is_checked_like_a_header_value() {
        let e = Config::parse(&format!("{LISTEN}[server]\nname = \"A\\r\\nX-Evil: 1\"\n"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("server.name must not contain control characters"),
            "{e}"
        );
    }

    #[test]
    fn rejects_bad_new_settings() {
        for (body, expected) in [
            (
                "chunk_duration = \"1ms\"",
                "chunk_duration (1ms) must be between 5ms and 1s",
            ),
            ("chunk_duration = \"2s\"", "must be between"),
            (
                "buffer = \"10ms\"\nburst = \"0s\"\nchunk_duration = \"20ms\"",
                "must not exceed buffer",
            ),
            ("max_lag_skips = 0", "at least 1"),
            (
                "send_buffer = \"1KiB\"",
                "send_buffer (1KiB) must be between 4KiB and 16MiB",
            ),
            ("send_buffer = \"32MiB\"", "must be between"),
            (
                "send_buffer = \"8KiB\"\nnotsent_lowat = \"16KiB\"",
                "at most send_buffer",
            ),
            ("notsent_lowat = 0", "greater than 0"),
            ("access = \"secret\"", "unknown variant"),
            ("latency_profile = \"ultra\"", "unknown variant"),
            ("max_lag_skips = -1", "invalid value"),
        ] {
            let e = err(&format!("[[mount]]\npath = \"/a\"\n{body}\n"));
            assert!(e.contains(expected), "{body}: {e}");
        }
    }

    #[test]
    fn cors_origins_are_checked() {
        let ok = |list: &str| {
            parse(&format!(
                "[[mount]]\npath = \"/a\"\ncors_origins = {list}\n"
            ))
            .is_ok()
        };
        assert!(ok("[]"));
        assert!(ok("[\"*\"]"));
        assert!(ok(
            "[\"https://radio.example.com\", \"http://localhost:3000\"]"
        ));
        assert!(ok(
            "[\"https://192.0.2.1\", \"https://[2001:db8::1]:8443\", \"http://[::1]\"]"
        ));
        for bad in [
            "[\"*\", \"https://a.com\"]",
            "[\"radio.example.com\"]",
            "[\"https://radio.example.com/\"]",
            "[\"https://radio.example.com/player\"]",
            "[\"https://Radio.Example.com\"]",
            "[\"https://a.com:0\"]",
            "[\"https://a.com:\"]",
            "[\"https://a.com:99999\"]",
            "[\"https://*.example.com\"]",
            "[\"ftp://a.com\"]",
            "[\"https://\"]",
            "[\"https://[nope]\"]",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn metadata_password_is_a_checked_secret_not_inheritable() {
        let c = parse("[[mount]]\npath = \"/a\"\nmetadata_password_env = \"META_A\"\n").unwrap();
        assert_eq!(
            c.warnings(|_| None)
                .into_iter()
                .filter(|w| matches!(w, Warning::SecretUnset { .. }))
                .collect::<Vec<_>>(),
            [Warning::SecretUnset {
                purpose: "mount /a metadata password".into(),
                var: "META_A".into(),
            }]
        );
        assert!(err("[defaults.mount]\nmetadata_password_env = \"X\"\n").contains("unknown field"));
    }

    #[test]
    fn listen_defaults_and_roles() {
        let c = parse("").unwrap();
        let l = &c.listen[0];
        assert_eq!(
            l.address,
            ListenAddress::Tcp("127.0.0.1:8080".parse().unwrap())
        );
        assert_eq!(l.roles, Role::defaults());
        assert!(!l.has(Role::Metrics), "metrics is opt-in");
        assert_eq!(l.tls, Tls::Off);
        assert_eq!(c.server, ServerConfig::default(), "[server] is optional");
    }

    #[test]
    fn listen_block_full_form() {
        let c = Config::parse(
            r#"
            [[listen]]
            address = "0.0.0.0:8000"
            roles = ["sources", "admin"]
            allow_cidrs = ["192.0.2.0/24", "2001:db8::/32"]
            hostnames = ["Ingest.Example.com"]
            [[listen]]
            address = "unix:/run/castomatrix/http.sock"
            roles = ["listeners", "metrics"]
        "#,
        )
        .unwrap();
        assert_eq!(c.listen[0].hostnames, ["ingest.example.com"], "lowercased");
        assert!(c.listen[0].allow_cidrs[0].contains("192.0.2.9".parse().unwrap()));
        assert_eq!(
            c.listen[1].address,
            ListenAddress::Unix("/run/castomatrix/http.sock".into())
        );
        assert!(
            c.warnings(|_| None).is_empty(),
            "{:?}",
            c.warnings(|_| None)
        );
    }

    #[test]
    fn trusted_proxies_inherit_and_load_the_cloudflare_file() {
        let dir = std::env::temp_dir().join(format!("cmx-cf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("cf.txt");
        std::fs::write(
            &file,
            "# Cloudflare\n173.245.48.0/20\n\n2400:cb00::/32  # v6\n",
        )
        .unwrap();
        let c = parse(&format!(
            "[server]\ntrusted_proxies = [\"10.0.0.0/8\", \"cloudflare\"]\ncloudflare_ips_file = \"{}\"\n\
             [[listen]]\naddress = \"0.0.0.0:80\"\nrequire_trusted_proxy = true\n\
             [[listen]]\naddress = \"0.0.0.0:81\"\ntrusted_proxies = []\n\
             [[listen]]\naddress = \"unix:/run/cmx.sock\"\ntrusted_proxies = [\"unix\"]\n\
             [[listen]]\naddress = \"unix:/run/cmx2.sock\"\n",
            file.display()
        ))
        .unwrap();
        let server = &c.server.trusted_proxies;
        // `parse` puts a default listener first.
        assert_eq!(c.listen[1].trusted(server).len(), 2, "inherited");
        assert!(c.listen[2].trusted(server).is_empty(), "explicitly none");
        assert_eq!(c.listen[3].trusted(server), [TrustedProxy::Unix]);
        assert!(
            c.listen[4].trusted(server).is_empty(),
            "Unix listeners don't inherit"
        );
        let cf = c.cloudflare_ips().unwrap().unwrap();
        assert_eq!(cf.len(), 2);
        assert!(cf[0].contains("173.245.48.1".parse().unwrap()));
        // A bad or missing file is a clear error.
        std::fs::write(&file, "173.245.48.0/20\nnot-a-cidr\n").unwrap();
        let e = c.cloudflare_ips().unwrap_err().to_string();
        assert!(e.contains("cf.txt:2") && e.contains("not a CIDR"), "{e}");
        std::fs::write(&file, "# nothing\n").unwrap();
        assert!(
            c.cloudflare_ips()
                .unwrap_err()
                .to_string()
                .contains("no CIDRs")
        );
        std::fs::remove_file(&file).unwrap();
        assert!(c.cloudflare_ips().is_err());
        // Without the preset in use, the file isn't read at all.
        assert_eq!(
            parse("[[listen]]\naddress = \"0.0.0.0:80\"\n")
                .unwrap()
                .cloudflare_ips()
                .unwrap(),
            None
        );
    }

    #[test]
    fn rejects_bad_listen_blocks() {
        let cases = [
            ("", "at least one [[listen]]"),
            (
                "[[listen]]\naddress = \"8080\"\n",
                "is not a listen address",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nroles = []\n",
                "roles must not be empty",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nroles = [\"api\", \"api\"]\n",
                "listed twice",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nroles = [\"stats\"]\n",
                "unknown variant",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "needs a certificate: add a [[tls.certificate]]",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"auto\"\n",
                "needs a certificate: add a [[tls.certificate]]",
            ),
            (
                "[[listen]]\naddress = \"unix:/run/x.sock\"\ntls = \"on\"\n[[tls.certificate]]\ncert = \"c\"\nkey = \"k\"\n",
                "tls needs a TCP address",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\n[[mount]]\npath = \"/a\"\nredirect_to_https = \"always\"\n",
                "redirect_to_https needs a [[listen]] block",
            ),
            (
                "[tls]\npublic_port = 443\n[[listen]]\naddress = \"0.0.0.0:80\"\n[[mount]]\npath = \"/a\"\nredirect_to_https = \"always\"\ntransport = \"http_only\"\n",
                "can't be used with transport",
            ),
            (
                "[tls]\npublic_port = 0\n[[listen]]\naddress = \"0.0.0.0:80\"\n",
                "public_port must not be 0",
            ),
            (
                "[tls.acme]\ndomains = [\"a.test\"]\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "set accept_terms = true",
            ),
            (
                "[tls.acme]\ndomains = [\"*.a.test\"]\naccept_terms = true\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "wildcards need challenge",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"*.a.test\", \"b.a.test\"]\nchallenge = \"dns-01\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "in the wildcard beside it",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "needs a [tls.acme.dns] block",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\n[tls.acme.dns]\nprovider = \"cloudflare\"\ntoken_env = \"T\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "is for challenge = \"dns-01\"",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"route53\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "unknown variant",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"cloudflare\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "dns.token_env is needed",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"cloudflare\"\ntoken_env = \"T\"\nserver = \"ns.test\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "dns.server is not for this provider",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"cloudflare\"\ntoken_env = \"abc-SECRET\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "not an environment variable name",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"cloudflare\"\ntoken_env = \"T\"\nzone_id = \"example.com\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "32 characters",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"rfc2136\"\nserver = \"ns.test\"\nkey_name = \"k\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "dns.key_secret_env is needed",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"rfc2136\"\nserver = \"ns.test:0\"\nkey_name = \"k\"\nkey_secret_env = \"K\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "dns.server must be",
            ),
            (
                "[tls.acme]\naccept_terms = true\ndomains = [\"a.test\"]\nchallenge = \"dns-01\"\n[tls.acme.dns]\nprovider = \"rfc2136\"\nserver = \"ns.test\"\nkey_name = \"a key\"\nkey_secret_env = \"K\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "dns.key_name must be",
            ),
            (
                "[tls.acme]\ndomains = [\"192.0.2.1\"]\naccept_terms = true\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "not a host name",
            ),
            (
                "[tls.acme]\ndomains = [\"a.test\", \"A.test\"]\naccept_terms = true\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "listed twice",
            ),
            (
                "[tls.acme]\ndomains = [\"a.test\"]\naccept_terms = true\ndirectory = \"http://ca.test\"\n[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n",
                "must be an https:// URL",
            ),
            (
                "[tls.hsts]\n\"*.example.com\" = \"1d\"\n[[listen]]\naddress = \"0.0.0.0:80\"\n",
                "not a single host name",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nproxy_protocol = \"v2\"\n",
                "proxy_protocol needs trusted_proxies",
            ),
            (
                "[[listen]]\naddress = \"unix:/run/x.sock\"\nproxy_protocol = \"v1\"\n",
                "proxy_protocol needs trusted_proxies",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nproxy_protocol = \"v3\"\n",
                "unknown variant",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nhostnames = [\"a b\"]\n",
                "is not a host name",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nallow_cidrs = [\"10.1.0.0/8\"]\n",
                "did you mean \"10.0.0.0/8\"",
            ),
            (
                "[[listen]]\naddress = \"unix:/run/x.sock\"\ntrusted_proxies = [\"10.0.0.0/8\"]\n",
                "a Unix socket has no IP peer",
            ),
            (
                "[[listen]]\naddress = \"unix:/run/x.sock\"\nallow_cidrs = [\"10.0.0.0/8\"]\n",
                "allow_cidrs needs a TCP address",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\ntrusted_proxies = [\"unix\"]\n",
                "is for Unix-socket listeners",
            ),
            (
                "[server]\ntrusted_proxies = [\"unix\"]\n[[listen]]\naddress = \"0.0.0.0:80\"\n",
                "is for Unix-socket listeners",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nrequire_trusted_proxy = true\n",
                "require_trusted_proxy needs",
            ),
            (
                "[[listen]]\naddress = \"unix:/run/x.sock\"\ntrusted_proxies = [\"unix\"]\nrequire_trusted_proxy = true\n",
                "require_trusted_proxy needs",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\ntrusted_proxies = [\"cloudflare\"]\n",
                "needs [server] cloudflare_ips_file",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\ntrusted_proxies = [\"cloudfare\"]\n",
                "is not a CIDR",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\n[[listen]]\naddress = \"127.0.0.1:80\"\n",
                "would bind the same socket",
            ),
            (
                "[[listen]]\naddress = \"unix:/run/x.sock\"\n[[listen]]\naddress = \"unix:/run/x.sock\"\n",
                "would bind the same socket",
            ),
            (
                "[[listen]]\naddress = \"0.0.0.0:80\"\nport = 80\n",
                "unknown field",
            ),
            ("[server]\nlisten = [\"0.0.0.0:80\"]\n", "unknown field"),
        ];
        for (text, expected) in cases {
            let e = Config::parse(text).unwrap_err();
            let full = match std::error::Error::source(&e) {
                Some(cause) => format!("{e}: {cause}"),
                None => e.to_string(),
            };
            assert!(full.contains(expected), "{text:?}\n-> {full}");
        }
    }

    #[test]
    fn tls_section_is_read_and_checked() {
        const LISTEN: &str = "[[listen]]\naddress = \"0.0.0.0:443\"\ntls = \"on\"\n";
        let pair = |c: &str, k: &str| format!("[[tls.certificate]]\ncert = {c:?}\nkey = {k:?}\n");
        let c = Config::parse(&format!("{LISTEN}{}", pair("/a.pem", "/a.key"))).unwrap();
        assert!(c.uses_tls());
        assert_eq!(c.tls.min_tls, MinTls::V1_2);
        assert_eq!(c.tls.certificates[0].key, Path::new("/a.key"));
        assert!(!c.warnings(|_| None).contains(&Warning::UnusedCertificates));

        let text = format!(
            "{LISTEN}[tls]\nmin_tls = \"1.3\"\n{}{}",
            pair("/a.pem", "/a.key"),
            pair("/b.pem", "/b.key")
        );
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.tls.min_tls, MinTls::V1_3);
        let effective = c.to_effective_toml().unwrap();
        assert_eq!(Config::parse(&effective).unwrap(), c, "{effective}");

        let unused = parse(&pair("/a.pem", "/a.key")).unwrap();
        assert!(!unused.uses_tls());
        assert!(
            unused
                .warnings(|_| None)
                .contains(&Warning::UnusedCertificates)
        );

        assert!(err("[tls]\nmin_tls = \"1.1\"\n").contains("unknown variant"));
        assert!(err("[[tls.certificate]]\ncert = \"/a.pem\"\n").contains("missing field `key`"));
        assert!(err(&pair("", "/a.key")).contains("cert must name a file"));
        let twice = pair("/a.pem", "/a.key") + &pair("/a.pem", "/b.key");
        assert!(err(&twice).contains("listed twice"));
    }

    #[test]
    fn a_pasted_private_key_is_never_quoted() {
        let pasted = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAsecret\n-----END PRIVATE KEY-----\n";
        for text in [
            format!("[[tls.certificate]]\ncert = \"/a.pem\"\nkey = \"\"\"{pasted}\"\"\"\n"),
            format!("[[tls.certificate]]\nkey = \"/a.key\"\ncert = {pasted:?}\n"),
        ] {
            let e = err(&text);
            assert!(e.contains("not its contents"), "{e}");
            assert!(!e.contains("MIGH"), "{e}");
        }
    }

    #[test]
    fn warns_when_nobody_can_listen_or_publish() {
        let c = Config::parse("[[listen]]\naddress = \"127.0.0.1:9100\"\nroles = [\"metrics\"]\n")
            .unwrap();
        assert_eq!(
            c.warnings(|_| None),
            [
                Warning::RoleUnserved {
                    role: Role::Listeners
                },
                Warning::RoleUnserved {
                    role: Role::Sources
                },
            ]
        );
    }

    #[test]
    fn effective_toml_round_trips() {
        let c = parse(
            r#"
            [defaults.mount]
            burst = "1500ms"
            [[mount]]
            path = "/live"
            source_password_env = "CMX_SOURCE_LIVE"
            fallback = "/autodj"
            [[mount]]
            path = "/autodj"
        "#,
        )
        .unwrap();
        let text = c.to_effective_toml().unwrap();
        assert!(text.contains("burst = \"1500ms\""), "{text}");
        assert!(text.contains("buffer = \"10s\""), "{text}");
        assert!(!text.contains("[defaults"), "{text}");
        assert_eq!(Config::parse(&text).unwrap(), c, "{text}");
    }

    #[test]
    fn effective_toml_of_example_round_trips() {
        let c = Config::parse(EXAMPLE).unwrap();
        let text = c.to_effective_toml().unwrap();
        assert_eq!(Config::parse(&text).unwrap(), c, "{text}");
    }

    #[test]
    fn a_mount_named_like_an_endpoint_is_mentioned() {
        let paths = [
            "/live",
            "/radio/source",
            "/source",
            "/a/history",
            "/sources",
        ];
        let text: String = paths
            .iter()
            .map(|p| format!("[[mount]]\npath = \"{p}\"\n"))
            .collect();
        let c = Config::parse(&format!("[[listen]]\naddress = \"127.0.0.1:80\"\n{text}")).unwrap();
        let found: Vec<String> = c
            .warnings(|_| None)
            .into_iter()
            .filter_map(|w| match w {
                Warning::MountLikeEndpoint { mount } => Some(mount),
                _ => None,
            })
            .collect();
        assert_eq!(found, ["/radio/source", "/a/history"]);
    }

    #[test]
    fn the_audit_log_has_limits() {
        let parse = |audit: &str| {
            Config::parse(&format!(
                "[[listen]]\naddress = \"127.0.0.1:80\"\n[audit]\n{audit}"
            ))
        };
        let c = parse("").unwrap();
        assert_eq!(c.audit, AuditConfig::default());
        assert!(!c.to_effective_toml().unwrap().contains("audit"));
        let days = |n: &str| {
            let text = format!(
                "[statistics]\nhours_keep_days = {n}\n[[listen]]\naddress = \"127.0.0.1:0\""
            );
            Config::parse(&text).map(|c| c.statistics.hours_keep_days)
        };
        assert_eq!((days("1").unwrap(), days("3650").unwrap()), (1, 3650));
        assert!(days("0").is_err() && days("3651").is_err());
        assert!(days("5\nsongs_keep_days = 0").is_err());
        let sessions = |more: &str| {
            let text = format!("[[listen]]\naddress = \"127.0.0.1:0\"\n[sessions]\n{more}");
            Config::parse(&text).map(|c| c.sessions)
        };
        let c = sessions("").unwrap();
        assert!(!c.enabled, "only if the station wants it");
        assert_eq!(c.addresses, ListenerAddresses::Hashed);
        assert!(
            sessions("enabled = true\naddresses = \"off\"")
                .unwrap()
                .enabled
        );
        for bad in [
            "keep_days = 0",
            "max_size = \"1KB\"",
            "addresses = \"all\"",
            "on = true",
        ] {
            assert!(sessions(bad).is_err(), "{bad}");
        }
        let c = parse("enabled = false\nkeep_days = 7\nmax_size = \"5MB\"\naddresses = \"short\"");
        let c = c.unwrap();
        let expected = AuditConfig {
            enabled: false,
            keep_days: 7,
            max_size: ByteSize::from_bytes(5_000_000),
            addresses: Addresses::Short,
        };
        assert_eq!(c.audit, expected);
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        for bad in [
            "keep_days = 0",
            "keep_days = 3651",
            "max_size = \"999KB\"",
            "max_size = \"2000GiB\"",
            "addresses = \"none\"",
            "days = 5",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn limits_and_lists_of_addresses() {
        let parse = |limits: &str, defaults: &str, mount: &str| {
            Config::parse(&format!(
                "[limits]\n{limits}\n[defaults.mount]\n{defaults}\n[[listen]]\naddress = \"127.0.0.1:80\"\n[[mount]]\npath = \"/a\"\n{mount}\n[[mount]]\npath = \"/b\""
            ))
        };
        let c = parse("", "", "").unwrap();
        let l = &c.limits;
        assert_eq!(
            (
                l.max_connections_per_ip,
                l.max_new_connections_per_ip,
                l.max_new_connections
            ),
            (500, 50, 0)
        );
        let file = std::env::temp_dir().join(format!("cmx-deny-{}.txt", std::process::id()));
        std::fs::write(&file, "# none yet\n").unwrap();
        let limits = format!(
            "no_ip_limits = [\"198.51.100.0/24\"]\ndeny_cidrs = [\"203.0.113.7\"]\ndeny_cidrs_file = {file:?}"
        );
        let c = parse(
            &limits,
            "deny_cidrs = [\"10.0.0.0/8\"]",
            "allow_cidrs = [\"10.1.0.0/16\"]",
        );
        let c = c.unwrap();
        assert_eq!(Config::parse(&c.to_effective_toml().unwrap()).unwrap(), c);
        assert_eq!(c.mounts[1].settings.deny_cidrs.len(), 1);
        let nobody = Warning::MountForNobody { mount: "/a".into() };
        assert!(c.warnings(|_| None).contains(&nobody));
        let ip = |s: &str| s.parse().unwrap();
        assert!(c.denied().unwrap().contains(ip("203.0.113.7")));
        std::fs::write(&file, "192.0.2.0/24  # them\n\n2001:db8::/32\n").unwrap();
        let denied = c.denied().unwrap();
        assert!(denied.contains(ip("192.0.2.200")) && denied.contains(ip("2001:db8::1")));
        std::fs::write(&file, "192.0.2.0/24\nnonsense\n").unwrap();
        let e = c.denied().unwrap_err().to_string();
        assert!(
            e.contains("limits.deny_cidrs_file") && e.contains(":2:"),
            "{e}"
        );
        std::fs::remove_file(&file).unwrap();
        assert!(c.denied().is_err());
        for bad in [
            "deny_cidrs = [\"10.1.0.0/8\"]",
            "max_connections_per_ip = -1",
        ] {
            assert!(parse(bad, "", "").is_err(), "{bad}");
        }
    }
}
