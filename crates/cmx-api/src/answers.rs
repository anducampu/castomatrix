//! What the endpoints answer, and what they take. New fields may come; clients must ignore those
//! they don't know.

use cmx_auth::Role;
use serde::{Deserialize, Serialize};

/// `GET /server`
#[derive(Debug, Serialize)]
pub struct Server<'a> {
    /// The station's name (`server.name`).
    pub name: &'a str,
    pub version: &'a str,
    /// RFC 3339, UTC, as all times.
    pub started: String,
    pub uptime_seconds: u64,
    /// As `/readyz`.
    pub ready: bool,
    pub connections: usize,
    pub max_connections: usize,
    /// Of one address; 0: no limit.
    pub max_connections_per_ip: u32,
    pub listeners: usize,
    pub max_listeners: usize,
    pub mounts: usize,
    pub mounts_on_air: usize,
    /// To listeners, since the start.
    pub egress_bytes: u64,
}

/// `GET /mounts/{mount}`, and each of `GET /mounts`. `E`: a metadata event.
#[derive(Debug, Serialize)]
pub struct Mount<'a, E> {
    pub mount: &'a str,
    /// Its own source is on air.
    pub on_air: bool,
    /// The mount that new listeners hear: this one, a fallback or none.
    pub playing: Option<&'a str>,
    /// Since when the current source is connected.
    pub since: Option<String>,
    pub content_type: Option<&'a str>,
    /// Of an Ogg stream: `Opus`, `Vorbis` or `FLAC`.
    pub codec: Option<&'a str>,
    pub bitrate_kbps: Option<u32>,
    /// Its last metadata event, as `/{mount}/metadata.json`.
    pub metadata: Option<E>,
    pub listeners: usize,
    /// Most at once since the current source connected.
    pub listener_peak: usize,
    pub max_listeners: usize,
    /// Clients of the metadata stream.
    pub metadata_clients: usize,
    pub fallback: Option<&'a str>,
    /// It takes its stream from another server.
    pub relay: bool,
    /// To its listeners, since the start.
    pub egress_bytes: u64,
    /// Times a slow listener skipped forward.
    pub skips: u64,
}

/// How a source logged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Token,
    Password,
    Relay,
}

/// `GET /mounts/{mount}/source`
#[derive(Debug, Serialize)]
pub struct Source<'a> {
    pub mount: &'a str,
    pub kind: SourceKind,
    /// The token's ID.
    pub token: Option<&'a str>,
    /// The token's name.
    pub name: Option<&'a str>,
    /// `None` for a relay, which gives way to everyone.
    pub priority: Option<u8>,
    pub address: Option<String>,
    pub since: Option<String>,
    /// `None` until its first audio.
    pub content_type: Option<&'a str>,
    pub codec: Option<&'a str>,
    pub bitrate_kbps: Option<u32>,
}

/// `DELETE /mounts/{mount}/source`
#[derive(Debug, Serialize)]
pub struct SourceEnded<'a> {
    pub mount: &'a str,
    pub ended: bool,
}

/// `GET /mounts/{mount}/listeners`
#[derive(Debug, Serialize)]
pub struct Listeners<'a> {
    pub mount: &'a str,
    /// All of them, not only those here.
    pub total: usize,
    pub listeners: Vec<Listener>,
    /// Ask again with `after` set to this for more; `None`: these were the last.
    pub next: Option<String>,
}

/// What `GET /stats/hours` adds up to one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    Hour,
    Day,
    Month,
}

/// `GET /stats/hours`
#[derive(Debug, Serialize)]
pub struct Hours {
    pub by: By,
    /// What was asked for, or the last 30 days.
    pub since: String,
    pub until: String,
    /// The oldest first. Times and mounts without a listener are not there.
    pub periods: Vec<Period>,
}

/// A mount in one hour, day or month (UTC).
#[derive(Debug, Serialize)]
pub struct Period {
    /// When it began.
    pub start: String,
    pub mount: String,
    /// By all together.
    pub listened_ms: u64,
    /// Connections that started.
    pub starts: u64,
    /// Of these, how many ended within a minute.
    pub short: u64,
    /// The most at once.
    pub peak: u64,
    /// Of sound.
    pub bytes: u64,
}

/// `GET /stats/songs`
#[derive(Debug, Serialize)]
pub struct Songs {
    /// The newest first.
    pub songs: Vec<Song>,
    /// Ask again with `cursor` set to this for more; `None`: these were the last.
    pub next: Option<String>,
}

/// A song on a mount.
#[derive(Debug, Serialize)]
pub struct Song {
    pub start: String,
    /// Or now, if it is still playing.
    pub end: String,
    pub mount: String,
    /// `Artist - Title`, as players show it.
    pub display_title: String,
    pub artist: Option<String>,
    pub title: Option<String>,
    pub album: Option<String>,
    pub isrc: Option<String>,
    /// How many heard some of it.
    pub listeners: u64,
    /// By all together.
    pub listened_ms: u64,
}

/// `PATCH /mounts/{mount}/listeners` takes this.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerMove {
    /// Where they are to go.
    pub mount: String,
}

/// `PATCH /mounts/{mount}/listeners`
#[derive(Debug, Serialize)]
pub struct ListenersMoved<'a> {
    pub mount: &'a str,
    pub to: &'a str,
    pub moved: usize,
    /// Still where they were.
    pub stayed: usize,
}

/// One listener.
#[derive(Debug, Serialize)]
pub struct Listener {
    pub id: String,
    /// `None`: through a Unix socket.
    pub address: Option<String>,
    /// What it calls itself (`User-Agent`), cut to 128 characters.
    pub player: Option<String>,
    /// Who logged in; `None` on a public mount.
    pub user: Option<String>,
    /// The ID of the listen key it came with.
    pub listen_key: Option<String>,
    /// Without a login, for a limited time.
    pub preview: bool,
    pub since: String,
    pub https: bool,
    /// Connected with this ID. The rest is about the newest of them.
    pub connections: u32,
}

/// `DELETE /listeners/{id}`
#[derive(Debug, Serialize)]
pub struct ListenerEnded<'a> {
    pub id: &'a str,
    /// Where it listened.
    pub mounts: Vec<&'a str>,
    /// Connections with this ID.
    pub disconnected: u32,
}

/// `GET /certificates`
#[derive(Debug, Serialize)]
pub struct Certificates {
    pub certificates: Vec<Certificate>,
}

/// One certificate.
#[derive(Debug, Serialize)]
pub struct Certificate {
    pub names: Vec<String>,
    pub expires: String,
    pub expired: bool,
    /// Requested and renewed by the server.
    pub automatic: bool,
    /// Why its newer files are not in use.
    pub fault: Option<String>,
}

/// `POST /reload` takes this; without a body, both are false.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Reload {
    /// Only say what would change.
    pub dry_run: bool,
    /// Go on even if somebody is disconnected.
    pub allow_drops: bool,
}

/// The answer to `POST /reload`.
#[derive(Debug, Serialize)]
pub struct Reloaded {
    /// The new config is in use. `false`: it was a dry run.
    pub applied: bool,
    pub changes: Vec<Change>,
}

/// `409` to `POST /reload`.
#[derive(Debug, Serialize)]
pub struct ReloadRefused {
    pub error: &'static str,
    pub detail: &'static str,
    pub changes: Vec<Change>,
}

/// One setting that a reload changes.
#[derive(Debug, Serialize)]
pub struct Change {
    pub setting: String,
    /// `old → new`.
    pub detail: String,
    /// `false`: it needs a restart, or failed.
    pub applied: bool,
    /// It disconnects whoever is connected there; `detail` says how many that is.
    pub drops: bool,
}

/// `GET /tokens`
#[derive(Debug, Serialize)]
pub struct Tokens<'a> {
    pub tokens: Vec<Token<'a>>,
}

/// A token as it is shown.
#[derive(Debug, Serialize)]
pub struct Token<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub role: Role,
    /// Empty: all of them.
    pub mounts: &'a [String],
    /// Only of a token that may publish.
    pub priority: Option<u8>,
    pub created: String,
    pub expires: Option<String>,
    pub expired: bool,
    pub last_used: Option<String>,
    /// Only in the answer that makes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<&'a str>,
}

/// `POST /tokens` takes this.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewToken {
    pub name: String,
    pub role: Role,
    #[serde(default)]
    pub mounts: Vec<String>,
    /// Seconds from now. Without it the token doesn't expire.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// 1 to 100. Without it: 50.
    #[serde(default)]
    pub priority: Option<u8>,
}

/// Longest time a token or a listen key can be made for: 100 years.
pub const MAX_EXPIRES_IN: u64 = 36_525 * 24 * 3600;

/// The Unix time `seconds` from `now`, or what is wrong with it.
fn expires(seconds: u64, now: u64) -> Result<u64, &'static str> {
    if seconds > MAX_EXPIRES_IN {
        return Err("expires_in is more than 100 years");
    }
    Ok(now.saturating_add(seconds))
}

impl NewToken {
    /// The token to make at `now`, or what is wrong with `expires_in`. The rest is not checked yet.
    pub fn at(self, now: u64) -> Result<cmx_auth::NewToken, &'static str> {
        Ok(cmx_auth::NewToken {
            name: self.name,
            role: self.role,
            mounts: self.mounts,
            expires: self.expires_in.map(|s| expires(s, now)).transpose()?,
            priority: self.priority,
        })
    }
}

/// `PATCH /tokens/{id}` takes this.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenChange {
    pub priority: u8,
}

/// `DELETE /tokens/{id}`
#[derive(Debug, Serialize)]
pub struct TokenRevoked<'a> {
    pub id: &'a str,
    /// The mounts whose source was cut off.
    pub sources_ended: Vec<String>,
}

/// `GET /listen-keys`
#[derive(Debug, Serialize)]
pub struct ListenKeys<'a> {
    pub listen_keys: Vec<ListenKey<'a>>,
    /// Ask again with `after` set to this. `None`: these were the last.
    pub next: Option<String>,
}

/// A listen key as it is shown.
#[derive(Debug, Serialize)]
pub struct ListenKey<'a> {
    pub id: &'a str,
    pub name: &'a str,
    /// The platform's own ID of the user it is for.
    pub sub: Option<&'a str>,
    /// Paths, or all below one: `/premium/*`.
    pub mounts: Vec<String>,
    pub created: String,
    pub expires: Option<String>,
    pub expired: bool,
    /// Streams at once with this key.
    pub max_streams: Option<u32>,
    pub last_used: Option<String>,
    /// Only in the answer that makes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<&'a str>,
}

/// `POST /listen-keys` takes this.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewListenKey {
    pub name: String,
    #[serde(default)]
    pub sub: Option<String>,
    pub mounts: Vec<String>,
    /// Seconds from now. Without it the key doesn't expire.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// Streams at once with this key, besides what its user may.
    #[serde(default)]
    pub max_streams: Option<u32>,
}

impl NewListenKey {
    /// The key to make at `now`, or what is wrong with `expires_in`. The rest is not checked yet.
    pub fn at(self, now: u64) -> Result<cmx_auth::NewListenKey, &'static str> {
        Ok(cmx_auth::NewListenKey {
            name: self.name,
            sub: self.sub,
            mounts: self.mounts,
            expires: self.expires_in.map(|s| expires(s, now)).transpose()?,
            max_streams: self.max_streams,
        })
    }
}

/// `PATCH /listen-keys/{id}` takes this. What isn't there stays.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenKeyChange {
    #[serde(default, deserialize_with = "given")]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "given")]
    pub mounts: Option<Vec<String>>,
    /// Seconds from now. `Some(None)`, `null`: it never expires.
    #[serde(default, deserialize_with = "given")]
    pub expires_in: Option<Option<u64>>,
    /// `Some(None)`, `null`: no limit.
    #[serde(default, deserialize_with = "given")]
    pub max_streams: Option<Option<u32>>,
}

impl ListenKeyChange {
    /// The change to make at `now`, or what is wrong with `expires_in`. The rest is not checked yet.
    pub fn at(self, now: u64) -> Result<cmx_auth::ListenKeyChange, &'static str> {
        let expires = match self.expires_in {
            Some(Some(seconds)) => Some(Some(expires(seconds, now)?)),
            Some(None) => Some(None),
            None => None,
        };
        Ok(cmx_auth::ListenKeyChange {
            name: self.name,
            mounts: self.mounts,
            expires,
            max_streams: self.max_streams,
        })
    }
}

/// A field that is there, so that `null` is not the same as none.
fn given<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// The answer to `PATCH /listen-keys/{id}`: the key as it is now.
#[derive(Debug, Serialize)]
pub struct ListenKeyChanged<'a> {
    #[serde(flatten)]
    pub key: ListenKey<'a>,
    /// Connections that it no longer lets in.
    pub disconnected: usize,
}

/// `DELETE /listen-keys/{id}`
#[derive(Debug, Serialize)]
pub struct ListenKeyRevoked<'a> {
    pub id: &'a str,
    /// Connections that came with it.
    pub disconnected: usize,
}

/// `POST /webhooks/{name}/test`
#[derive(Debug, Serialize)]
pub struct WebhookTested<'a> {
    pub webhook: &'a str,
    /// It answered that it has the event.
    pub delivered: bool,
    /// Of its answer, if there was one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Why not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// How long it took.
    pub ms: u64,
}

/// `POST /sessions/revoke` takes this: exactly one of the first three.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoke {
    /// A user, as the platform calls them.
    #[serde(default)]
    pub sub: Option<String>,
    /// The ID of a signed token.
    #[serde(default)]
    pub jti: Option<String>,
    /// The ID of a listen key.
    #[serde(default)]
    pub listen_key: Option<String>,
    /// With `sub`: revoke the user's listen keys too.
    #[serde(default)]
    pub listen_keys: bool,
}

/// The answer to `POST /sessions/revoke`.
#[derive(Debug, Serialize)]
pub struct Revoked {
    /// Streams that were ended. `None` for a `jti`: nobody counts by that.
    pub disconnected: Option<usize>,
    /// Until when old tokens are refused for it. `None`: a listen key, which is gone for good.
    pub remembered_until: Option<String>,
    pub listen_keys_revoked: usize,
    /// Keys of the user that still work.
    pub listen_keys_left: usize,
}
