//! What a line says.

use std::str::FromStr;

use serde::Serialize;

use crate::time;

/// Of the format (`v`).
pub const VERSION: u32 = 1;

/// Longest text in a record; longer ones are cut.
const MAX_TEXT: usize = 500;
/// Most changes and names in one record.
const MAX_LIST: usize = 100;

macro_rules! events {
    ($($(#[$doc:meta])* $name:ident = $text:literal,)*) => {
        /// What happened.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
        pub enum Event {
            $($(#[$doc])* #[serde(rename = $text)] $name,)*
        }

        impl Event {
            /// Every one.
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];

            /// Its name in the log and in the API.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)*
                }
            }
        }
    };
}

events! {
    ServerStarted = "server_started",
    ServerStopped = "server_stopped",
    SourceConnected = "source_connected",
    SourceDisconnected = "source_disconnected",
    /// It took over from another one, `source`.
    SourceReplaced = "source_replaced",
    /// A valid login, but the mount was not free.
    SourceRefused = "source_refused",
    /// By an operator.
    SourceEnded = "source_ended",
    RelayStarted = "relay_started",
    RelayStopped = "relay_stopped",
    /// By an operator.
    ListenerEnded = "listener_ended",
    /// By an operator, to the mount `to`.
    ListenersMoved = "listeners_moved",
    TokenCreated = "token_created",
    TokenChanged = "token_changed",
    TokenRevoked = "token_revoked",
    /// Counted: uses that changed nothing.
    TokenUsed = "token_used",
    ListenKeyCreated = "listen_key_created",
    ListenKeyChanged = "listen_key_changed",
    ListenKeyRevoked = "listen_key_revoked",
    /// All streams of a user (`sub`) or a signed token (`jti`).
    SessionsRevoked = "sessions_revoked",
    /// The state file, with every token's hash.
    StateCopied = "state_copied",
    Reloaded = "reloaded",
    ReloadRefused = "reload_refused",
    CertificateRenewed = "certificate_renewed",
    /// Counted.
    LoginRefused = "login_refused",
    LockedOut = "locked_out",
    /// Lines that could not be written.
    LinesLost = "lines_lost",
}

impl FromStr for Event {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let found = Self::ALL.iter().find(|e| e.as_str() == text);
        found.copied().ok_or(())
    }
}

/// How somebody was known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// With an access token.
    Token,
    /// With a password from the config, which doesn't say who it is.
    Password,
    /// Root or the server's user, through the control socket.
    Local,
    /// `SIGHUP`.
    Signal,
    /// A mount's relay.
    Relay,
    /// The server itself.
    Server,
}

/// Who did something.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Who {
    pub kind: Kind,
    /// The token.
    #[serde(flatten)]
    pub token: Option<TokenRef>,
}

impl Who {
    /// Anybody but the holder of a token.
    pub fn new(kind: Kind) -> Self {
        Self { kind, token: None }
    }

    /// The holder of this token.
    pub fn token(id: &str, name: &str) -> Self {
        Self {
            kind: Kind::Token,
            token: Some(TokenRef::new(id, name)),
        }
    }
}

/// An access token or a listen key, by what is public about it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct TokenRef {
    pub id: String,
    pub name: String,
}

impl TokenRef {
    pub fn new(id: &str, name: &str) -> Self {
        Self {
            id: id.to_owned(),
            name: name.to_owned(),
        }
    }
}

/// One setting that a reload changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub setting: String,
    pub detail: String,
    pub applied: bool,
    pub drops: bool,
}

/// One line. A field that is `None` or empty is left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(into = "Line")]
pub struct Record {
    /// When, in milliseconds since 1970. For counted things: the last time.
    pub at: u64,
    /// For counted things: the first time.
    pub since: Option<u64>,
    pub event: Event,
    pub mount: Option<String>,
    pub by: Option<Who>,
    /// Where `by` connected from, as much of it as `audit.addresses` allows.
    pub address: Option<String>,
    /// The token that was made, changed or revoked.
    pub token: Option<TokenRef>,
    /// The listen key that was made, changed or revoked, or that was refused.
    pub listen_key: Option<TokenRef>,
    /// The user whose streams were ended, as the platform calls them.
    pub sub: Option<String>,
    /// The same for a signed token.
    pub jti: Option<String>,
    /// The source that was replaced or ended, or that has the mount.
    pub source: Option<Who>,
    /// Why, as a word for programs.
    pub reason: Option<&'static str>,
    /// Why, for people.
    pub detail: Option<String>,
    /// What a token was used for.
    pub used_for: Option<&'static str>,
    pub count: Option<u64>,
    /// Of refused logins that got no line of their own: how many addresses were locked out.
    pub lockouts: Option<u64>,
    pub role: Option<&'static str>,
    pub priority: Option<u8>,
    /// Of a new token or a listen key; or whose source a revocation ended.
    pub mounts: Vec<String>,
    pub expires: Option<u64>,
    pub duration_ms: Option<u64>,
    pub bytes: Option<u64>,
    pub codec: Option<String>,
    /// The other server's address, of a relay.
    pub url: Option<String>,
    /// The mount to which listeners were moved.
    pub to: Option<String>,
    /// The ID of a listener.
    pub listener: Option<String>,
    pub connections: Option<u32>,
    pub changes: Vec<Change>,
    /// Of a certificate.
    pub names: Vec<String>,
    /// The server's.
    pub version: Option<&'static str>,
}

impl Record {
    /// It happens now.
    pub fn new(event: Event) -> Self {
        Self {
            at: time::now(),
            since: None,
            event,
            mount: None,
            by: None,
            address: None,
            token: None,
            listen_key: None,
            sub: None,
            jti: None,
            source: None,
            reason: None,
            detail: None,
            used_for: None,
            count: None,
            lockouts: None,
            role: None,
            priority: None,
            mounts: Vec::new(),
            expires: None,
            duration_ms: None,
            bytes: None,
            codec: None,
            url: None,
            to: None,
            listener: None,
            connections: None,
            changes: Vec::new(),
            names: Vec::new(),
            version: None,
        }
    }

    /// On a mount.
    #[must_use]
    pub fn on(mut self, mount: &str) -> Self {
        self.mount = Some(mount.to_owned());
        self
    }

    /// Done by somebody.
    #[must_use]
    pub fn by(mut self, who: Who) -> Self {
        self.by = Some(who);
        self
    }
}

fn is_none<T>(v: &Option<T>) -> bool {
    v.is_none()
}

fn is_empty<T>(v: &[T]) -> bool {
    v.is_empty()
}

/// As it is written.
#[derive(Serialize)]
struct Line {
    v: u32,
    at: String,
    #[serde(skip_serializing_if = "is_none")]
    since: Option<String>,
    event: Event,
    #[serde(skip_serializing_if = "is_none")]
    mount: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    by: Option<Who>,
    #[serde(skip_serializing_if = "is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    token: Option<TokenRef>,
    #[serde(skip_serializing_if = "is_none")]
    listen_key: Option<TokenRef>,
    #[serde(skip_serializing_if = "is_none")]
    sub: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    jti: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    source: Option<Who>,
    #[serde(skip_serializing_if = "is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "is_none")]
    detail: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    used_for: Option<&'static str>,
    #[serde(skip_serializing_if = "is_none")]
    count: Option<u64>,
    #[serde(skip_serializing_if = "is_none")]
    lockouts: Option<u64>,
    #[serde(skip_serializing_if = "is_none")]
    role: Option<&'static str>,
    #[serde(skip_serializing_if = "is_none")]
    priority: Option<u8>,
    #[serde(skip_serializing_if = "is_empty")]
    mounts: Vec<String>,
    #[serde(skip_serializing_if = "is_none")]
    expires: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "is_none")]
    bytes: Option<u64>,
    #[serde(skip_serializing_if = "is_none")]
    codec: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    to: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    listener: Option<String>,
    #[serde(skip_serializing_if = "is_none")]
    connections: Option<u32>,
    #[serde(skip_serializing_if = "is_empty")]
    changes: Vec<Change>,
    #[serde(skip_serializing_if = "is_empty")]
    names: Vec<String>,
    #[serde(skip_serializing_if = "is_none")]
    version: Option<&'static str>,
}

fn cut(mut text: String) -> String {
    if let Some((at, _)) = text.char_indices().nth(MAX_TEXT) {
        text.truncate(at);
        text.push('…');
    }
    text
}

fn first(list: Vec<String>) -> Vec<String> {
    list.into_iter().take(MAX_LIST).map(cut).collect()
}

impl From<Record> for Line {
    fn from(r: Record) -> Self {
        let left_out = r.changes.len().saturating_sub(MAX_LIST);
        let mut changes: Vec<Change> = r.changes.into_iter().take(MAX_LIST).collect();
        for c in &mut changes {
            c.setting = cut(std::mem::take(&mut c.setting));
            c.detail = cut(std::mem::take(&mut c.detail));
        }
        let detail = match left_out {
            0 => r.detail,
            n => Some(format!("{n} more changes, see the server's log")),
        };
        Self {
            v: VERSION,
            at: time::format(r.at),
            since: r.since.map(time::format),
            event: r.event,
            mount: r.mount,
            by: r.by,
            address: r.address,
            token: r.token,
            listen_key: r.listen_key,
            sub: r.sub,
            jti: r.jti,
            source: r.source,
            reason: r.reason,
            detail: detail.map(cut),
            used_for: r.used_for,
            count: r.count,
            lockouts: r.lockouts,
            role: r.role,
            priority: r.priority,
            mounts: first(r.mounts),
            expires: r.expires.map(time::format),
            duration_ms: r.duration_ms,
            bytes: r.bytes,
            codec: r.codec,
            url: r.url.map(cut),
            to: r.to,
            listener: r.listener,
            connections: r.connections,
            changes,
            names: first(r.names),
            version: r.version,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_only_what_there_is() {
        let mut r = Record::new(Event::SourceConnected)
            .on("/live")
            .by(Who::token("7KQ2M9XA", "DJ \"Ana\"\n"));
        r.at = 1_799_092_682_120;
        r.priority = Some(60);
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"v":1,"at":"2027-01-04T19:58:02.120Z","event":"source_connected","mount":"/live","by":{"kind":"token","id":"7KQ2M9XA","name":"DJ \"Ana\"\n"},"priority":60}"#
        );
        let r = Record::new(Event::Reloaded).by(Who::new(Kind::Signal));
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.ends_with(r#""by":{"kind":"signal"}}"#), "{line}");
    }

    #[test]
    fn a_line_has_a_limit() {
        let mut r = Record::new(Event::Reloaded);
        let long = "é".repeat(100_000);
        r.changes = vec![
            Change {
                setting: long.clone(),
                detail: long.clone(),
                applied: true,
                drops: false,
            };
            1000
        ];
        r.names = vec![long; 1000];
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.len() < 500_000, "{}", line.len());
        assert!(line.contains("900 more changes"));
    }

    #[test]
    fn events_have_names() {
        for e in Event::ALL {
            assert_eq!(e.as_str().parse(), Ok(*e));
            assert_eq!(
                serde_json::to_value(e).unwrap(),
                serde_json::Value::from(e.as_str())
            );
        }
        assert!("nothing".parse::<Event>().is_err());
    }
}
