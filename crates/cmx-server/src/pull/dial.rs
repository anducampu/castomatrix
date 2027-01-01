//! From a relay's settings to a stream: connection, TLS, request, redirects, and the head of the
//! answer.

use bytes::BytesMut;
use cmx_core::config::net::is_public;
use cmx_core::config::{RelayConfig, RelayUrl};
use cmx_icy::response::ResponseHead;

use crate::http_client::{self, Authorities, Connection, Reach, answer, head, open};
use crate::metrics::RelayFailure;
use crate::session::{End, write};

const MAX_REDIRECTS: usize = 3;

/// Why there is no stream. Shown in the log: never with the query of a URL.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error(transparent)]
    Http(#[from] http_client::Failure),
    #[error("the server answered {0}{explained}", explained = explain(*.0))]
    Status(u16),
    #[error("the server redirects {0}")]
    Redirect(&'static str),
    #[error("the URL gives a playlist; use the stream's own URL, which is inside it")]
    Playlist,
    #[error("the URL gives a web page or text ({0}), not audio")]
    NotAudio(String),
    #[error("{}", .0.as_str())]
    Ended(End),
    #[error("the server refuses this login, and plays something else instead ({0})")]
    Instead(&'static str),
    #[error("no audio within reconnect_grace")]
    NoAudio,
}

impl Failure {
    pub(super) fn kind(&self) -> RelayFailure {
        use http_client::Failure as Http;
        match self {
            Self::Http(Http::Lookup(_) | Http::Connect(_) | Http::NoAuthorities | Http::Tls(_)) => {
                RelayFailure::Connect
            }
            Self::Status(_) | Self::Instead(_) => RelayFailure::Refused,
            Self::Ended(_) | Self::NoAudio => RelayFailure::Ended,
            _ => RelayFailure::Answer,
        }
    }
}

fn explain(status: u16) -> &'static str {
    match status {
        401 => " (it asks for a login, or refuses this one)",
        403 => " (refused, or it has all the listeners it takes)",
        404 => " (no such stream, or it is off air)",
        503 => " (it is full, or not ready)",
        _ => "",
    }
}

/// Everything a relay connects with.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Settings {
    pub(super) relay: RelayConfig,
    /// Ready for the request.
    authorization: Option<String>,
}

impl Settings {
    /// `env` looks up the password. Without one the relay logs in to nothing (a warning when the
    /// config was read says so).
    pub(super) fn new(relay: &RelayConfig, env: &dyn Fn(&str) -> Option<String>) -> Self {
        let password = relay.password_env.as_deref().and_then(env);
        let authorization = relay
            .username
            .as_deref()
            .zip(password.filter(|p| !p.is_empty()))
            .map(|(user, password)| cmx_icy::auth::basic(user, &password));
        Self {
            relay: relay.clone(),
            authorization,
        }
    }

    /// The login, if `url` is on the server that the config names: a redirect must not take the
    /// password elsewhere. HTTPS on its usual port is that server too.
    fn authorization_for(&self, url: &RelayUrl) -> Option<&str> {
        let own = &self.relay.url;
        let same = url.is_https() == own.is_https() && url.port() == own.port();
        let secured = url.is_https() && url.port() == 443;
        (url.host() == own.host() && (same || secured))
            .then_some(self.authorization.as_deref())
            .flatten()
    }
}

/// A connection whose stream is about to start.
pub(super) struct Upstream {
    pub(super) stream: Box<dyn Connection>,
    pub(super) head: ResponseHead,
    pub(super) metaint: Option<usize>,
    /// Bytes after the head.
    pub(super) pending: BytesMut,
}

/// Asks for the stream, wherever redirects lead.
pub(super) async fn dial(
    settings: &Settings,
    authorities: &Authorities,
) -> Result<Upstream, Failure> {
    let mut url = settings.relay.url.clone();
    // Where a redirect may lead: from a server on the internet not into the private network.
    let mut reach = Reach::Anywhere;
    for _ in 0..=MAX_REDIRECTS {
        let (stream, address) = open(&url, authorities, reach).await?;
        if is_public(address) {
            reach = Reach::Public;
        }
        let (stream, head, pending) =
            request(stream, &url, settings.authorization_for(&url)).await?;
        match head.status {
            200 => {
                // "Please subscribe" must not go out as this station's programme.
                let denied = crate::denied::HEADER.to_ascii_lowercase();
                if head.header(&denied).is_some() {
                    return Err(Failure::Instead(crate::denied::HEADER));
                }
                check_type(&head)?;
                return Ok(Upstream {
                    metaint: head.metaint().map_err(http_client::Failure::from)?,
                    stream,
                    head,
                    pending,
                });
            }
            301 | 302 | 303 | 307 | 308 => {
                let next = head
                    .header_str("location")
                    .and_then(|to| url.join(to).ok())
                    .ok_or(Failure::Redirect("without a usable URL"))?;
                if url.is_https() && !next.is_https() {
                    return Err(Failure::Redirect("from https:// to http://"));
                }
                tracing::debug!(from = %url, to = %next, "relay redirected");
                url = next;
            }
            status => return Err(Failure::Status(status)),
        }
    }
    Err(Failure::Redirect("too many times"))
}

/// Sends the request and reads the head of the answer, and maybe some of what follows.
async fn request(
    mut stream: Box<dyn Connection>,
    url: &RelayUrl,
    authorization: Option<&str>,
) -> Result<(Box<dyn Connection>, ResponseHead, BytesMut), Failure> {
    let login = authorization.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
    let request = head("GET", url, &format!("Icy-MetaData: 1\r\n{login}"), false);
    if !write(&mut stream, request.as_bytes()).await {
        return Err(http_client::Failure::NoAnswer.into());
    }
    Ok(answer(stream).await?)
}

/// Refuses what is surely no audio, with a reason that helps. Anything else is for the codec
/// detection, which looks at the bytes.
fn check_type(head: &ResponseHead) -> Result<(), Failure> {
    let kind = head.header_str("content-type").unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let kind = kind.to_ascii_lowercase();
    let playlist = ["mpegurl", "scpls", "pls+xml", "xspf"];
    if playlist.iter().any(|p| kind.contains(p)) {
        Err(Failure::Playlist)
    } else if kind.starts_with("text/") || kind == "application/json" {
        Err(Failure::NotAudio(cmx_meta::sanitize(&kind)))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_login_stays_with_its_server() {
        let settings = |url: &str| {
            let relay = RelayConfig {
                url: url.parse().unwrap(),
                username: Some("u".into()),
                password_env: Some("PW".into()),
                on_demand: false,
                reconnect_grace: cmx_core::config::Duration::from_secs(1),
            };
            Settings::new(&relay, &|_| Some("p".into()))
        };
        let http = settings("http://radio.example:8000/a");
        let sent = |s: &Settings, url: &str| s.authorization_for(&url.parse().unwrap()).is_some();
        assert!(sent(&http, "http://radio.example:8000/b"));
        assert!(sent(&http, "https://RADIO.example/b"));
        for other in [
            "http://radio.example/b",
            "https://radio.example:8000/b",
            "http://evil.example:8000/a",
            "http://sub.radio.example:8000/a",
        ] {
            assert!(!sent(&http, other), "{other}");
        }
        assert!(!sent(
            &settings("https://radio.example/a"),
            "http://radio.example/a"
        ));
        let none = Settings::new(&http.relay, &|_| None);
        assert!(!sent(&none, "http://radio.example:8000/a"));
    }
}
