//! CORS for the JSON channels (spec "Receiving metadata" → cross-origin access): status JSON,
//! SSE `/<mount>/metadata`, snapshot `/<mount>/metadata.json` and the history API.
//!
//! A mount's `cors_origins` decides: `["*"]` sends `Access-Control-Allow-Origin: *`; a list
//! echoes the request's `Origin` only when it is listed, always with `Vary: Origin` so caches
//! keep answers per origin apart; `[]` sends nothing. Only a private mount lets a page send a login, and
//! only a listed one: it never has `["*"]`.

use cmx_core::config::{Access, AuthMethod, Config, MountConfig, MountSettings};
use cmx_icy::request::{RequestHead, Version};

use crate::response::SERVER;

/// How long a browser may cache a preflight answer, in seconds.
const PREFLIGHT_MAX_AGE: &str = "600";

/// The CORS answer for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cors<'a> {
    /// `Access-Control-Allow-Origin` value, if any.
    pub(crate) allow: Option<&'a str>,
    /// The answer depends on `Origin`.
    pub(crate) vary: bool,
    /// The page may send the listener's login.
    pub(crate) credentials: bool,
}

impl<'a> Cors<'a> {
    /// For a channel of one mount configured with `origins`.
    pub(crate) fn for_mount(origins: &[String], origin: Option<&'a str>) -> Self {
        Self::for_lists(std::iter::once(origins), origin)
    }

    /// For a document covering every public mount (status JSON): `*` if any mount allows every
    /// site, else the request's origin if some mount lists it.
    pub(crate) fn for_all(mounts: &[MountConfig], origin: Option<&'a str>) -> Self {
        Self::for_lists(
            mounts
                .iter()
                .filter(|m| !m.is_private())
                .map(|m| m.settings.cors_origins.as_slice()),
            origin,
        )
    }

    /// For `/auth/session`: pages that a mount with tokens lists may send one.
    pub(crate) fn for_tokens(mounts: &[MountConfig], origin: Option<&'a str>) -> Self {
        let lists = mounts
            .iter()
            .filter(|m| m.takes(AuthMethod::Token))
            .map(|m| m.settings.cors_origins.as_slice());
        let cors = Self::for_lists(lists, origin);
        Self {
            // The config doesn't allow `*` there.
            allow: cors.allow.filter(|a| *a != "*"),
            credentials: cors.allow.is_some(),
            ..cors
        }
    }

    fn for_lists<'l>(
        lists: impl Iterator<Item = &'l [String]> + Clone,
        origin: Option<&'a str>,
    ) -> Self {
        if lists.clone().any(|l| l.iter().any(|o| o == "*")) {
            return Self {
                allow: Some("*"),
                vary: false,
                credentials: false,
            };
        }
        let vary = lists.clone().any(|l| !l.is_empty());
        let allow = origin.filter(|o| lists.clone().any(|l| l.iter().any(|x| x == o)));
        Self {
            allow,
            vary,
            credentials: false,
        }
    }

    /// For `head`'s `Origin` header, on a channel of a mount with these settings.
    pub(crate) fn of(head: &'a RequestHead, settings: &MountSettings) -> Self {
        let cors = Self::for_mount(&settings.cors_origins, head.header_str("origin"));
        let private = settings.access == Access::Private;
        Self {
            // The config doesn't allow `*` there.
            allow: cors.allow.filter(|a| !private || *a != "*"),
            credentials: private && cors.allow.is_some(),
            ..cors
        }
    }

    /// Adds the header lines to a complete response.
    pub(crate) fn add_to(&self, mut response: Vec<u8>) -> Vec<u8> {
        let mut lines = String::new();
        self.write(&mut lines, None);
        if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
            response.splice(end + 2..end + 2, lines.into_bytes());
        }
        response
    }

    /// Appends the response header lines (each ending in CRLF). `expose`: response headers
    /// browser code may read (e.g. `ETag`), sent only when the origin is allowed.
    pub(crate) fn write(&self, out: &mut String, expose: Option<&str>) {
        if let Some(a) = self.allow {
            out.push_str("Access-Control-Allow-Origin: ");
            out.push_str(a);
            out.push_str("\r\n");
            if self.credentials {
                out.push_str("Access-Control-Allow-Credentials: true\r\n");
            }
            if let Some(e) = expose {
                out.push_str("Access-Control-Expose-Headers: ");
                out.push_str(e);
                out.push_str("\r\n");
            }
        }
        if self.vary {
            out.push_str("Vary: Origin\r\n");
        }
    }
}

/// The mount whose JSON channel `path` is (`/<mount>/metadata` or `/<mount>/metadata.json`).
pub(crate) fn channel_mount<'c>(path: &str, cfg: &'c Config) -> Option<&'c MountConfig> {
    ["/metadata", "/metadata.json"]
        .into_iter()
        .find_map(|suffix| path.strip_suffix(suffix).and_then(|m| cfg.mount(m)))
}

/// `204` answer to a preflight `OPTIONS` on a JSON channel of a mount (`None`: there is none). Without
/// an allowed origin there are no CORS headers, so the browser blocks the real request.
pub(crate) fn preflight(
    version: Version,
    head: &RequestHead,
    mount: Option<&MountSettings>,
) -> Vec<u8> {
    let cors = mount.map_or_else(|| Cors::for_mount(&[], None), |m| Cors::of(head, m));
    let headers = if cors.credentials {
        "Last-Event-ID, If-None-Match, Authorization"
    } else {
        "Last-Event-ID, If-None-Match"
    };
    allowing(version, &cors, "GET, HEAD", headers)
}

/// The same for `/auth/session`.
pub(crate) fn preflight_for_session(version: Version, cors: &Cors<'_>) -> Vec<u8> {
    allowing(version, cors, "POST, DELETE", "Authorization")
}

fn allowing(version: Version, cors: &Cors<'_>, methods: &str, headers: &str) -> Vec<u8> {
    let mut out = format!(
        "{} 204 No Content\r\nServer: {SERVER}\r\nConnection: close\r\n",
        version.as_str()
    );
    cors.write(&mut out, None);
    if cors.allow.is_some() {
        out.push_str(&format!(
            "Access-Control-Allow-Methods: {methods}\r\n\
             Access-Control-Allow-Headers: {headers}\r\n\
             Access-Control-Max-Age: {PREFLIGHT_MAX_AGE}\r\n"
        ));
    }
    out.push_str("\r\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn lines(c: Cors<'_>, expose: Option<&str>) -> String {
        let mut s = String::new();
        c.write(&mut s, expose);
        s
    }

    #[test]
    fn star_allows_everyone_without_vary() {
        let any = list(&["*"]);
        for origin in [None, Some("https://x.example")] {
            let c = Cors::for_mount(&any, origin);
            assert_eq!(
                c,
                Cors {
                    allow: Some("*"),
                    vary: false,
                    credentials: false,
                }
            );
        }
        assert_eq!(
            lines(Cors::for_mount(&any, None), Some("ETag")),
            "Access-Control-Allow-Origin: *\r\nAccess-Control-Expose-Headers: ETag\r\n"
        );
    }

    #[test]
    fn a_list_echoes_listed_origins_only_and_always_varies() {
        let l = list(&["https://radio.example", "http://localhost:3000"]);
        let c = Cors::for_mount(&l, Some("https://radio.example"));
        assert_eq!(
            lines(c, None),
            "Access-Control-Allow-Origin: https://radio.example\r\nVary: Origin\r\n"
        );
        for other in [
            Some("https://evil.example"),
            Some("https://RADIO.example"),
            Some("https://radio.example/"),
            Some("null"),
            None,
        ] {
            let c = Cors::for_mount(&l, other);
            assert_eq!(lines(c, Some("ETag")), "Vary: Origin\r\n", "{other:?}");
        }
    }

    #[test]
    fn an_empty_list_sends_nothing() {
        let c = Cors::for_mount(&[], Some("https://radio.example"));
        assert_eq!(
            c,
            Cors {
                allow: None,
                vary: false,
                credentials: false,
            }
        );
        assert_eq!(lines(c, Some("ETag")), "");
    }
}
