//! `GET /status-json.xsl`: the Icecast-compatible status document (spec "Icecast compatibility
//! and migration"), generated natively. Shape from observing Icecast 2.4.4 over the network
//! (`tests/fixtures/observed/icecast-2.4.4/status-json-*.json`, README "status-json.xsl"):
//!
//! - `{"icestats": {...}}` with `admin`, `host`, `location`, `server_id`, `server_start`,
//!   `server_start_iso8601`, then `source`, then `"dummy": null`.
//! - `source` lists mounts with a connected source: absent with none, an object with one, an
//!   array sorted by mount path with two or more.
//! - Per source, keys in alphabetical order with `"dummy": null` last.
//!
//! Where Castomatrix differs: times are UTC (`+0000`) rather than local time, and text is
//! always valid UTF-8 (Icecast shows mojibake or HTML entities for non-Latin titles).

use std::net::IpAddr;
use std::time::SystemTime;

use cmx_core::config::{ListenAddress, ListenConfig};
use cmx_icy::request::{Method, RequestHead};
use serde::Serialize;

use crate::conn::Ctx;
use crate::mounts::{Announced, MountRuntime};
use crate::response::{self, SERVER};

/// Observed defaults (Icecast 2.4.4) when neither the mount nor its source sets a value.
const DEFAULT_GENRE: &str = "various";
const DEFAULT_DESCRIPTION: &str = "Unspecified description";

/// Longest `Host` header used in the document.
const MAX_HOST: usize = 255;

#[derive(Serialize)]
struct Document<'a> {
    icestats: IceStats<'a>,
}

#[derive(Serialize)]
struct IceStats<'a> {
    admin: &'a str,
    host: &'a str,
    location: &'a str,
    server_id: String,
    server_start: String,
    server_start_iso8601: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<Sources<'a>>,
    dummy: (),
}

#[derive(Serialize)]
#[serde(untagged)]
enum Sources<'a> {
    One(Box<Source<'a>>),
    Many(Vec<Source<'a>>),
}

/// A mount on air, also for `/admin/stats`.
#[derive(Serialize)]
pub(crate) struct Source<'a> {
    pub(crate) genre: String,
    pub(crate) listener_peak: usize,
    pub(crate) listeners: usize,
    pub(crate) listenurl: String,
    pub(crate) server_description: String,
    pub(crate) server_name: String,
    pub(crate) server_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) server_url: Option<String>,
    pub(crate) stream_start: String,
    pub(crate) stream_start_iso8601: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) subtype: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) title: Option<String>,
    dummy: (),
}

/// Answers `GET`/`HEAD /status-json.xsl`.
/// `https`: the request came through a trusted proxy that says the client used HTTPS
/// (`X-Forwarded-Proto`), so `listenurl` uses it too.
/// `client`: mounts whose lists keep this address out are left out, and private ones always.
pub(crate) fn json(
    head: &RequestHead,
    listen: &ListenConfig,
    ctx: &Ctx,
    https: bool,
    client: Option<IpAddr>,
) -> Vec<u8> {
    let authority = authority(head.header_str("host"), listen);
    let scheme = if https { "https" } else { "http" };
    let body = document(ctx, &authority, scheme, client);
    let cors = crate::cors::Cors::for_all(&ctx.cfg().mounts, head.header_str("origin"));

    // Headers as observed (`status-json.headers`); the status line follows the request.
    let mut out = format!(
        "{} 200 OK\r\nServer: {SERVER}\r\nConnection: close\r\nDate: {}\r\n\
         Content-Type: application/json; charset=UTF-8\r\nCache-Control: no-cache, no-store\r\n\
         Expires: Mon, 26 Jul 1997 05:00:00 GMT\r\nPragma: no-cache\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n",
        head.version.as_str(),
        response::http_date(SystemTime::now()),
        body.len()
    );
    cors.write(&mut out, None);
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    if head.method != Method::Head {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

/// The JSON text. `authority` is `host[:port]` for `host` and every `listenurl`.
fn document(ctx: &Ctx, authority: &str, scheme: &str, client: Option<IpAddr>) -> String {
    let cfg = ctx.cfg();
    let server = &cfg.server;
    let mounts = ctx.mounts.sorted();
    let mut sources: Vec<Source<'_>> = mounts
        .iter()
        .filter(|m| crate::transport::listed(&m.config().settings, client))
        .filter_map(|m| source(m, authority, scheme, &server.name))
        .collect();
    let doc = Document {
        icestats: IceStats {
            admin: server.admin_contact.as_deref().unwrap_or(""),
            host: host_only(authority),
            location: server.location.as_deref().unwrap_or(""),
            server_id: format!("Castomatrix {}", env!("CARGO_PKG_VERSION")),
            server_start: response::rfc2822_date(ctx.started),
            server_start_iso8601: response::iso8601_date(ctx.started),
            source: match sources.len() {
                0 => None,
                1 => sources.pop().map(|s| Sources::One(Box::new(s))),
                _ => Some(Sources::Many(sources)),
            },
            dummy: (),
        },
    };
    // Plain structs of strings and numbers: serialising can't fail. Fall back to an empty
    // document rather than panic if it ever did.
    serde_json::to_string(&doc).unwrap_or_else(|_| "{\"icestats\":{}}".to_owned())
}

/// One live mount, or `None` while it has no source.
pub(crate) fn source<'a>(
    m: &'a MountRuntime,
    authority: &str,
    scheme: &str,
    station: &str,
) -> Option<Source<'a>> {
    let info = m.live_info()?;
    let started = m.session_started().unwrap_or(SystemTime::UNIX_EPOCH);
    let mc = m.config();
    let a = Announced::new(&mc.settings, &info.source, station);
    let title = m
        .metadata()
        .map(|meta| meta.metadata.display_title())
        .filter(|t| !t.is_empty());
    Some(Source {
        genre: a.genre.unwrap_or(DEFAULT_GENRE).to_owned(),
        listener_peak: m.listener_peak(),
        listeners: m.listeners(),
        listenurl: format!("{scheme}://{authority}{}", m.path),
        server_description: a.description.unwrap_or(DEFAULT_DESCRIPTION).to_owned(),
        server_name: a.name.to_owned(),
        server_type: info.content_type.clone(),
        server_url: a.url.map(str::to_owned),
        stream_start: response::rfc2822_date(started),
        stream_start_iso8601: response::iso8601_date(started),
        subtype: info.subtype,
        title,
        dummy: (),
    })
}

/// `host[:port]` the client used, if the `Host` header is a plain host name, IPv4 or bracketed
/// IPv6 address with an optional port; otherwise the listener's own address. Anything else
/// (spaces, quotes, `/`, `@`) never reaches the document.
pub(crate) fn authority(host: Option<&str>, listen: &ListenConfig) -> String {
    if let Some(h) = host.filter(|h| valid_authority(h)) {
        return h.to_ascii_lowercase();
    }
    match &listen.address {
        ListenAddress::Tcp(addr) if addr.ip().is_unspecified() => {
            format!("localhost:{}", addr.port())
        }
        ListenAddress::Tcp(addr) => addr.to_string(),
        ListenAddress::Unix(_) => "localhost".to_owned(),
    }
}

pub(crate) fn valid_authority(h: &str) -> bool {
    if h.is_empty() || h.len() > MAX_HOST {
        return false;
    }
    let (host, port) = if let Some(rest) = h.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return false;
        };
        if v6.is_empty()
            || !v6
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return false;
        }
        match after {
            "" => return true,
            p => match p.strip_prefix(':') {
                Some(port) => (None, port),
                None => return false,
            },
        }
    } else {
        match h.split_once(':') {
            Some((host, port)) => (Some(host), port),
            None => (Some(h), ""),
        }
    };
    let host_ok = host.is_none_or(|n| {
        !n.is_empty()
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    });
    let port_ok =
        port.is_empty() && !h.ends_with(':') || (port.len() <= 5 && port.parse::<u16>().is_ok());
    host_ok && port_ok
}

/// The host part of a valid authority (`[::1]:8080` → `[::1]`, `radio.example:80` → `radio.example`).
pub(crate) fn host_only(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority.find(']').map_or(authority, |i| &authority[..=i]);
    }
    authority.split(':').next().unwrap_or(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listen(addr: &str) -> ListenConfig {
        let cfg = cmx_core::config::Config::parse(&format!("[[listen]]\naddress = \"{addr}\"\n"))
            .unwrap();
        cfg.listen[0].clone()
    }

    #[test]
    fn authority_comes_from_a_clean_host_header_or_the_listener() {
        let l = listen("0.0.0.0:8080");
        assert_eq!(
            authority(Some("Radio.Example.com"), &l),
            "radio.example.com"
        );
        assert_eq!(
            authority(Some("radio.example.com:8443"), &l),
            "radio.example.com:8443"
        );
        assert_eq!(
            authority(Some("[2001:db8::1]:8080"), &l),
            "[2001:db8::1]:8080"
        );
        assert_eq!(authority(Some("[::1]"), &l), "[::1]");
        // Not a host name by the book, but container names have it.
        assert_eq!(authority(Some("my_radio:8000"), &l), "my_radio:8000");
        for bad in [
            "",
            "evil.com/x",
            "a b",
            "x\"y",
            "user@host",
            "host:",
            "host:99999",
            "host:80:80",
            "[::1",
            "[::1]x",
            "<script>",
        ] {
            assert_eq!(authority(Some(bad), &l), "localhost:8080", "{bad:?}");
        }
        assert_eq!(authority(None, &l), "localhost:8080");
        assert_eq!(authority(Some(&"a".repeat(300)), &l), "localhost:8080");
        assert_eq!(authority(None, &listen("127.0.0.1:9000")), "127.0.0.1:9000");
    }

    #[test]
    fn host_only_drops_the_port() {
        assert_eq!(host_only("radio.example:80"), "radio.example");
        assert_eq!(host_only("radio.example"), "radio.example");
        assert_eq!(host_only("[::1]:8080"), "[::1]");
    }
}
