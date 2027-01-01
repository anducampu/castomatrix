//! `GET /<mount>/metadata.json`: the current metadata event as a snapshot for polling clients
//! (spec "Receiving metadata": ESP32 radios, widgets).
//!
//! - `200` with the event in format v1, `ETag: "<seq>"` and `Cache-Control: max-age=1`, so a
//!   CDN absorbs polls. Of a private mount nothing may be kept: `private, no-store`.
//! - `304` without a body when `If-None-Match` holds the current tag (weak `W/"…"` and `*`
//!   match too, RFC 9110 §13.1.2).
//! - `204` before the mount's first title: a v1 event needs a `seq`, and a `404` would read as
//!   "no such mount".

use std::time::SystemTime;

use cmx_icy::request::{Method, RequestHead};

use crate::admission::Admitted;
use crate::cors::Cors;
use crate::response::{self, SERVER};

/// Answers `GET`/`HEAD /<mount>/metadata.json`.
pub(crate) fn answer(head: &RequestHead, mount: &Admitted) -> Vec<u8> {
    let config = mount.config();
    let cors = Cors::of(head, &config.settings);
    let cache = if config.is_private() {
        "private, no-store"
    } else {
        "max-age=1"
    };
    let respond = |status, reason, extra: &[(&str, &str)], body| {
        respond(head, &cors, cache, status, reason, extra, body)
    };
    let Some(state) = mount.metadata() else {
        return respond(204, "No Content", &[], None);
    };
    let etag = format!("\"{}\"", state.seq);
    if head
        .header_str("if-none-match")
        .is_some_and(|v| matches(v, &etag))
    {
        return respond(304, "Not Modified", &[("ETag", &etag)], None);
    }
    let at = state.at_rfc3339();
    let body = state.event_v1(&mount.path, &at).to_json();
    respond(200, "OK", &[("ETag", &etag)], Some(&body))
}

/// A response with `body` as JSON (`HEAD`: its length only); `None`: no body headers.
fn respond(
    head: &RequestHead,
    cors: &Cors<'_>,
    cache: &str,
    status: u16,
    reason: &str,
    extra: &[(&str, &str)],
    body: Option<&str>,
) -> Vec<u8> {
    let mut out = format!(
        "{} {status} {reason}\r\nServer: {SERVER}\r\nDate: {}\r\nCache-Control: {cache}\r\n\
         Connection: close\r\nX-Content-Type-Options: nosniff\r\n",
        head.version.as_str(),
        response::http_date(SystemTime::now()),
    );
    for (name, value) in extra {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    cors.write(&mut out, Some("ETag"));
    if let Some(body) = body {
        out.push_str(&format!(
            "Content-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ));
        if head.method != Method::Head {
            out.push_str(body);
        }
    } else {
        out.push_str("\r\n");
    }
    out.into_bytes()
}

/// `If-None-Match` or `If-Match` (a `*` or a list of entity tags) holds `etag`. Weak comparison,
/// also for `If-Match`: a proxy that compresses makes tags weak, and the `seq` is the same.
pub(crate) fn matches(header: &str, etag: &str) -> bool {
    header
        .split(',')
        .map(str::trim)
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_none_match_forms() {
        let tag = "\"42\"";
        for yes in [
            "\"42\"",
            "W/\"42\"",
            "*",
            "\"1\", \"42\"",
            " \"7\" ,W/\"42\" ",
        ] {
            assert!(matches(yes, tag), "{yes}");
        }
        for no in ["\"41\"", "42", "\"420\"", "", "W/42", "\"4\"\"2\""] {
            assert!(!matches(no, tag), "{no}");
        }
    }
}
