//! `GET /api/v1/audit`: the audit log, the newest line first.

use cmx_audit::{Query, time};
use cmx_icy::query;
use cmx_icy::request::RequestHead;

use super::{error, json};
use crate::audit::NotRead;
use crate::conn::Ctx;

/// The query of the request, or what is wrong with it.
fn wanted(head: &RequestHead) -> Result<Query, &'static str> {
    let mut wanted = Query {
        limit: cmx_api::DEFAULT_PAGE,
        ..Query::default()
    };
    for (key, value) in head.query.as_deref().map(query::parse).unwrap_or_default() {
        let value = std::str::from_utf8(&value).map_err(|_| "the query is not UTF-8")?;
        let when = || {
            let e = "since and until must be a day or a time in UTC: 2027-01-04 or 2027-01-04T19:58:02Z";
            time::parse(value).ok_or(e)
        };
        match &*key {
            "since" => wanted.since = Some(when()?),
            "until" => wanted.until = Some(when()?),
            "mount" => wanted.mount = Some(value.to_owned()),
            "token" => wanted.token = Some(value.to_owned()),
            "event" => {
                let event = value.parse().map_err(|()| "there is no such event")?;
                wanted.event = Some(event);
            }
            "cursor" => {
                let e = "cursor must be the next of an answer";
                wanted.cursor = Some(value.parse().map_err(|()| e)?);
            }
            "limit" => {
                let limit = value.parse().ok();
                wanted.limit = limit
                    .filter(|n| (1..=cmx_api::MAX_PAGE).contains(n))
                    .ok_or("limit must be a number from 1 to 1000")?;
            }
            // Ignored, a typing error would show lines that nobody asked for.
            _ => {
                return Err(
                    "the query may have since, until, mount, token, event, limit and cursor",
                );
            }
        }
    }
    Ok(wanted)
}

pub(super) async fn list(head: &RequestHead, ctx: &Ctx) -> Vec<u8> {
    let wanted = match wanted(head) {
        Ok(wanted) => wanted,
        Err(e) => return error(head, 400, "Bad Request", "invalid_field", e),
    };
    let page = match ctx.audit.read(wanted).await {
        Ok(page) => page,
        Err(NotRead::Off) => {
            let detail = "the server has no state directory for an audit log";
            return error(head, 503, "Service Unavailable", "no_audit_log", detail);
        }
        Err(NotRead::Busy) => {
            let detail = "another request is reading the audit log; try again";
            return error(head, 503, "Service Unavailable", "busy", detail);
        }
        Err(NotRead::Failed) => {
            let detail = "the audit log can't be read; the server's log says why";
            return error(head, 500, "Internal Server Error", "failed", detail);
        }
    };
    // Each line is JSON already, and goes out as it is, with fields of later versions.
    let next = page.next.map_or("null".to_owned(), |c| format!("\"{c}\""));
    let body = format!(
        "{{\"events\":[{}],\"next\":{next},\"unreadable\":{}}}",
        page.lines.join(","),
        page.unreadable
    );
    json(head, 200, "OK", &body)
}
