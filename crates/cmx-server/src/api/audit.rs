//! `GET /api/v1/audit`: the audit log, the newest line first.

use cmx_api::query;
use cmx_icy::request::RequestHead;

use super::{error, json};
use crate::audit::NotRead;
use crate::conn::Ctx;

pub(super) async fn list(head: &RequestHead, ctx: &Ctx) -> Vec<u8> {
    let wanted = match query::audit(head.query.as_deref()) {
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
