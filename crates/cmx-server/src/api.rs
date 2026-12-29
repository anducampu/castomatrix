//! `/api/v1/...` (spec "Metadata"): JSON answers in metadata format v1.
//!
//! - `GET /api/v1/mounts/{mount}/history`: the mount's last 50 events, oldest first
//!   (`{"v":1,"mount":"/live","events":[...]}`, schema `docs/schema/metadata-v1.json`
//!   `$defs/history`). `{mount}` is the mount path without its leading `/`.
//! - `POST /api/v1/mounts/{mount}/metadata` (spec "Sending metadata"): a JSON update
//!   (`docs/schema/metadata-post-v1.json`) with an access token for the
//!   mount, or its source or metadata password, as a Bearer token or Basic auth. Answers `200 {"seq": N}`, `202` for a `delay_ms` update, or a
//!   JSON error.
//!
//! No mount is private in v0.1; once listener auth lands (v0.2) private mounts need the
//! stream's credential here too.

use bytes::BytesMut;
use cmx_auth::Permission;
use cmx_icy::auth::parse_basic;
use cmx_icy::request::{Method, RequestHead};
use cmx_meta::json::{PostError, PostV1};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::conn::{Ctx, Peer};
use crate::logins::{Login, Logins};
use crate::metrics::AuthKind;
use crate::mounts::MountRuntime;
use crate::response;

#[derive(Serialize)]
struct History<'a> {
    v: u32,
    mount: &'a str,
    events: Vec<cmx_meta::json::EventV1<'a>>,
}

/// Answers a request routed to `/api/...`.
pub(crate) fn serve(head: &RequestHead, path: &str, ctx: &Ctx) -> Vec<u8> {
    let answer = answer(head, path, ctx);
    if head.method == Method::Head {
        return response::head_of(answer);
    }
    answer
}

fn answer(head: &RequestHead, path: &str, ctx: &Ctx) -> Vec<u8> {
    let version = head.version;
    let rest = path.strip_prefix("/api/v1/mounts/");
    if let Some(id) = rest.and_then(|r| r.strip_suffix("/history")) {
        let Some(mount) = find(id, ctx) else {
            return error(head, 404, "Not Found", "unknown_mount", "no such mount");
        };
        let origins = &mount.config().settings.cors_origins;
        if head.method == Method::Options {
            return crate::cors::preflight(version, head, origins);
        }
        if !matches!(head.method, Method::Get | Method::Head) {
            return response::with_type(
                version,
                405,
                "Method Not Allowed",
                JSON,
                &[("Allow", "GET, HEAD, OPTIONS")],
                &error_body("method_not_allowed", "use GET"),
            );
        }
        let cors = crate::cors::Cors::of(head, origins);
        let mut extra = Vec::new();
        if let Some(a) = cors.allow {
            extra.push(("Access-Control-Allow-Origin", a));
        }
        if cors.vary {
            extra.push(("Vary", "Origin"));
        }
        return response::with_type(version, 200, "OK", JSON, &extra, &history(&mount));
    }
    if let Some(id) = rest.and_then(|r| r.strip_suffix("/metadata")) {
        if find(id, ctx).is_none() {
            return error(head, 404, "Not Found", "unknown_mount", "no such mount");
        }
        // POST is handled by `post_metadata`; OPTIONS has no CORS here (not for browsers).
        return response::with_type(
            version,
            405,
            "Method Not Allowed",
            JSON,
            &[("Allow", "POST")],
            &error_body("method_not_allowed", "use POST"),
        );
    }
    error(head, 404, "Not Found", "not_found", "no such endpoint")
}

const JSON: &str = "application/json; charset=utf-8";

/// The mount whose history `path` is.
pub(crate) fn history_mount(path: &str, ctx: &Ctx) -> Option<std::sync::Arc<MountRuntime>> {
    let id = path
        .strip_prefix("/api/v1/mounts/")?
        .strip_suffix("/history")?;
    find(id, ctx)
}

/// The mount whose path is `/` + `id`.
fn find(id: &str, ctx: &Ctx) -> Option<std::sync::Arc<MountRuntime>> {
    if id.is_empty() {
        return None;
    }
    ctx.mounts.get(&format!("/{id}"))
}

fn history(mount: &MountRuntime) -> String {
    let events = mount.history();
    let at: Vec<String> = events.iter().map(|e| e.at_rfc3339()).collect();
    let path = &*mount.path;
    let doc = History {
        v: cmx_meta::json::VERSION,
        mount: path,
        events: events
            .iter()
            .zip(&at)
            .map(|(e, at)| e.event_v1(path, at))
            .collect(),
    };
    // Strings and integers only: can't fail. An empty list rather than a panic if it did.
    serde_json::to_string(&doc).unwrap_or_else(|_| {
        format!(
            "{{\"v\":1,\"mount\":{},\"events\":[]}}",
            serde_json::Value::from(path)
        )
    })
}

pub(crate) fn json(head: &RequestHead, status: u16, reason: &str, body: &str) -> Vec<u8> {
    response::with_type(head.version, status, reason, JSON, &[], body)
}

/// `{"error": "<code>", "detail": "<text>"}` (spec "Sending metadata": honest answers).
#[derive(Serialize)]
struct ApiError<'a> {
    error: &'a str,
    detail: &'a str,
}

fn error_body(code: &str, detail: &str) -> String {
    serde_json::to_string(&ApiError {
        error: code,
        detail,
    })
    .unwrap_or_default()
}

pub(crate) fn error(
    head: &RequestHead,
    status: u16,
    reason: &str,
    code: &str,
    detail: &str,
) -> Vec<u8> {
    json(head, status, reason, &error_body(code, detail))
}

/// Largest accepted body (spec "Sending metadata": 16 KiB).
pub(crate) const MAX_BODY: usize = 16 * 1024;

/// The mount of `/api/v1/mounts/{mount}/metadata`, if `path` has that form.
pub(crate) fn metadata_post_mount(path: &str) -> Option<&str> {
    path.strip_prefix("/api/v1/mounts/")
        .and_then(|r| r.strip_suffix("/metadata"))
}

/// The password a request carries: `Authorization: Bearer <token>` or Basic (any user name).
/// Never logged.
fn credential(head: &RequestHead) -> Option<Vec<u8>> {
    let value = head.header("authorization")?;
    if let Some(basic) = parse_basic(value) {
        return Some(basic.password);
    }
    let value = value.trim_ascii();
    let space = value.iter().position(|&b| b == b' ')?;
    let (scheme, token) = value.split_at(space);
    let token = token.trim_ascii();
    (scheme.eq_ignore_ascii_case(b"bearer") && !token.is_empty()).then(|| token.to_vec())
}

#[derive(Serialize)]
struct Applied {
    seq: u64,
    media_time_ms: u64,
}

#[derive(Serialize)]
struct Scheduled {
    scheduled: bool,
    delay_ms: u64,
    /// Where the change should land: the mount clock now plus `delay_ms` (it is applied on a
    /// wall-clock timer, the same for a live source).
    media_time_ms: u64,
}

fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Handles `POST /api/v1/mounts/{mount}/metadata`. `buf` holds body bytes read with the head.
pub(crate) async fn post_metadata<S>(
    stream: &mut S,
    peer: Peer,
    head: &RequestHead,
    mut buf: BytesMut,
    id: &str,
    ctx: &Ctx,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(left) = ctx.lockout.check(peer) {
        tracing::debug!(%peer, "metadata API refused: address locked out");
        return crate::lockout::too_many(head.version, left);
    }
    let Some(mount) = find(id, ctx) else {
        return error(head, 404, "Not Found", "unknown_mount", "no such mount");
    };
    let path = &*mount.path;
    let Some(password) = credential(head) else {
        return unauthorized(head, "credentials required");
    };
    let secrets: Vec<_> = [mount.source_password(), mount.metadata_password()]
        .into_iter()
        .flatten()
        .collect();
    let may = Permission::SetMetadata(path);
    let (login, _) = Logins::check(ctx, peer, AuthKind::Api, &secrets, &password, may).await;
    match login {
        Login::LockedOut(left) => return crate::lockout::too_many(head.version, left),
        Login::Busy => return crate::logins::busy(head.version),
        Login::Ok | Login::Wrong => {}
    }
    if login != Login::Ok {
        tracing::info!(mount = %path, %peer, "metadata API refused: bad credentials");
        return unauthorized(head, "wrong credentials");
    }

    let json_type = head.header_str("content-type").is_some_and(|t| {
        t.split(';')
            .next()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
    });
    if !json_type {
        return error(
            head,
            415,
            "Unsupported Media Type",
            "unsupported_media_type",
            "send Content-Type: application/json",
        );
    }
    if head.header("transfer-encoding").is_some() {
        return error(
            head,
            411,
            "Length Required",
            "length_required",
            "send Content-Length, not chunked",
        );
    }
    let Some(len) = head
        .header_str("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    else {
        return error(
            head,
            411,
            "Length Required",
            "length_required",
            "send Content-Length",
        );
    };
    if len > MAX_BODY {
        return error(
            head,
            413,
            "Content Too Large",
            "too_large",
            "the body is limited to 16 KiB",
        );
    }
    if head
        .header_str("expect")
        .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"))
    {
        let cont = format!("{} 100 Continue\r\n\r\n", head.version.as_str());
        if stream.write_all(cont.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return Vec::new();
        }
    }
    let limit = ctx.cfg().limits.header_timeout.as_std();
    let read = timeout(limit, async {
        while buf.len() < len {
            if stream.read_buf(&mut buf).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    if !matches!(read, Ok(Ok(()))) {
        return error(
            head,
            400,
            "Bad Request",
            "incomplete_body",
            "the body ended early or took too long",
        );
    }
    // Bytes after the body (pipelining) are ignored: the connection closes after the answer.
    let (metadata, delay_ms) = match PostV1::parse(&buf[..len]) {
        Ok(v) => v,
        Err(PostError::Json(d)) => return error(head, 400, "Bad Request", "invalid_json", &d),
        Err(PostError::Field(d)) => return error(head, 400, "Bad Request", "invalid_field", &d),
    };
    // A connected source is enough, even before its codec is known (see admin.rs).
    if !mount.is_source_connected() {
        return error(
            head,
            409,
            "Conflict",
            "no_source",
            "the mount has no source connected",
        );
    }
    let title = metadata.display_title();
    if delay_ms > 0 {
        mount.schedule_metadata(metadata, std::time::Duration::from_millis(delay_ms));
        tracing::info!(mount = %path, delay_ms, %title, "metadata scheduled (api)");
        let body = serde_json::to_string(&Scheduled {
            scheduled: true,
            delay_ms,
            media_time_ms: millis(mount.ring().stats().media_time).saturating_add(delay_ms),
        })
        .unwrap_or_default();
        return json(head, 202, "Accepted", &body);
    }
    match mount.try_update_metadata(metadata) {
        Ok((seq, media_time)) => {
            tracing::info!(mount = %path, seq, %title, "metadata updated (api)");
            let media_time_ms = millis(media_time);
            let body = serde_json::to_string(&Applied { seq, media_time_ms }).unwrap_or_default();
            json(head, 200, "OK", &body)
        }
        Err(wait) => {
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            let detail = format!(
                "metadata_rate_limit allows one update per {}; retry after {secs} s",
                mount.config().settings.metadata_rate_limit
            );
            response::with_type(
                head.version,
                429,
                "Too Many Requests",
                JSON,
                &[("Retry-After", &secs.to_string())],
                &error_body("rate_limited", &detail),
            )
        }
    }
}

fn unauthorized(head: &RequestHead, detail: &str) -> Vec<u8> {
    response::with_type(
        head.version,
        401,
        "Unauthorized",
        JSON,
        &[(
            "WWW-Authenticate",
            "Bearer realm=\"Castomatrix\", Basic realm=\"Castomatrix\"",
        )],
        &error_body("unauthorized", detail),
    )
}
