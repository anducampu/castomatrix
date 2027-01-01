//! Titles: `GET /api/v1/mounts/{mount}/history`, and `POST`, `PATCH` and `DELETE` on
//! `/api/v1/mounts/{mount}/metadata` (spec
//! "Metadata"), in metadata format v1.
//!
//! These two are for players, encoders and playout software: also over plain HTTP, and with the
//! mount's source or metadata password.

use std::sync::Arc;

use bytes::BytesMut;
use cmx_auth::{Permission, Token};
use cmx_icy::request::{Method, RequestHead};
use cmx_meta::json::{PatchV1, PostError, PostV1};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{JSON, credential, error, error_body, json, read_body, unauthorized};
use crate::admission::Admitted;
use crate::conn::{Ctx, Peer};
use crate::logins::{Login, Logins};
use crate::metrics::AuthKind;
use crate::mounts::{Edit, MountRuntime, NotEdited};
use crate::response;

#[derive(Serialize)]
struct History<'a> {
    v: u32,
    mount: &'a str,
    events: Vec<cmx_meta::json::EventV1<'a>>,
}

/// Answers `OPTIONS` on the history. Web sites may read it if the mount says so.
pub(crate) fn history_preflight(head: &RequestHead, mount: &MountRuntime) -> Vec<u8> {
    crate::cors::preflight(head.version, head, Some(&mount.config().settings))
}

/// Answers `GET` and `HEAD` on the history.
pub(crate) fn history_answer(head: &RequestHead, mount: &Admitted) -> Vec<u8> {
    let config = mount.config();
    let cors = crate::cors::Cors::of(head, &config.settings);
    let mut extra = Vec::new();
    if let Some(a) = cors.allow {
        extra.push(("Access-Control-Allow-Origin", a));
    }
    if cors.vary {
        extra.push(("Vary", "Origin"));
    }
    if cors.credentials {
        extra.push(("Access-Control-Allow-Credentials", "true"));
    }
    response::with_type(head.version, 200, "OK", JSON, &extra, &history(mount))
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

/// Checks the login and handles `POST`, `PATCH` and `DELETE` on `/api/v1/mounts/{mount}/metadata`. `buf` holds body bytes read with the head.
pub(crate) async fn change_metadata<S>(
    stream: &mut S,
    peer: Peer,
    head: &RequestHead,
    buf: BytesMut,
    mount: &Arc<MountRuntime>,
    ctx: &Ctx,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(left) = ctx.lockout.check(peer) {
        tracing::debug!(%peer, "metadata API refused: address locked out");
        return crate::lockout::too_many(head.version, left);
    }
    let path = &*mount.path;
    let Some(password) = credential(head) else {
        return unauthorized(head, "credentials required");
    };
    let secrets: Vec<_> = [mount.source_password(), mount.metadata_password()]
        .into_iter()
        .flatten()
        .collect();
    let may = Permission::SetMetadata(path);
    let (login, token) = Logins::check(ctx, peer, AuthKind::Api, &secrets, &password, may).await;
    match login {
        Login::LockedOut(left) => return crate::lockout::too_many(head.version, left),
        Login::Busy => return crate::logins::busy(head.version),
        Login::Ok | Login::Wrong => {}
    }
    if login != Login::Ok {
        tracing::info!(mount = %path, %peer, "metadata API refused: bad credentials");
        return unauthorized(head, "wrong credentials");
    }
    if let Some(token) = &token {
        ctx.audit.used(peer, token, "titles", Some(path));
    }
    apply_metadata(stream, head, buf, mount, token.as_deref(), ctx).await
}

/// Sets, changes or clears the title for a client that may; `token`: what it logged in with, if it did with one.
pub(crate) async fn apply_metadata<S>(
    stream: &mut S,
    head: &RequestHead,
    buf: BytesMut,
    mount: &Arc<MountRuntime>,
    token: Option<&Token>,
    ctx: &Ctx,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let path = &*mount.path;
    if head.method == Method::Delete {
        return edit(head, mount, &Edit::Clear);
    }
    let patch = head.method == Method::Patch;
    let json_type = head.header_str("content-type").is_some_and(|t| {
        let t = t.split(';').next().unwrap_or_default().trim();
        t.eq_ignore_ascii_case("application/json")
            || patch && t.eq_ignore_ascii_case("application/merge-patch+json")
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
    let body = match read_body(stream, head, buf, ctx).await {
        Ok(Some(body)) => body,
        Ok(None) => {
            return error(
                head,
                411,
                "Length Required",
                "length_required",
                "send Content-Length",
            );
        }
        Err(answer) => return answer,
    };
    // The body can take a while.
    if token.is_some_and(|t| crate::access::is_revoked(ctx, t)) {
        return unauthorized(head, "wrong credentials");
    }
    if patch {
        return match PatchV1::parse(&body) {
            Ok(patch) => edit(head, mount, &Edit::Patch(patch)),
            Err(e) => invalid(head, &e),
        };
    }
    let (metadata, delay_ms) = match PostV1::parse(&body) {
        Ok(v) => v,
        Err(e) => return invalid(head, &e),
    };
    // A connected source is enough, even before its codec is known (see admin.rs).
    if !mount.is_source_connected() {
        return no_source(head);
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
            applied(head, seq, media_time)
        }
        Err(wait) => too_soon(head, mount, wait),
    }
}

/// Changes or clears the current title, or with `If-Match` only the one the client means.
fn edit(head: &RequestHead, mount: &MountRuntime, edit: &Edit) -> Vec<u8> {
    let path = &*mount.path;
    let wanted = head.header_str("if-match");
    let present = head.header("if-match").is_some();
    let is_meant = |seq: Option<u64>| {
        let is = |(tags, seq): (&str, u64)| crate::snapshot::matches(tags, &format!("\"{seq}\""));
        !present || wanted.zip(seq).is_some_and(is)
    };
    match mount.edit_metadata(edit, is_meant) {
        Ok(done) => {
            if done.changed {
                let title = mount.metadata().map(|m| m.metadata.display_title());
                let title = title.unwrap_or_default();
                tracing::info!(mount = %path, seq = done.seq, %title, "metadata changed (api)");
            }
            applied(head, done.seq, done.media_time)
        }
        Err(NotEdited::NoSource) => no_source(head),
        Err(NotEdited::Changed) => {
            let detail = "the current title is another one than If-Match says";
            error(head, 412, "Precondition Failed", "changed", detail)
        }
        Err(NotEdited::Invalid(e)) => invalid(head, &e),
        Err(NotEdited::TooSoon(wait)) => too_soon(head, mount, wait),
    }
}

fn applied(head: &RequestHead, seq: u64, media_time: std::time::Duration) -> Vec<u8> {
    let media_time_ms = millis(media_time);
    let body = serde_json::to_string(&Applied { seq, media_time_ms }).unwrap_or_default();
    json(head, 200, "OK", &body)
}

fn invalid(head: &RequestHead, e: &PostError) -> Vec<u8> {
    let (code, detail) = match e {
        PostError::Json(d) => ("invalid_json", d),
        PostError::Field(d) => ("invalid_field", d),
    };
    error(head, 400, "Bad Request", code, detail)
}

fn no_source(head: &RequestHead) -> Vec<u8> {
    let detail = "the mount has no source connected";
    error(head, 409, "Conflict", "no_source", detail)
}

fn too_soon(head: &RequestHead, mount: &MountRuntime, wait: std::time::Duration) -> Vec<u8> {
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
