//! Access tokens: list, make, change and revoke.

use std::sync::Arc;

use bytes::BytesMut;
use cmx_api::answers::{self, NewToken, TokenChange, TokenRevoked};
use cmx_audit::Event;
use cmx_auth::{ChangeError, Token, Tokens, unix_now};
use cmx_icy::request::RequestHead;
use tokio::io::{AsyncRead, AsyncWrite};

use super::show::date;
use super::{Who, done, error, ok, read_json};
use crate::conn::Ctx;

/// Longest time a token can be made for: 100 years.
pub(super) const MAX_EXPIRES_IN: u64 = 36_525 * 24 * 3600;

fn shown<'a>(t: &'a Token, now: u64, token: Option<&'a str>) -> answers::Token<'a> {
    answers::Token {
        id: &t.id,
        name: &t.name,
        role: t.role,
        mounts: &t.mounts,
        priority: t.role.publishes().then(|| t.priority()),
        created: date(t.created),
        expires: t.expires.map(date),
        expired: t.is_expired(now),
        last_used: t.last_used().map(date),
        token,
    }
}

/// The tokens, or the answer if there is no state file for them.
pub(super) fn open(head: &RequestHead, ctx: &Ctx) -> Result<Arc<Tokens>, Vec<u8>> {
    ctx.access.tokens().map_err(|why| {
        error(
            head,
            503,
            "Service Unavailable",
            "no_state_file",
            &format!("the server has no usable state file: {why}"),
        )
    })
}

pub(super) fn no_body(head: &RequestHead) -> Vec<u8> {
    let detail = "send Content-Length and a body in JSON";
    error(head, 400, "Bad Request", "invalid_json", detail)
}

pub(super) fn failed(head: &RequestHead, e: &ChangeError) -> Vec<u8> {
    let (status, reason, code) = match e {
        ChangeError::NoLongerAllowed => {
            return super::challenge(head, super::BEARER, "not a valid access token");
        }
        ChangeError::Token(_) | ChangeError::Key(_) | ChangeError::BadId => {
            (400, "Bad Request", "invalid_field")
        }
        ChangeError::TooManyRevoked | ChangeError::RevokedShare(_) => {
            (503, "Service Unavailable", "too_many_revoked")
        }
        ChangeError::TooMany => (409, "Conflict", "too_many_tokens"),
        ChangeError::NoSuchToken => (404, "Not Found", "unknown_token"),
        ChangeError::TooManyKeys | ChangeError::KeyShare(_) => {
            (409, "Conflict", "too_many_listen_keys")
        }
        ChangeError::NoSuchKey => (404, "Not Found", "unknown_listen_key"),
        ChangeError::Store(_) | ChangeError::RevokedInMemoryOnly(_) | ChangeError::Failed => {
            tracing::error!("tokens: {e}");
            (500, "Internal Server Error", "not_saved")
        }
    };
    error(head, status, reason, code, &e.to_string())
}

pub(super) fn list(head: &RequestHead, ctx: &Ctx) -> Vec<u8> {
    let tokens = match open(head, ctx) {
        Ok(tokens) => tokens,
        Err(answer) => return answer,
    };
    let all = tokens.list();
    let now = unix_now();
    let tokens = all.iter().map(|t| shown(t, now, None)).collect();
    ok(head, &answers::Tokens { tokens })
}

pub(super) async fn create<S>(
    stream: &mut S,
    head: &RequestHead,
    body: BytesMut,
    who: &Who,
    ctx: &Ctx,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tokens = match open(head, ctx) {
        Ok(tokens) => tokens,
        Err(answer) => return answer,
    };
    let new: NewToken = match read_json(stream, head, body, ctx).await {
        Ok(Some(new)) => new,
        Ok(None) => return no_body(head),
        Err(answer) => return answer,
    };
    if new.expires_in.is_some_and(|s| s > MAX_EXPIRES_IN) {
        let e = "expires_in is more than 100 years";
        return error(head, 400, "Bad Request", "invalid_field", e);
    }
    let now = unix_now();
    let new = cmx_auth::NewToken {
        name: new.name,
        role: new.role,
        mounts: new.mounts,
        expires: new.expires_in.map(|s| now.saturating_add(s)),
        priority: new.priority,
    };
    let by = who.token();
    let (audit, mut record) = (Arc::clone(&ctx.audit), who.record(Event::TokenCreated, ctx));
    // Written down there: the token is made even if nobody waits for the answer any more.
    let make = move || {
        let made = tokens.create_for(by.as_deref(), new, now);
        if let Ok((t, _)) = &made {
            record.at = cmx_audit::time::now();
            record.token = Some(crate::audit::token(t));
            record.role = Some(t.role.as_str());
            record.mounts.clone_from(&t.mounts);
            record.priority = t.role.publishes().then(|| t.priority());
            record.expires = t.expires.map(|s| s.saturating_mul(1000));
            audit.record(record);
        }
        made
    };
    let made = tokio::task::spawn_blocking(make)
        .await
        .unwrap_or(Err(ChangeError::Failed));
    match made {
        Ok((t, secret)) => {
            tracing::info!(token = %t.id, name = %t.name, role = %t.role, mounts = ?t.mounts, priority = t.priority(), by = %who, "token created");
            done(head, 201, "Created", &shown(&t, now, Some(secret.reveal())))
        }
        Err(e) => failed(head, &e),
    }
}

pub(super) async fn change<S>(
    stream: &mut S,
    head: &RequestHead,
    body: BytesMut,
    id: &str,
    who: &Who,
    ctx: &Ctx,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tokens = match open(head, ctx) {
        Ok(tokens) => tokens,
        Err(answer) => return answer,
    };
    let change: TokenChange = match read_json(stream, head, body, ctx).await {
        Ok(Some(change)) => change,
        Ok(None) => return no_body(head),
        Err(answer) => return answer,
    };
    let id = id.to_owned();
    let by = who.token();
    let (audit, mut record) = (Arc::clone(&ctx.audit), who.record(Event::TokenChanged, ctx));
    let changed = tokio::task::spawn_blocking(move || {
        let t = tokens.set_priority_for(by.as_deref(), &id, change.priority, unix_now())?;
        record.token = Some(crate::audit::token(&t));
        record.priority = Some(t.priority());
        audit.record(record);
        Ok(t)
    })
    .await
    .unwrap_or(Err(ChangeError::Failed));
    match changed {
        Ok(t) => {
            tracing::info!(token = %t.id, priority = t.priority(), by = %who, "token priority changed");
            ok(head, &shown(&t, unix_now(), None))
        }
        Err(e) => failed(head, &e),
    }
}

pub(super) async fn revoke(head: &RequestHead, id: &str, who: &Who, ctx: &Ctx) -> Vec<u8> {
    let tokens = match open(head, ctx) {
        Ok(tokens) => tokens,
        Err(answer) => return answer,
    };
    let record = who.record(Event::TokenRevoked, ctx);
    match crate::access::revoke(ctx, tokens, id, who, record).await {
        Ok(sources_ended) => ok(head, &TokenRevoked { id, sources_ended }),
        Err(e) => failed(head, &e),
    }
}

/// The state file as it is now.
pub(super) async fn backup(head: &RequestHead, ctx: &Ctx) -> Vec<u8> {
    let tokens = match open(head, ctx) {
        Ok(tokens) => tokens,
        Err(answer) => return answer,
    };
    let copy = tokio::task::spawn_blocking(move || tokens.backup())
        .await
        .map_err(|_| ChangeError::Failed)
        .and_then(|copy| Ok(copy?));
    match copy {
        Ok(copy) => {
            tracing::info!(bytes = copy.len(), "state file copied");
            let mut record = Who::Local.record(Event::StateCopied, ctx);
            record.bytes = Some(copy.len() as u64);
            ctx.audit.record(record);
            crate::response::with_bytes(head.version, "application/octet-stream", &copy)
        }
        Err(e) => failed(head, &e),
    }
}
