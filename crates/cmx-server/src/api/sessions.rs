//! Ending all streams of a user, a signed token or a listen key at once; and the records of those who left.

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::BytesMut;
use cmx_api::answers::{Revoke, Revoked};
use cmx_audit::{Event, Record, SessionQuery, time};
use cmx_auth::Permission;
use cmx_auth::revoked::{Revocation, Whom};
use cmx_auth::{ChangeError, Tokens, revokes_on, unix_now};
use cmx_icy::query;
use cmx_icy::request::RequestHead;
use tokio::io::{AsyncRead, AsyncWrite};

use super::show::date;
use super::tokens::{failed, no_body, open};
use super::{Who, error, listen_keys, ok, read_json};
use crate::audit::NotRead;
use crate::conn::Ctx;

pub(super) async fn revoke<S>(
    stream: &mut S,
    head: &RequestHead,
    body: BytesMut,
    who: &Who,
    ctx: &Arc<Ctx>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tokens = match open(head, ctx) {
        Ok(tokens) => tokens,
        Err(answer) => return answer,
    };
    let asked: Revoke = match read_json(stream, head, body, ctx).await {
        Ok(Some(asked)) => asked,
        Ok(None) => return no_body(head),
        Err(answer) => return answer,
    };
    let keys_too = asked.listen_keys;
    let done = match (asked.sub, asked.jti, asked.listen_key) {
        (Some(sub), None, None) => by_sub(tokens, sub, keys_too, who, ctx).await,
        (None, Some(jti), None) if !keys_too => {
            let whom = Whom::Token(jti.into());
            let ended = signed(tokens, whom, who.clone(), ctx).await;
            ended.map(|e| answer(None, Some(&e)))
        }
        (None, None, Some(id)) if !keys_too => {
            let ended = listen_keys::end(tokens, &id, who, ctx).await;
            ended.map(|n| Revoked {
                listen_keys_revoked: 1,
                ..answer(Some(n), None)
            })
        }
        _ => {
            let detail = "send one of sub, jti and listen_key; listen_keys goes with sub only";
            return error(head, 400, "Bad Request", "invalid_field", detail);
        }
    };
    match done {
        Ok(answer) => ok(head, &answer),
        Err(e) => failed(head, &e),
    }
}

fn answer(disconnected: Option<usize>, by: Option<&Ended>) -> Revoked {
    Revoked {
        disconnected,
        remembered_until: by.map(|e| date(e.revoked.until())),
        listen_keys_revoked: 0,
        listen_keys_left: 0,
    }
}

async fn by_sub(
    tokens: Arc<Tokens>,
    sub: String,
    keys_too: bool,
    who: &Who,
    ctx: &Arc<Ctx>,
) -> Result<Revoked, ChangeError> {
    let whom = Whom::Sub(sub.as_str().into());
    let ended = match signed(Arc::clone(&tokens), whom, who.clone(), ctx).await {
        // It holds all the same, so the keys go too.
        Err(ChangeError::RevokedInMemoryOnly(e)) => Err(ChangeError::RevokedInMemoryOnly(e)),
        Err(e) => return Err(e),
        Ok(ended) => Ok(ended),
    };
    let (all, by) = (Arc::clone(&tokens), who.token());
    // Looks at every key.
    let find = move || {
        let (found, _) = all.listen_keys(by.as_deref(), Some(&sub), None, usize::MAX);
        found
    };
    let found = tokio::task::spawn_blocking(find).await;
    let found = found.map_err(|_| ChangeError::Failed)?;
    let (mut gone, mut left, mut trouble) = (0, 0, None);
    for key in &found {
        if keys_too {
            match listen_keys::end(Arc::clone(&tokens), &key.id, who, ctx).await {
                Ok(_) => gone += 1,
                // Somebody else did it meanwhile.
                Err(ChangeError::NoSuchKey) => {}
                // The others have to go all the same.
                Err(e) => trouble = Some(e),
            }
        } else if !key.is_expired(unix_now()) {
            left += 1;
        }
    }
    let ended = ended?;
    if let Some(e) = trouble {
        return Err(e);
    }
    Ok(Revoked {
        listen_keys_revoked: gone,
        listen_keys_left: left,
        ..answer(ended.streams, Some(&ended))
    })
}

struct Ended {
    revoked: Arc<Revocation>,
    /// `None`: nobody counts them.
    streams: Option<usize>,
}

/// Refuses what was signed until now, and ends the streams that came with it.
async fn signed(
    tokens: Arc<Tokens>,
    whom: Whom,
    who: Who,
    ctx: &Arc<Ctx>,
) -> Result<Ended, ChangeError> {
    let server = Arc::clone(ctx);
    // All of it there: it ends them even if nobody waits for the answer any more.
    let work = move || {
        let by = who.token();
        // Those who just look again because somebody else was ended are gone before they are counted again.
        let mounts = revokes_on(by.as_deref());
        let on = |path: &str| {
            let own = mounts.as_ref();
            own.is_none_or(|m| m.iter().any(|p| p.contains(path)))
        };
        let were = count(&server, &whom, on);
        let (revoked, saved) = tokens.revoke_signed(by.as_deref(), whom, unix_now())?;
        let streams = count(&server, revoked.whom(), on).max(were);
        cut_off(&server, &revoked);
        let record = record(&who, &revoked, streams, saved.is_ok(), &server);
        server.audit.record(record);
        // The user is in the audit log, which has its own rules for who reads it and for how long.
        tracing::info!(streams, by = %who, "all streams of a user or signed token ended");
        saved.map_err(ChangeError::RevokedInMemoryOnly)?;
        Ok(Ended { revoked, streams })
    };
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or(Err(ChangeError::Failed))
}

fn record(
    who: &Who,
    revoked: &Revocation,
    streams: Option<usize>,
    saved: bool,
    ctx: &Ctx,
) -> Record {
    let mut record = who.record(Event::SessionsRevoked, ctx);
    match revoked.whom() {
        Whom::Sub(sub) => record.sub = Some(sub.to_string()),
        Whom::Token(jti) => record.jti = Some(jti.to_string()),
    }
    let mounts = revoked.mounts().unwrap_or_default();
    record.mounts = mounts.iter().map(ToString::to_string).collect();
    record.connections = streams.map(|n| u32::try_from(n).unwrap_or(u32::MAX));
    record.reason = (!saved).then_some("not_saved");
    record
}

/// Ends the sound and titles of whoever `revoked` is about. Call it after the change: a client that isn't
/// counted yet looks again once it is.
fn cut_off(ctx: &Ctx, revoked: &Revocation) {
    for mount in ctx.mounts.sorted() {
        if mount.config().is_private() && revoked.is_for(&mount.path) {
            mount.look_again();
        }
    }
}

/// How many streams a user has on the mounts that `on` picks; `None` for a token: nobody counts by that.
fn count(ctx: &Ctx, whom: &Whom, on: impl Fn(&str) -> bool) -> Option<usize> {
    let Whom::Sub(sub) = whom else {
        return None;
    };
    let mounts = ctx.mounts.sorted();
    let configs: Vec<_> = mounts.iter().map(|m| m.config()).collect();
    let groups: BTreeSet<&str> = configs.iter().map(|c| c.user_group()).collect();
    Some(ctx.sessions.of_user(groups.into_iter(), sub, on))
}

/// The query of `GET /sessions`, or what is wrong with it.
fn wanted(head: &RequestHead) -> Result<SessionQuery, &'static str> {
    let mut wanted = SessionQuery::default();
    wanted.span.limit = cmx_api::DEFAULT_PAGE;
    for (key, value) in head.query.as_deref().map(query::parse).unwrap_or_default() {
        let value = std::str::from_utf8(&value).map_err(|_| "the query is not UTF-8")?;
        let when = || time::parse(value).ok_or(super::stats::WHEN);
        match &*key {
            "since" => wanted.span.since = Some(when()?),
            "until" => wanted.span.until = Some(when()?),
            "mount" => wanted.mount = Some(value.to_owned()),
            "sub" => wanted.sub = Some(value.to_owned()),
            "cursor" => {
                let e = "cursor must be the next of an answer";
                wanted.span.cursor = Some(value.parse().map_err(|()| e)?);
            }
            "limit" => {
                let limit = value.parse().ok();
                wanted.span.limit = limit
                    .filter(|n| (1..=cmx_api::MAX_PAGE).contains(n))
                    .ok_or("limit must be a number from 1 to 1000")?;
            }
            _ => return Err("the query may have since, until, mount, sub, limit and cursor"),
        }
    }
    Ok(wanted)
}

/// `GET /sessions`: the records of those who left, the newest first.
pub(super) async fn list(head: &RequestHead, who: &Who, ctx: &Ctx) -> Vec<u8> {
    let mut wanted = match wanted(head) {
        Ok(wanted) => wanted,
        Err(e) => return error(head, 400, "Bad Request", "invalid_field", e),
    };
    // As if there were no others.
    if let Some(m) = &wanted.mount
        && !who.may(Permission::Operate(m))
    {
        return super::unknown_mount(head);
    }
    wanted.only = who
        .token()
        .map(|t| t.mounts.clone())
        .filter(|m| !m.is_empty());
    let records = ctx.sessions.records();
    let unavailable = |code, detail| error(head, 503, "Service Unavailable", code, detail);
    let page = match records.read(wanted).await {
        Ok(page) => page,
        Err(NotRead::Off) => {
            let detail = "the server has no state directory for session records";
            return unavailable("no_session_records", detail);
        }
        Err(NotRead::Busy) => {
            let detail = "another request is reading the session records; try again";
            return unavailable("busy", detail);
        }
        Err(NotRead::Failed) => {
            let detail = "the session records can't be read; the server's log says why";
            return error(head, 500, "Internal Server Error", "failed", detail);
        }
    };
    // Each line is JSON already, and goes out as it is, with fields of later versions.
    let next = page.next.map_or("null".to_owned(), |c| format!("\"{c}\""));
    let body = format!(
        "{{\"enabled\":{},\"sessions\":[{}],\"next\":{next},\"unreadable\":{}}}",
        records.is_on(),
        page.lines.join(","),
        page.unreadable
    );
    super::json(head, 200, "OK", &body)
}
