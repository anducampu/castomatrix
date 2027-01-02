//! Listen keys: list, make, change and revoke. A website's token (role `keys`) sees only those for
//! its own mounts, and for the others gets the same answer as for none.

use std::sync::Arc;

use bytes::BytesMut;
use cmx_api::answers::{self, ListenKeyChanged, ListenKeyRevoked, ListenKeys};
use cmx_audit::{Event, Record};
use cmx_auth::{ChangeError, ListenKey, Position, Tokens, unix_now};
use cmx_icy::query;
use cmx_icy::request::RequestHead;
use tokio::io::{AsyncRead, AsyncWrite};

use super::show::date;
use super::tokens::{MAX_EXPIRES_IN, failed, no_body, open};
use super::{Who, done, error, json, ok, read_json};
use crate::conn::Ctx;
use crate::keyed::{cut_off, here};

fn shown<'a>(k: &'a ListenKey, now: u64, key: Option<&'a str>) -> answers::ListenKey<'a> {
    answers::ListenKey {
        id: &k.id,
        name: &k.name,
        sub: k.sub.as_deref(),
        mounts: mounts(k),
        created: date(k.created),
        expires: k.expires.map(date),
        expired: k.is_expired(now),
        max_streams: k.max_streams,
        last_used: k.last_used().map(date),
        key,
    }
}

fn mounts(k: &ListenKey) -> Vec<String> {
    k.mounts.iter().map(ToString::to_string).collect()
}

/// For the audit log: the key as it is now.
fn about(record: &mut Record, k: &ListenKey) {
    record.at = cmx_audit::time::now();
    record.listen_key = Some(crate::audit::listen_key(k));
    record.mounts = mounts(k);
    record.expires = k.expires.map(|s| s.saturating_mul(1000));
}

/// What a list should have.
struct Wanted {
    sub: Option<String>,
    after: Option<Position>,
    limit: usize,
}

fn wanted(head: &RequestHead) -> Result<Wanted, &'static str> {
    let mut wanted = Wanted {
        sub: None,
        after: None,
        limit: cmx_api::DEFAULT_PAGE,
    };
    for (name, value) in head.query.as_deref().map(query::parse).unwrap_or_default() {
        let value = String::from_utf8(value).map_err(|_| "the query is not UTF-8")?;
        match name.as_str() {
            "sub" => wanted.sub = Some(value),
            "after" => {
                let after = value.parse();
                wanted.after = Some(after.map_err(|()| "after must be the next of an answer")?);
            }
            "limit" => {
                let limit = value.parse().ok();
                wanted.limit = limit
                    .filter(|n| (1..=cmx_api::MAX_PAGE).contains(n))
                    .ok_or("limit must be a number from 1 to 1000")?;
            }
            // Ignored, a typing error would list everybody's keys, perhaps to be revoked.
            _ => return Err("the query may have sub, after and limit"),
        }
    }
    Ok(wanted)
}

fn invalid(head: &RequestHead, detail: &str) -> Vec<u8> {
    error(head, 400, "Bad Request", "invalid_field", detail)
}

pub(super) async fn list(head: &RequestHead, who: &Who, ctx: &Ctx) -> Vec<u8> {
    let wanted = match wanted(head) {
        Ok(wanted) => wanted,
        Err(e) => return invalid(head, e),
    };
    let keys = match open(head, ctx) {
        Ok(keys) => keys,
        Err(answer) => return answer,
    };
    let by = who.token();
    // Looks at every key, and a long answer takes its time too.
    let write = move || {
        let (sub, after) = (wanted.sub.as_deref(), wanted.after.as_ref());
        let (found, more) = keys.listen_keys(by.as_deref(), sub, after, wanted.limit);
        let now = unix_now();
        let next = found.last().filter(|_| more);
        let answer = ListenKeys {
            listen_keys: found.iter().map(|k| shown(k, now, None)).collect(),
            next: next.map(|k| Position::from(&**k).to_string()),
        };
        serde_json::to_string(&answer).ok()
    };
    match tokio::task::spawn_blocking(write).await {
        Ok(Some(body)) => json(head, 200, "OK", &body),
        _ => error(head, 500, "Internal Server Error", "failed", "failed"),
    }
}

pub(super) fn show(head: &RequestHead, id: &str, who: &Who, ctx: &Ctx) -> Vec<u8> {
    let keys = match open(head, ctx) {
        Ok(keys) => keys,
        Err(answer) => return answer,
    };
    match keys.listen_key(who.token().as_deref(), id) {
        Some(k) => ok(head, &shown(&k, unix_now(), None)),
        None => failed(head, &ChangeError::NoSuchKey),
    }
}

const TOO_LATE: &str = "expires_in is more than 100 years";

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
    let keys = match open(head, ctx) {
        Ok(keys) => keys,
        Err(answer) => return answer,
    };
    let new: answers::NewListenKey = match read_json(stream, head, body, ctx).await {
        Ok(Some(new)) => new,
        Ok(None) => return no_body(head),
        Err(answer) => return answer,
    };
    if new.expires_in.is_some_and(|s| s > MAX_EXPIRES_IN) {
        return invalid(head, TOO_LATE);
    }
    let now = unix_now();
    let new = cmx_auth::NewListenKey {
        name: new.name,
        sub: new.sub,
        mounts: new.mounts,
        expires: new.expires_in.map(|s| now.saturating_add(s)),
        max_streams: new.max_streams,
    };
    let by = who.token();
    let audit = Arc::clone(&ctx.audit);
    let mut record = who.record(Event::ListenKeyCreated, ctx);
    // Written down there: the key is made even if nobody waits for the answer any more.
    let make = move || {
        let made = keys.create_key(by.as_deref(), new, now);
        if let Ok((k, _)) = &made {
            about(&mut record, k);
            audit.record(record);
        }
        made
    };
    let made = tokio::task::spawn_blocking(make)
        .await
        .unwrap_or(Err(ChangeError::Failed));
    match made {
        Ok((k, secret)) => {
            tracing::info!(key = %k.id, name = %k.name, user = k.sub.as_deref(), by = %who, "listen key created");
            let body = shown(&k, now, Some(secret.reveal()));
            done(head, 201, "Created", &body)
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
    ctx: &Arc<Ctx>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let keys = match open(head, ctx) {
        Ok(keys) => keys,
        Err(answer) => return answer,
    };
    let change: answers::ListenKeyChange = match read_json(stream, head, body, ctx).await {
        Ok(Some(change)) => change,
        Ok(None) => return no_body(head),
        Err(answer) => return answer,
    };
    if change
        .expires_in
        .flatten()
        .is_some_and(|s| s > MAX_EXPIRES_IN)
    {
        return invalid(head, TOO_LATE);
    }
    let now = unix_now();
    let change = cmx_auth::ListenKeyChange {
        name: change.name,
        mounts: change.mounts,
        expires: change
            .expires_in
            .map(|time| time.map(|s| now.saturating_add(s))),
        max_streams: change.max_streams,
    };
    let id = id.to_owned();
    let by = who.token();
    let mut record = who.record(Event::ListenKeyChanged, ctx);
    let server = Arc::clone(ctx);
    // All of it there: whoever it shuts out goes even if nobody waits for the answer any more.
    let changed = tokio::task::spawn_blocking(move || {
        let k = keys.change_key(by.as_deref(), &id, change, now)?;
        let disconnected = cut_off(&server, &id, |mount| k.opens(mount));
        about(&mut record, &k);
        record.connections = Some(u32::try_from(disconnected).unwrap_or(u32::MAX));
        server.audit.record(record);
        Ok((k, disconnected))
    })
    .await
    .unwrap_or(Err(ChangeError::Failed));
    match changed {
        Ok((k, disconnected)) => {
            tracing::info!(key = %k.id, disconnected, by = %who, "listen key changed");
            let key = shown(&k, now, None);
            ok(head, &ListenKeyChanged { key, disconnected })
        }
        Err(e) => failed(head, &e),
    }
}

pub(super) async fn revoke(head: &RequestHead, id: &str, who: &Who, ctx: &Arc<Ctx>) -> Vec<u8> {
    let keys = match open(head, ctx) {
        Ok(keys) => keys,
        Err(answer) => return answer,
    };
    match end(keys, id, who, ctx).await {
        Ok(disconnected) => ok(head, &ListenKeyRevoked { id, disconnected }),
        Err(e) => failed(head, &e),
    }
}

/// Revokes a listen key, and ends what came with it: how many connections, sound and titles.
pub(super) async fn end(
    keys: Arc<Tokens>,
    id: &str,
    who: &Who,
    ctx: &Arc<Ctx>,
) -> Result<usize, ChangeError> {
    let owned = id.to_owned();
    let by = who.token();
    let mut record = who.record(Event::ListenKeyRevoked, ctx);
    let server = Arc::clone(ctx);
    let revoked = tokio::task::spawn_blocking(move || {
        let id = owned;
        let before = keys.listen_key(by.as_deref(), &id);
        // Those who just look again because somebody else was ended are gone before they are counted below.
        let were = here(&server, &id);
        let result = keys.revoke_key(by.as_deref(), &id, unix_now());
        // Whatever became of the file, it is refused from now on.
        if let Ok(_) | Err(ChangeError::RevokedInMemoryOnly(_)) = result {
            let disconnected = cut_off(&server, &id, |_| false).max(were);
            record.at = cmx_audit::time::now();
            let name = before.map_or(String::new(), |k| k.name.clone());
            record.listen_key = Some(cmx_audit::TokenRef::new(&id, &name));
            record.connections = Some(u32::try_from(disconnected).unwrap_or(u32::MAX));
            record.reason = result.is_err().then_some("not_saved");
            server.audit.record(record);
            return result.map(|_| disconnected);
        }
        result.map(|_| 0)
    })
    .await
    .unwrap_or(Err(ChangeError::Failed));
    if let Ok(disconnected) = revoked {
        tracing::info!(key = id, disconnected, by = %who, "listen key revoked");
    }
    revoked
}
