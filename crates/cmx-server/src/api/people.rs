//! Who listens and who sends: the list of listeners, and ending either.

use std::sync::Arc;
use std::time::Duration;

use cmx_api::answers::{
    Listener, ListenerEnded, ListenerMove, Listeners, ListenersMoved, SourceEnded,
};
use cmx_audit::Event;
use cmx_auth::Permission;
use cmx_icy::query;
use cmx_icy::request::RequestHead;

use super::{Who, error, json, ok};
use crate::conn::Ctx;
use crate::mounts::{EndSource, MountRuntime};
use crate::response::rfc3339_date;
use crate::sessions::Shown;

/// `?limit=` and `?after=`.
fn page(head: &RequestHead) -> Result<(usize, Option<String>), &'static str> {
    let pairs = head.query.as_deref().map(query::parse).unwrap_or_default();
    let text = |key| match query::get(&pairs, key).map(std::str::from_utf8) {
        None => Ok(None),
        Some(Ok(v)) => Ok(Some(v)),
        Some(Err(_)) => Err("the query is not UTF-8"),
    };
    let limit = match text("limit")?.map(str::parse) {
        None => cmx_api::DEFAULT_PAGE,
        Some(Ok(n)) if (1..=cmx_api::MAX_PAGE).contains(&n) => n,
        Some(_) => return Err("limit must be a number from 1 to 1000"),
    };
    let after = text("after")?;
    if after.is_some_and(|id| !crate::sessions::valid_id(id)) {
        return Err("after must be the ID of a listener");
    }
    Ok((limit, after.map(str::to_owned)))
}

pub(super) async fn list(
    head: &RequestHead,
    m: &Arc<MountRuntime>,
    who: &Who,
    ctx: &Ctx,
) -> Vec<u8> {
    let (limit, after) = match page(head) {
        Ok(page) => page,
        Err(e) => return error(head, 400, "Bad Request", "invalid_field", e),
    };
    // Personal data: the log has who asked for it, once per list.
    if after.is_none() {
        tracing::info!(mount = %m.path, by = %who, "list of listeners shown");
    }
    let (mount, total) = (Arc::clone(&m.path), m.listeners());
    let write = move |found: Vec<Shown>, more: bool| {
        let next = found.last().filter(|_| more).map(|l| l.id.clone());
        let one = |l: Shown| Listener {
            id: l.id,
            address: l.address.map(|a| a.to_string()),
            player: l.player,
            user: l.user,
            listen_key: l.listen_key,
            preview: l.preview,
            since: rfc3339_date(l.since),
            https: l.https,
            connections: l.connections,
        };
        let answer = Listeners {
            mount: &mount,
            total,
            listeners: found.into_iter().map(one).collect(),
            next,
        };
        serde_json::to_string(&answer).ok()
    };
    let path = Arc::clone(&m.path);
    match ctx.sessions.list(path, after, limit, write).await {
        Some(Some(body)) => json(head, 200, "OK", &body),
        _ => error(head, 500, "Internal Server Error", "failed", "failed"),
    }
}

/// Ends the listeners with this ID on the mounts that `may` allows: how many on each.
pub(crate) fn end_listener(
    id: &str,
    may: impl Fn(&str) -> bool,
    who: &Who,
    ctx: &Ctx,
) -> Vec<(Arc<str>, u32)> {
    let told = ctx.sessions.disconnect(id, may);
    for (mount, connections) in &told {
        // Whichever mount of the chain they hear.
        for m in ctx.mounts.chain(mount) {
            m.ring().nudge();
        }
        tracing::info!(%mount, listener = id, connections, by = %who, "listener disconnected");
        let mut record = who.record(Event::ListenerEnded, ctx).on(mount);
        record.listener = Some(id.to_owned());
        record.connections = Some(*connections);
        ctx.audit.often(record);
    }
    told
}

pub(super) fn disconnect(head: &RequestHead, id: &str, who: &Who, ctx: &Ctx) -> Vec<u8> {
    let may = |mount: &str| who.may(Permission::Operate(mount));
    let told = end_listener(id, may, who, ctx);
    if told.is_empty() {
        // Also if it is on a mount that isn't this token's: it doesn't learn what else there is.
        let detail = "no listener has this ID now";
        return error(head, 404, "Not Found", "unknown_listener", detail);
    }
    let answer = ListenerEnded {
        id,
        mounts: told.iter().map(|(m, _)| &**m).collect(),
        disconnected: told.iter().map(|(_, n)| n).sum(),
    };
    ok(head, &answer)
}

/// What came of [`move_listeners`].
pub(crate) enum MoveEnd {
    Done {
        moved: usize,
        stayed: usize,
    },
    SameMount,
    /// Neither the destination nor a fallback of it is on air.
    OffAir,
    /// Another request moves them just now.
    Busy,
}

/// How long listeners have to go. They look when the next audio comes; one that doesn't take any
/// stays.
const MOVE_WAIT: Duration = Duration::from_secs(2);

/// Moves the listeners that asked for `from` to `to`, as if they had asked for that. Those that it
/// can't be done with without a new connection stay.
pub(crate) async fn move_listeners(
    from: &Arc<MountRuntime>,
    to: &Arc<MountRuntime>,
    who: &Who,
    ctx: &Ctx,
) -> MoveEnd {
    if Arc::ptr_eq(from, to) {
        return MoveEnd::SameMount;
    }
    let plays = |m: &Arc<MountRuntime>| m.live_info().is_some();
    if !ctx.mounts.chain(&to.path).iter().any(plays) {
        return MoveEnd::OffAir;
    }
    let Some(moving) = ctx.sessions.ask_to_move(&from.path, &to.path) else {
        return MoveEnd::Busy;
    };
    // Whichever mount of the chain they hear.
    for m in ctx.mounts.chain(&from.path) {
        m.ring().nudge();
    }
    let (moved, stayed) = moving.done(MOVE_WAIT).await;
    tracing::info!(from = %from.path, to = %to.path, moved, stayed, by = %who, "listeners moved");
    let mut record = who.record(Event::ListenersMoved, ctx).on(&from.path);
    record.to = Some(to.path.to_string());
    record.connections = Some(u32::try_from(moved).unwrap_or(u32::MAX));
    ctx.audit.often(record);
    MoveEnd::Done { moved, stayed }
}

/// `PATCH /mounts/{mount}/listeners`
pub(super) async fn change_mount(
    head: &RequestHead,
    from: &Arc<MountRuntime>,
    change: Option<ListenerMove>,
    who: &Who,
    ctx: &Ctx,
) -> Vec<u8> {
    let Some(change) = change else {
        let detail = "send the mount to move them to: {\"mount\":\"/other\"}";
        return error(head, 400, "Bad Request", "invalid_json", detail);
    };
    let allowed = |m: &Arc<MountRuntime>| who.may(Permission::Operate(&m.path));
    let Some(to) = ctx.mounts.get(&change.mount).filter(allowed) else {
        let detail = "there is no mount to move them to with this name";
        return error(head, 404, "Not Found", "unknown_mount", detail);
    };
    match move_listeners(from, &to, who, ctx).await {
        MoveEnd::Done { moved, stayed } => {
            let answer = ListenersMoved {
                mount: &from.path,
                to: &to.path,
                moved,
                stayed,
            };
            ok(head, &answer)
        }
        MoveEnd::SameMount => {
            let detail = "that is the mount they are on";
            error(head, 400, "Bad Request", "invalid_field", detail)
        }
        MoveEnd::OffAir => {
            let detail = "the mount to move them to is not on air";
            error(head, 409, "Conflict", "not_on_air", detail)
        }
        MoveEnd::Busy => {
            let detail = "the listeners of this mount are being moved just now";
            error(head, 409, "Conflict", "busy", detail)
        }
    }
}

/// Asks the source of `m` to leave.
pub(crate) fn stop_source(m: &MountRuntime, who: &Who, ctx: &Ctx) -> EndSource {
    let ended = m.end_source();
    if let EndSource::Ended(source) = &ended {
        tracing::info!(mount = %m.path, %source, by = %who, "source ended");
        let mut record = who.record(Event::SourceEnded, ctx).on(&m.path);
        record.source = Some(crate::audit::holder(source));
        ctx.audit.often(record);
    }
    ended
}

pub(super) fn end_source(head: &RequestHead, m: &MountRuntime, who: &Who, ctx: &Ctx) -> Vec<u8> {
    match stop_source(m, who, ctx) {
        EndSource::Ended(_) => {
            let answer = SourceEnded {
                mount: &m.path,
                ended: true,
            };
            ok(head, &answer)
        }
        EndSource::None => {
            let detail = "the mount has no source connected";
            error(head, 404, "Not Found", "no_source", detail)
        }
        EndSource::Relay => {
            let detail = "the mount plays its relay, which would connect again; remove it from the config file";
            error(head, 409, "Conflict", "is_relay", detail)
        }
    }
}
