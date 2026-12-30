//! `POST /api/v1/reload`: reads the config file again, as `SIGHUP` does, but refuses to disconnect
//! somebody unless it is told to, and can say first what would change.

use std::sync::Arc;

use bytes::BytesMut;
use cmx_api::answers::{Change, Reload, ReloadRefused, Reloaded};
use cmx_audit::Event;
use cmx_icy::request::RequestHead;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Who, done, error, ok, read_json};
use crate::conn::Ctx;
use crate::reload::{Failed, Mode, Outcome, refused};

pub(super) async fn reload<S>(
    stream: &mut S,
    head: &RequestHead,
    body: BytesMut,
    who: &Who,
    ctx: &Arc<Ctx>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Reload {
        dry_run,
        allow_drops,
    } = match read_json(stream, head, body, ctx).await {
        Ok(asked) => asked.unwrap_or_default(),
        Err(answer) => return answer,
    };
    if who
        .token()
        .is_some_and(|t| crate::access::is_revoked(ctx, &t))
    {
        return super::challenge(head, super::BEARER, "not a valid access token");
    }
    tracing::info!(by = %who, dry_run, allow_drops, "reload asked for");
    let mode = Mode {
        dry_run,
        allow_drops,
    };
    let record = who.record(Event::Reloaded, ctx);
    match ctx.reloads.ask(mode, record.clone()).await {
        Ok(Outcome::Done(changes)) => ok(head, &answer(true, changes)),
        Ok(Outcome::Planned(changes)) => {
            if let Who::Token(token, peer) = who {
                ctx.audit.used(*peer, token, "view", None);
            }
            ok(head, &answer(false, changes))
        }
        Ok(Outcome::Refused(changes)) => {
            let refused = ReloadRefused {
                error: "would_disconnect",
                detail: "it would disconnect somebody; allow_drops does it anyway",
                changes: shown(changes),
            };
            done(head, 409, "Conflict", &refused)
        }
        Err(Failed::Config { why, applying }) => {
            tracing::error!(by = %who, "reload refused, the running config stays: {why}");
            // One that the main loop refused is written down there.
            if !dry_run && !applying {
                ctx.audit.record(refused(record, "invalid_config", &why));
            }
            error(head, 400, "Bad Request", "invalid_config", &why)
        }
        Err(Failed::Busy) => {
            let detail = "a reload is running; try again when it is done";
            error(head, 503, "Service Unavailable", "busy", detail)
        }
        Err(Failed::NoFile) => {
            let detail = "this server was not started from a config file";
            error(head, 503, "Service Unavailable", "no_config_file", detail)
        }
    }
}

fn answer(applied: bool, changes: Vec<cmx_core::config::reload::Change>) -> Reloaded {
    Reloaded {
        applied,
        changes: shown(changes),
    }
}

fn shown(changes: Vec<cmx_core::config::reload::Change>) -> Vec<Change> {
    let one = |c: cmx_core::config::reload::Change| Change {
        setting: c.what,
        detail: c.detail,
        applied: c.applied,
        drops: c.drops,
    };
    changes.into_iter().map(one).collect()
}
