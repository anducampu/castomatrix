//! What there is: the server, mounts, sources and certificates.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cmx_api::answers::{Certificate, Certificates, Mount, Server, Source, SourceKind};
use cmx_auth::unix_now;
use cmx_core::config::Config;
use cmx_icy::request::RequestHead;

use super::{Who, error, ok};
use crate::conn::Ctx;
use crate::mounts::MountRuntime;
use crate::response::rfc3339_date;
use crate::turn::Holder;

/// A Unix time as it is shown.
pub(super) fn date(unix: u64) -> String {
    rfc3339_date(
        UNIX_EPOCH
            .checked_add(Duration::from_secs(unix))
            .unwrap_or(SystemTime::UNIX_EPOCH),
    )
}

pub(super) fn server<'a>(cfg: &'a Config, ctx: &Ctx) -> Server<'a> {
    let mounts = ctx.mounts.sorted();
    Server {
        name: &cfg.server.name,
        version: env!("CARGO_PKG_VERSION"),
        started: rfc3339_date(ctx.started),
        uptime_seconds: ctx.started.elapsed().map_or(0, |t| t.as_secs()),
        ready: ctx.readiness.is_ready() && !ctx.access.is_unusable(),
        connections: ctx.open_connections.load(Ordering::Relaxed),
        max_connections: cfg.limits.max_connections,
        max_connections_per_ip: cfg.limits.max_connections_per_ip,
        listeners: ctx.listeners.load(Ordering::Relaxed),
        max_listeners: cfg.limits.max_listeners,
        mounts: mounts.len(),
        mounts_on_air: mounts.iter().filter(|m| m.live_info().is_some()).count(),
        egress_bytes: mounts.iter().map(|m| m.metrics().egress_bytes()).sum(),
    }
}

/// `{"mounts": [...]}`, by path: those that `who` may see.
pub(super) fn mounts(who: &Who, ctx: &Ctx) -> String {
    let mounts = ctx.mounts.sorted();
    let own = mounts.iter().filter(|m| who.sees(&m.path));
    let all: Vec<String> = own.map(|m| mount(m, ctx)).collect();
    format!("{{\"mounts\":[{}]}}", all.join(","))
}

/// One mount, as JSON.
pub(super) fn mount(m: &Arc<MountRuntime>, ctx: &Ctx) -> String {
    let config = m.config();
    let live = m.live_info();
    let event = m.metadata();
    let at = event.as_ref().map(|e| e.at_rfc3339());
    let chain = ctx.mounts.chain(&m.path);
    let playing = chain.iter().find(|m| m.live_info().is_some());
    let shown = Mount {
        mount: &m.path,
        on_air: live.is_some(),
        playing: playing.map(|m| &*m.path),
        since: m.on_air().and_then(|s| s.since).map(rfc3339_date),
        content_type: live.as_ref().map(|l| l.content_type.as_str()),
        codec: live.as_ref().and_then(|l| l.subtype),
        bitrate_kbps: live.as_ref().and_then(|l| l.source.bitrate),
        metadata: event
            .as_ref()
            .zip(at.as_ref())
            .map(|(e, at)| e.event_v1(&m.path, at)),
        listeners: m.listeners(),
        listener_peak: m.listener_peak(),
        max_listeners: config.settings.max_listeners,
        metadata_clients: m.push_clients(),
        fallback: config.fallback.as_deref(),
        relay: config.relay.is_some(),
        egress_bytes: m.metrics().egress_bytes(),
        skips: m.metrics().skips(),
    };
    // Strings and numbers only: can't fail.
    serde_json::to_string(&shown).unwrap_or_else(|_| "null".to_owned())
}

pub(super) fn source(head: &RequestHead, m: &MountRuntime) -> Vec<u8> {
    let Some(on_air) = m.on_air() else {
        let detail = "the mount has no source connected";
        return error(head, 404, "Not Found", "no_source", detail);
    };
    let live = m.live_info();
    let (kind, token) = match &on_air.holder {
        Holder::Relay => (SourceKind::Relay, None),
        Holder::Password => (SourceKind::Password, None),
        Holder::Token(t) => (SourceKind::Token, Some(t)),
    };
    let shown = Source {
        mount: &m.path,
        kind,
        token: token.map(|t| &*t.id),
        name: token.map(|t| &*t.name),
        priority: (kind != SourceKind::Relay).then(|| on_air.holder.priority()),
        address: on_air.from.and_then(|p| p.address()).map(|a| a.to_string()),
        since: on_air.since.map(rfc3339_date),
        content_type: live.as_ref().map(|l| l.content_type.as_str()),
        codec: live.as_ref().and_then(|l| l.subtype),
        bitrate_kbps: live.as_ref().and_then(|l| l.source.bitrate),
    };
    ok(head, &shown)
}

pub(super) fn certificates(ctx: &Ctx) -> Certificates {
    let cfg = ctx.cfg();
    let automatic = cfg.tls.acme.as_ref().map(|a| a.files());
    let now = unix_now();
    let one = |c: &Arc<crate::tls::cert::Certificate>| {
        let expires = u64::try_from(c.not_after()).unwrap_or(0);
        Certificate {
            names: c.names().to_vec(),
            expires: date(expires),
            expired: expires <= now,
            automatic: automatic.as_ref() == Some(c.files()),
            fault: ctx.tls.fault(&c.files().cert),
        }
    };
    Certificates {
        certificates: ctx.tls.certificates().iter().map(one).collect(),
    }
}
