//! `stats`, `listmounts` and `listclients`: the same elements in the same order as Icecast 2.4.4
//! (`tests/fixtures/observed/icecast-2.4.4/admin.txt`). Times are UTC, as in `/status-json.xsl`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use cmx_auth::Permission;
use cmx_core::config::ListenConfig;
use cmx_icy::request::RequestHead;

use super::xml::Xml;
use crate::api::Who;
use crate::conn::Ctx;
use crate::mounts::MountRuntime;
use crate::response::{iso8601_date, rfc2822_date};
use crate::status;

/// Listeners read from the table at once: others wait for that.
const PAGE: usize = 1000;

fn seconds_since(t: SystemTime) -> u64 {
    t.elapsed().map_or(0, |d| d.as_secs())
}

/// `only`: just this mount's values, after the server's.
pub(super) fn stats(
    head: &RequestHead,
    listen: &ListenConfig,
    https: bool,
    only: Option<&Arc<MountRuntime>>,
    who: &Who,
    ctx: &Ctx,
) -> String {
    let cfg = ctx.cfg();
    let authority = status::authority(head.header_str("host"), listen);
    let scheme = if https { "https" } else { "http" };
    let mounts = ctx.mounts.sorted();
    let read = |n: &std::sync::atomic::AtomicU64| n.load(Ordering::Relaxed);
    let m = &ctx.metrics;
    let (connections, sources, relays) = (read(&m.connections), read(&m.sources), read(&m.relays));

    let mut x = Xml::new();
    x.open("icestats");
    x.text("admin", cfg.server.admin_contact.as_deref().unwrap_or(""));
    x.number("client_connections", connections.saturating_sub(sources));
    x.number("clients", ctx.open_connections.load(Ordering::Relaxed));
    x.number("connections", connections);
    x.number("file_connections", 0);
    x.text("host", status::host_only(&authority));
    x.number("listener_connections", ctx.sessions.so_far());
    x.number("listeners", ctx.listeners.load(Ordering::Relaxed));
    x.text("location", cfg.server.location.as_deref().unwrap_or(""));
    let id = concat!("Castomatrix ", env!("CARGO_PKG_VERSION"));
    x.text("server_id", id);
    x.text("server_start", &rfc2822_date(ctx.started));
    x.text("server_start_iso8601", &iso8601_date(ctx.started));
    x.number("source_client_connections", sources);
    x.number("source_relay_connections", relays);
    x.number("source_total_connections", sources + relays);
    let on_air = mounts.iter().filter(|m| m.live_info().is_some()).count();
    x.number("sources", on_air);
    x.number("stats", 0);
    x.number("stats_connections", 0);
    for m in &mounts {
        if only.is_none_or(|o| Arc::ptr_eq(o, m)) && who.sees(&m.path) {
            mount(&mut x, m, &authority, scheme, who, ctx);
        }
    }
    x.close("icestats");
    x.finish()
}

fn mount(x: &mut Xml, m: &MountRuntime, authority: &str, scheme: &str, who: &Who, ctx: &Ctx) {
    let cfg = ctx.cfg();
    let (Some(info), Some(s)) = (
        m.live_info(),
        status::source(m, authority, scheme, &cfg.server.name),
    ) else {
        return;
    };
    let most = m.config().settings.max_listeners;
    let metrics = m.metrics();
    x.open_with("source", "mount", &m.path);
    if let Some(kbps) = info.source.bitrate {
        x.number("bitrate", kbps);
    }
    x.text("genre", &s.genre);
    x.number("listener_peak", s.listener_peak);
    x.number("listeners", s.listeners);
    x.text("listenurl", &s.listenurl);
    // Its default is that of the whole server.
    if most >= cfg.limits.max_listeners {
        x.text("max_listeners", "unlimited");
    } else {
        x.number("max_listeners", most);
    }
    x.number("public", u8::from(info.source.public));
    x.text("server_description", &s.server_description);
    x.text("server_name", &s.server_name);
    x.text("server_type", &s.server_type);
    if let Some(url) = &s.server_url {
        x.text("server_url", url);
    }
    x.number("slow_listeners", metrics.skips());
    // As in the API: who may only look doesn't see addresses.
    let from = m.on_air().and_then(|s| s.from).and_then(|p| p.address());
    if let Some(ip) = from.filter(|_| who.may(Permission::Operate(&m.path))) {
        x.number("source_ip", ip);
    }
    x.text("stream_start", &s.stream_start);
    x.text("stream_start_iso8601", &s.stream_start_iso8601);
    if let Some(subtype) = s.subtype {
        x.text("subtype", subtype);
    }
    if let Some(title) = &s.title {
        x.text("title", title);
    }
    let received = metrics.ingress_bytes.load(Ordering::Relaxed);
    x.number("total_bytes_read", received);
    x.number("total_bytes_sent", metrics.egress_bytes());
    if let Some(agent) = &info.source.agent {
        x.text("user_agent", agent);
    }
    x.close("source");
}

/// The mounts on air that `who` may see; `but`: except this one, to which listeners could be moved from there.
pub(super) fn mounts(but: Option<&MountRuntime>, who: &Who, ctx: &Ctx) -> String {
    let mut x = Xml::new();
    x.open("icestats");
    if let Some(m) = but {
        x.text("current_source", &m.path);
    }
    for m in ctx.mounts.sorted() {
        let Some(info) = m
            .live_info()
            .filter(|_| but.is_none_or(|b| b.path != m.path) && who.sees(&m.path))
        else {
            continue;
        };
        x.open_with("source", "mount", &m.path);
        x.text("fallback", m.config().fallback.as_deref().unwrap_or(""));
        x.number("listeners", m.listeners());
        x.number("Connected", m.session_started().map_or(0, seconds_since));
        x.text("content-type", &info.content_type);
        x.close("source");
    }
    x.close("icestats");
    x.finish()
}

/// Everybody who asked for `m`, also while its fallback plays.
pub(super) async fn listeners(m: &MountRuntime, ctx: &Ctx) -> String {
    let mut x = Xml::new();
    x.open("icestats");
    x.open_with("source", "mount", &m.path);
    x.number("Listeners", m.listeners());
    let mut after = None;
    loop {
        // Written there too: not on a thread that streams.
        let write = move |found: Vec<crate::sessions::Shown>, more: bool| {
            for l in &found {
                x.open("listener");
                let ip = l.address.map(|a| a.to_string()).unwrap_or_default();
                x.text("IP", &ip);
                x.text("UserAgent", l.player.as_deref().unwrap_or(""));
                x.number("Connected", seconds_since(l.since));
                x.number("ID", l.number);
                x.close("listener");
            }
            let next = found.last().filter(|_| more).map(|l| l.id.clone());
            (x, next)
        };
        let part = ctx
            .sessions
            .list(Arc::clone(&m.path), after, PAGE, write)
            .await;
        let Some((written, next)) = part else {
            // Only if writing panicked.
            return Xml::new().finish();
        };
        x = written;
        if next.is_none() {
            break;
        }
        after = next;
    }
    x.close("source");
    x.close("icestats");
    x.finish()
}
