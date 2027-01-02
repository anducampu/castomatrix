//! `GET /metrics`: Prometheus text exposition format 0.0.4 (spec "Operations and
//! observability"), on listeners with the `metrics` role.
//!
//! Counters are relaxed atomics updated where things happen; the listener send path adds one
//! increment per write and samples its distance from live at most once per second. Labels
//! only take bounded values: mount paths from the config and fixed enums.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use cmx_meta::Origin;

use crate::conn::Ctx;

/// Upper bounds (seconds) of the distance-from-live histogram buckets.
pub(crate) const DISTANCE_BUCKETS: [f64; 9] = [0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0];

/// A fixed-bucket histogram of durations, lock-free.
#[derive(Debug, Default)]
pub(crate) struct Histogram {
    /// Non-cumulative counts per bucket, the last one for +Inf.
    buckets: [AtomicU64; DISTANCE_BUCKETS.len() + 1],
    sum_micros: AtomicU64,
    count: AtomicU64,
}

impl Histogram {
    pub(crate) fn observe(&self, d: Duration) {
        let secs = d.as_secs_f64();
        let i = DISTANCE_BUCKETS
            .iter()
            .position(|&b| secs <= b)
            .unwrap_or(DISTANCE_BUCKETS.len());
        self.buckets[i].fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    fn write(&self, out: &mut String, name: &str, labels: &str) {
        let mut cumulative = 0u64;
        for (i, b) in DISTANCE_BUCKETS.iter().enumerate() {
            cumulative += self.buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(out, "{name}_bucket{{{labels},le=\"{b}\"}} {cumulative}");
        }
        cumulative += self.buckets[DISTANCE_BUCKETS.len()].load(Ordering::Relaxed);
        let _ = writeln!(out, "{name}_bucket{{{labels},le=\"+Inf\"}} {cumulative}");
        let sum = self.sum_micros.load(Ordering::Relaxed) as f64 / 1e6;
        let _ = writeln!(out, "{name}_sum{{{labels}}} {sum}");
        let _ = writeln!(
            out,
            "{name}_count{{{labels}}} {}",
            self.count.load(Ordering::Relaxed)
        );
    }
}

/// Why a relay has no stream, as a label.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RelayFailure {
    /// No connection: name, network or TLS.
    Connect,
    /// It answered nothing usable.
    Answer,
    /// It answered that it won't: an error status.
    Refused,
    /// The stream ended, or had no audio.
    Ended,
}

const RELAY_FAILURES: [&str; 4] = ["connect", "answer", "refused", "ended"];

/// Counters of a mount's relay.
#[derive(Debug, Default)]
pub(crate) struct RelayMetrics {
    on_air: AtomicBool,
    streams: AtomicU64,
    failures: [AtomicU64; RELAY_FAILURES.len()],
}

impl RelayMetrics {
    pub(crate) fn on_air(&self, yes: bool) {
        self.on_air.store(yes, Ordering::Relaxed);
        if yes {
            self.streams.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn failed(&self, why: RelayFailure) {
        self.failures[why as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Counters of one mount.
#[derive(Debug, Default)]
pub(crate) struct MountMetrics {
    /// What listeners add to on every write, by [`Lane`]; `/metrics` sums them.
    lanes: [LaneCounters; LANES],
    /// Received from its sources and its relay.
    pub(crate) ingress_bytes: AtomicU64,
    /// Metadata changes applied, per origin (api, updinfo, inband, server).
    meta_updates: [AtomicU64; 4],
    pub(crate) distance: Histogram,
    pub(crate) relay: RelayMetrics,
    /// Streams that ended because their user started another one, and those refused (`max_streams`).
    pub(crate) streams_replaced: AtomicU64,
    pub(crate) streams_refused: AtomicU64,
    /// Previews that began.
    pub(crate) previews: AtomicU64,
    /// Listeners who heard another mount instead, by [`crate::denied::Why`].
    pub(crate) denied_played: [AtomicU64; 2],
}

/// Sets of listener counters per mount. Shards beyond this share them, which costs a little
/// speed and nothing else.
const LANES: usize = 16;

/// Which set of a mount's listener counters a thread adds to, so that shards don't write to the
/// same cache line for every listener and chunk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Lane(usize);

impl Lane {
    /// The control runtime's.
    pub(crate) const CONTROL: Self = Self(0);

    pub(crate) fn of_shard(index: usize) -> Self {
        Self((index + 1) % LANES)
    }
}

/// Alone on its cache lines (two: CPUs fetch them in pairs).
#[derive(Debug, Default)]
#[repr(align(128))]
struct LaneCounters {
    egress_bytes: AtomicU64,
    skips: AtomicU64,
}

fn origin_index(o: Origin) -> usize {
    match o {
        Origin::Api => 0,
        Origin::Updinfo => 1,
        Origin::Inband => 2,
        Origin::Server => 3,
    }
}

impl MountMetrics {
    pub(crate) fn add_egress(&self, lane: Lane, n: u64) {
        self.lanes[lane.0]
            .egress_bytes
            .fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn add_skip(&self, lane: Lane) {
        self.lanes[lane.0].skips.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn egress_bytes(&self) -> u64 {
        self.lanes
            .iter()
            .map(|l| l.egress_bytes.load(Ordering::Relaxed))
            .fold(0, u64::wrapping_add)
    }

    pub(crate) fn skips(&self) -> u64 {
        self.lanes
            .iter()
            .map(|l| l.skips.load(Ordering::Relaxed))
            .fold(0, u64::wrapping_add)
    }

    pub(crate) fn metadata_applied(&self, origin: Origin) {
        self.meta_updates[origin_index(origin)].fetch_add(1, Ordering::Relaxed);
    }
}

/// Which login failed.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AuthKind {
    Source,
    Admin,
    Api,
    /// Of a private mount.
    Listener,
}

/// Server-wide counters.
#[derive(Debug, Default)]
pub(crate) struct Metrics {
    auth_failures: [AtomicU64; 4],
    /// Connections so far; of those, encoders that got on a mount. And streams of relays.
    pub(crate) connections: AtomicU64,
    pub(crate) sources: AtomicU64,
    pub(crate) relays: AtomicU64,
    proxy_header_errors: AtomicU64,
    handshakes: [AtomicU64; 3],
}

/// How a TLS handshake ended.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Handshake {
    Ok,
    Failed,
    Timeout,
}

impl Metrics {
    pub(crate) fn auth_failed(&self, kind: AuthKind) {
        self.auth_failures[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn handshake(&self, result: Handshake) {
        self.handshakes[result as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn proxy_header_failed(&self) {
        self.proxy_header_errors.fetch_add(1, Ordering::Relaxed);
    }
}

/// A Prometheus label value: backslash, double quote and newline escaped.
fn label(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            c => s.push(c),
        }
    }
    s
}

fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Only for mounts that have a relay.
fn relays(out: &mut String, mounts: &[std::sync::Arc<crate::mounts::MountRuntime>]) {
    let relayed: Vec<_> = mounts
        .iter()
        .filter(|m| m.config().relay.is_some())
        .map(|m| (label(&m.path), &m.metrics().relay))
        .collect();
    if relayed.is_empty() {
        return;
    }
    let name = "castomatrix_relay_on_air";
    header(
        out,
        name,
        "gauge",
        "1 while the mount plays its relay's stream.",
    );
    for (mount, r) in &relayed {
        let on_air = u8::from(r.on_air.load(Ordering::Relaxed));
        let _ = writeln!(out, "{name}{{mount=\"{mount}\"}} {on_air}");
    }
    let name = "castomatrix_relay_streams_total";
    header(
        out,
        name,
        "counter",
        "Times the relay's stream started; more than one: it was interrupted.",
    );
    for (mount, r) in &relayed {
        let n = r.streams.load(Ordering::Relaxed);
        let _ = writeln!(out, "{name}{{mount=\"{mount}\"}} {n}");
    }
    let name = "castomatrix_relay_failures_total";
    header(
        out,
        name,
        "counter",
        "Tries of the relay that failed or streams that ended, by reason.",
    );
    for (mount, r) in &relayed {
        for (reason, n) in RELAY_FAILURES.iter().zip(&r.failures) {
            let n = n.load(Ordering::Relaxed);
            let _ = writeln!(out, "{name}{{mount=\"{mount}\",reason=\"{reason}\"}} {n}");
        }
    }
}

/// The exposition text.
pub(crate) fn render(ctx: &Ctx) -> String {
    let mut out = String::with_capacity(4096);
    let mounts = ctx.mounts.sorted();
    let per_mount = |out: &mut String,
                     name: &str,
                     kind: &str,
                     help: &str,
                     value: &dyn Fn(&crate::mounts::MountRuntime) -> String| {
        header(out, name, kind, help);
        for m in &mounts {
            let _ = writeln!(out, "{name}{{mount=\"{}\"}} {}", label(&m.path), value(m));
        }
    };
    per_mount(
        &mut out,
        "castomatrix_listeners",
        "gauge",
        "Audio listeners connected to the mount.",
        &|m| m.listeners().to_string(),
    );
    let listened = ctx.sessions.listened();
    per_mount(
        &mut out,
        "castomatrix_listened_seconds_total",
        "counter",
        "How long people listened to the mount, all together.",
        &|m| {
            let time = listened.get(&m.path).copied().unwrap_or_default();
            time.as_secs_f64().to_string()
        },
    );
    per_mount(
        &mut out,
        "castomatrix_push_clients",
        "gauge",
        "Metadata push (SSE) clients of the mount.",
        &|m| m.push_clients().to_string(),
    );
    per_mount(
        &mut out,
        "castomatrix_source_connected",
        "gauge",
        "1 while a source holds the mount.",
        &|m| u8::from(m.is_source_connected()).to_string(),
    );
    per_mount(
        &mut out,
        "castomatrix_ring_buffered_seconds",
        "gauge",
        "Audio held in the mount's buffer.",
        &|m| m.ring().stats().buffered.as_secs_f64().to_string(),
    );
    per_mount(
        &mut out,
        "castomatrix_egress_bytes_total",
        "counter",
        "Bytes sent to the mount's listeners.",
        &|m| m.metrics().egress_bytes().to_string(),
    );
    per_mount(
        &mut out,
        "castomatrix_ingress_bytes_total",
        "counter",
        "Bytes received from the mount's sources or its relay.",
        &|m| {
            let n = m.metrics().ingress_bytes.load(Ordering::Relaxed);
            n.to_string()
        },
    );
    per_mount(
        &mut out,
        "castomatrix_slow_client_skips_total",
        "counter",
        "Times a slow listener skipped forward.",
        &|m| m.metrics().skips().to_string(),
    );

    relays(&mut out, &mounts);

    header(
        &mut out,
        "castomatrix_metadata_updates_total",
        "counter",
        "Metadata changes applied, by origin.",
    );
    for m in &mounts {
        for o in [Origin::Api, Origin::Updinfo, Origin::Inband, Origin::Server] {
            let n = m.metrics().meta_updates[origin_index(o)].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "castomatrix_metadata_updates_total{{mount=\"{}\",origin=\"{}\"}} {n}",
                label(&m.path),
                o.as_str()
            );
        }
    }
    header(
        &mut out,
        "castomatrix_distance_from_live_seconds",
        "histogram",
        "Audio the mount holds that a listener had not been sent yet (burst or backlog), sampled at most once per second per listener.",
    );
    for m in &mounts {
        m.metrics().distance.write(
            &mut out,
            "castomatrix_distance_from_live_seconds",
            &format!("mount=\"{}\"", label(&m.path)),
        );
    }

    header(
        &mut out,
        "castomatrix_connections",
        "gauge",
        "Open connections of any kind.",
    );
    let open = ctx.open_connections.load(Ordering::Relaxed);
    let _ = writeln!(out, "castomatrix_connections {open}");
    header(
        &mut out,
        "castomatrix_connections_refused_total",
        "counter",
        "Connections refused, by reason: per_ip, per_ip_rate, full (limits), denied, not_allowed (allow_cidrs, require_trusted_proxy), mount (its allow_cidrs, deny_cidrs).",
    );
    for why in crate::gate::Refused::ALL {
        let (reason, n) = (why.as_str(), ctx.gate.refusals(why));
        let _ = writeln!(
            out,
            "castomatrix_connections_refused_total{{reason=\"{reason}\"}} {n}"
        );
    }
    header(
        &mut out,
        "castomatrix_auth_failures_total",
        "counter",
        "Failed logins, by endpoint: source (ingest), admin (/admin/*, updinfo), api (/api/*), listener (private mounts).",
    );
    for (i, kind) in ["source", "admin", "api", "listener"].iter().enumerate() {
        let n = ctx.metrics.auth_failures[i].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "castomatrix_auth_failures_total{{kind=\"{kind}\"}} {n}"
        );
    }
    header(
        &mut out,
        "castomatrix_lockouts_total",
        "counter",
        "Addresses locked out after repeated failed logins.",
    );
    let n = ctx.lockout.lockouts() + ctx.listener_lockout.lockouts();
    let _ = writeln!(out, "castomatrix_lockouts_total {n}");
    header(
        &mut out,
        "castomatrix_password_hashes_total",
        "counter",
        "Argon2id hashes computed to check logins.",
    );
    let of = |l: &crate::logins::Logins| l.hashed.load(Ordering::Relaxed);
    let n = of(&ctx.logins) + of(&ctx.listener_logins);
    let _ = writeln!(out, "castomatrix_password_hashes_total {n}");
    header(
        &mut out,
        "castomatrix_logins_refused_busy_total",
        "counter",
        "Logins answered 503 because too many were waiting for a password check.",
    );
    let of = |l: &crate::logins::Logins| l.busy.load(Ordering::Relaxed);
    let n = of(&ctx.logins) + of(&ctx.listener_logins);
    let _ = writeln!(out, "castomatrix_logins_refused_busy_total {n}");
    let name = "castomatrix_stream_limit_total";
    let help = "Streams of users who had as many as they may (max_streams). replaced: an older one ended for a new one. refused: the new one didn't start.";
    header(&mut out, name, "counter", help);
    for m in mounts.iter().filter(|m| m.config().is_private()) {
        let (mount, m) = (label(&m.path), m.metrics());
        for (result, n) in [
            ("replaced", &m.streams_replaced),
            ("refused", &m.streams_refused),
        ] {
            let n = n.load(Ordering::Relaxed);
            let _ = writeln!(out, "{name}{{mount=\"{mount}\",result=\"{result}\"}} {n}");
        }
    }
    let name = "castomatrix_previews_total";
    let help = "Previews that began: listeners without a login, for a limited time (preview).";
    header(&mut out, name, "counter", help);
    for m in mounts.iter().filter(|m| m.config().is_private()) {
        let (mount, n) = (label(&m.path), &m.metrics().previews);
        let n = n.load(Ordering::Relaxed);
        let _ = writeln!(out, "{name}{{mount=\"{mount}\"}} {n}");
    }
    let name = "castomatrix_denied_played_total";
    let help = "Listeners who were refused, or whose preview ended, and heard another mount instead (on_denied, on_too_many).";
    header(&mut out, name, "counter", help);
    for m in mounts.iter().filter(|m| m.config().is_private()) {
        let (mount, m) = (label(&m.path), m.metrics());
        for why in crate::denied::Why::ALL {
            let n = m.denied_played[why as usize].load(Ordering::Relaxed);
            let why = why.as_str();
            let _ = writeln!(out, "{name}{{mount=\"{mount}\",why=\"{why}\"}} {n}");
        }
    }
    callbacks(&mut out, ctx);
    webhooks(&mut out, ctx);
    let name = "castomatrix_revocations";
    let help = "Users and signed tokens that were revoked and are remembered.";
    header(&mut out, name, "gauge", help);
    let _ = writeln!(out, "{name} {}", ctx.mounts.keys().revoked().len());
    let records = ctx.sessions.records();
    for (name, help, n) in [
        (
            "castomatrix_session_records_total",
            "Session records written.",
            records.written(),
        ),
        (
            "castomatrix_session_records_lost_total",
            "Session records that could not be written.",
            records.lost(),
        ),
    ] {
        header(&mut out, name, "counter", help);
        let _ = writeln!(out, "{name} {n}");
    }
    let name = "castomatrix_statistics_failures_total";
    let help = "Times that the listening hours could not be written down; they are kept for the next time.";
    header(&mut out, name, "counter", help);
    let _ = writeln!(out, "{name} {}", ctx.statistics.failures());
    header(
        &mut out,
        "castomatrix_audit_lines_total",
        "counter",
        "Lines written to the audit log.",
    );
    let _ = writeln!(out, "castomatrix_audit_lines_total {}", ctx.audit.written());
    header(
        &mut out,
        "castomatrix_audit_lost_total",
        "counter",
        "Lines missing in the audit log because the disk was full or too slow.",
    );
    let _ = writeln!(out, "castomatrix_audit_lost_total {}", ctx.audit.lost());
    header(
        &mut out,
        "castomatrix_proxy_header_errors_total",
        "counter",
        "Connections closed for a missing or bad PROXY protocol header.",
    );
    let n = ctx.metrics.proxy_header_errors.load(Ordering::Relaxed);
    let _ = writeln!(out, "castomatrix_proxy_header_errors_total {n}");
    header(
        &mut out,
        "castomatrix_tls_handshakes_total",
        "counter",
        "TLS handshakes by result.",
    );
    for (i, result) in ["ok", "failed", "timeout"].iter().enumerate() {
        let n = ctx.metrics.handshakes[i].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "castomatrix_tls_handshakes_total{{result=\"{result}\"}} {n}"
        );
    }
    header(
        &mut out,
        "castomatrix_tls_certificate_failures_total",
        "counter",
        "Changed certificate files that could not be used; the old certificate stayed.",
    );
    let n = ctx.tls.failed();
    let _ = writeln!(out, "castomatrix_tls_certificate_failures_total {n}");
    if ctx.cfg().tls.acme.is_some() {
        header(
            &mut out,
            "castomatrix_tls_acme_orders_total",
            "counter",
            "Certificates requested from the ACME certificate authority, by result.",
        );
        let orders = &ctx.tls.acme;
        for (result, n) in [("issued", &orders.issued), ("failed", &orders.failed)] {
            let n = n.load(std::sync::atomic::Ordering::Relaxed);
            let _ = writeln!(
                out,
                "castomatrix_tls_acme_orders_total{{result=\"{result}\"}} {n}"
            );
        }
    }
    if ctx.cfg().uses_tls() {
        header(
            &mut out,
            "castomatrix_tls_certificate_expiry_timestamp_seconds",
            "gauge",
            "When the certificate in use expires (Unix time).",
        );
        for c in ctx.tls.certificates().iter() {
            let _ = writeln!(
                out,
                "castomatrix_tls_certificate_expiry_timestamp_seconds{{cert=\"{}\"}} {}",
                label(&c.files().cert.to_string_lossy()),
                c.not_after()
            );
        }
    }
    header(
        &mut out,
        "castomatrix_build_info",
        "gauge",
        "Always 1; the version is a label.",
    );
    let _ = writeln!(
        out,
        "castomatrix_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    header(
        &mut out,
        "castomatrix_start_time_seconds",
        "gauge",
        "Server start, Unix time.",
    );
    let start = ctx
        .started
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let _ = writeln!(out, "castomatrix_start_time_seconds {start}");
    out
}

fn webhooks(out: &mut String, ctx: &Ctx) {
    use std::sync::atomic::Ordering::Relaxed;
    let hooks = ctx.mounts.webhooks().all();
    if hooks.is_empty() {
        return;
    }
    let name = "castomatrix_webhook_events_total";
    let help =
        "Events for a webhook. lost: thrown away, as too many waited or it didn't take them.";
    header(out, name, "counter", help);
    for (hook, h) in &hooks {
        for (result, n) in [("sent", &h.sent), ("lost", &h.lost)] {
            let n = n.load(Relaxed);
            let _ = writeln!(out, "{name}{{webhook=\"{hook}\",result=\"{result}\"}} {n}");
        }
    }
    let name = "castomatrix_webhook_waiting";
    header(out, name, "gauge", "Events that wait for a webhook.");
    for (hook, h) in &hooks {
        let _ = writeln!(out, "{name}{{webhook=\"{hook}\"}} {}", h.waiting());
    }
}

/// Questions to the backends of private mounts.
fn callbacks(out: &mut String, ctx: &Ctx) {
    let backends = ctx.callbacks.sorted();
    if backends.is_empty() {
        return;
    }
    let name = "castomatrix_callback_answers_total";
    let help = "Listeners that a mount's callback decided about. failed: it gave no usable answer; remembered: the answer was known; busy: too many were waiting.";
    header(out, name, "counter", help);
    for (mount, backend) in &backends {
        for (what, result) in crate::callback::Count::ALL {
            let n = backend.counted(what);
            let mount = label(mount);
            let _ = writeln!(out, "{name}{{mount=\"{mount}\",result=\"{result}\"}} {n}");
        }
    }
    let name = "castomatrix_callback_seconds_total";
    header(out, name, "counter", "Time the callback took to answer.");
    for (mount, backend) in &backends {
        let (mount, s) = (label(mount), backend.seconds());
        let _ = writeln!(out, "{name}{{mount=\"{mount}\"}} {s}");
    }
    let removed = || backends.iter().filter_map(|(m, b)| Some((m, b.removed()?)));
    if removed().next().is_some() {
        let name = "castomatrix_callback_removes_total";
        let help = "Listeners whose end the callback was told (format = \"icecast\"). lost: it didn't take it, or too many were waiting.";
        header(out, name, "counter", help);
        for (mount, r) in removed() {
            for (result, n) in [("sent", &r.sent), ("lost", &r.lost)] {
                let (mount, n) = (label(mount), n.load(std::sync::atomic::Ordering::Relaxed));
                let _ = writeln!(out, "{name}{{mount=\"{mount}\",result=\"{result}\"}} {n}");
            }
        }
    }
    let name = "castomatrix_callback_waiting";
    header(
        out,
        name,
        "gauge",
        "Listeners waiting for an answer of the callback.",
    );
    for (mount, backend) in &backends {
        let (mount, n) = (label(mount), backend.waiting());
        let _ = writeln!(out, "{name}{{mount=\"{mount}\"}} {n}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_escaped() {
        assert_eq!(label(r#"/a"b\c"#), r#"/a\"b\\c"#);
        assert_eq!(label("x\ny"), "x\\ny");
        assert_eq!(label("/live"), "/live");
    }

    #[test]
    fn listener_counters_add_up_over_the_shards() {
        let m = MountMetrics::default();
        m.add_egress(Lane::CONTROL, 1);
        // More shards than lanes: some share, nothing is lost.
        for i in 0..40 {
            m.add_egress(Lane::of_shard(i), 10);
            m.add_skip(Lane::of_shard(i));
        }
        assert_eq!(m.egress_bytes(), 401);
        assert_eq!(m.skips(), 40);
        assert_ne!(Lane::of_shard(0), Lane::CONTROL);
        assert_ne!(Lane::of_shard(0), Lane::of_shard(1));
    }

    #[test]
    fn histogram_buckets_are_cumulative() {
        let h = Histogram::default();
        for ms in [50, 100, 300, 1500, 70_000] {
            h.observe(Duration::from_millis(ms));
        }
        let mut out = String::new();
        h.write(&mut out, "d", "mount=\"/a\"");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[0], "d_bucket{mount=\"/a\",le=\"0.1\"} 2",
            "0.1 s is inclusive"
        );
        assert_eq!(lines[1], "d_bucket{mount=\"/a\",le=\"0.25\"} 2");
        assert_eq!(lines[2], "d_bucket{mount=\"/a\",le=\"0.5\"} 3");
        assert_eq!(lines[4], "d_bucket{mount=\"/a\",le=\"2\"} 4");
        assert_eq!(lines[8], "d_bucket{mount=\"/a\",le=\"60\"} 4");
        assert_eq!(lines[9], "d_bucket{mount=\"/a\",le=\"+Inf\"} 5");
        assert_eq!(lines[10], "d_sum{mount=\"/a\"} 71.95");
        assert_eq!(lines[11], "d_count{mount=\"/a\"} 5");
    }
}
