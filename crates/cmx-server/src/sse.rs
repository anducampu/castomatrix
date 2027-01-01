//! `GET /<mount>/metadata`: the metadata push channel as Server-Sent Events (spec "Receiving
//! metadata").
//!
//! - Each event is `id: <seq>` and `data: <format v1 JSON>` (serde output has no newlines).
//! - On connect: the current event, or with `Last-Event-ID` everything missed that the
//!   history still holds. A client that fell too far behind sees the jump in `seq`.
//! - A comment every [`KEEPALIVE`] so proxies keep an idle stream open.
//!
//! Slow clients never hold anything up: a client only waits on a "changed" signal and, when
//! woken, reads what it missed from the mount's history, so nothing queues per client. A
//! write that makes no progress for [`WRITE_STALL`] ends the connection.
//!
//! Limits (spec "Safety and limits"): push clients count towards `limits.max_listeners`
//! (shared with audio listeners) and each mount's `max_listeners` (counted on their own), and
//! one IP may hold `limits.max_push_per_ip` streams. Over a limit: `503` with `Retry-After`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use cmx_icy::request::{Method, RequestHead, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep_until, timeout};

use crate::admission::Admitted;
use crate::conn::{Ctx, Peer};
use crate::cors::Cors;
use crate::lockout::Key;
use crate::mounts::MetaState;
use crate::response::{self, SERVER};
use crate::sessions::Sessions;
use crate::wire::Wire;

/// Interval of the keepalive comment (spec: every 15 s).
pub(crate) const KEEPALIVE: Duration = Duration::from_secs(15);
// Observed (Cloudflare, 2026-11-20, `tests/fixtures/observed/cloudflare/`): a proxied response
// that sends nothing for 125 s is cut. Stay well inside that, with room for a lost packet.
const _: () = assert!(KEEPALIVE.as_secs() * 4 < 125);
/// Titles are small: a small send buffer, and a client that vanished (a phone out of range)
/// gives its place back within a minute, not after the kernel's ~15 minutes of retransmits.
/// Longer than [`KEEPALIVE`], so a short outage is survived.
const TUNING: crate::sockopt::ListenerTuning = crate::sockopt::ListenerTuning {
    send_buffer: 32 * 1024,
    notsent_lowat: 16 * 1024,
    user_timeout: Duration::from_secs(45),
};
/// A write that makes no progress for this long drops the client.
pub(crate) const WRITE_STALL: Duration = Duration::from_secs(10);

/// Open push streams per client IP (IPv6 per `/64`, like the auth lockout). Entries exist
/// only while a stream is open, so the map is bounded by `limits.max_connections`.
#[derive(Debug)]
pub(crate) struct PerIp {
    /// `limits.max_push_per_ip`; replaced on reload.
    max: std::sync::atomic::AtomicUsize,
    open: Mutex<HashMap<Key, usize>>,
}

/// A stream's place in [`PerIp`]; given back when dropped.
#[derive(Debug)]
pub(crate) struct IpSlot {
    ips: Arc<PerIp>,
    key: Key,
}

impl PerIp {
    /// `max == 0`: no per-IP limit.
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max: std::sync::atomic::AtomicUsize::new(max),
            open: Mutex::default(),
        })
    }

    /// Applies a new `limits.max_push_per_ip` (reload); open streams are not closed.
    pub(crate) fn set_max(&self, max: usize) {
        self.max.store(max, std::sync::atomic::Ordering::Relaxed);
    }

    /// A place for `peer`, or `None` if its IP holds `max` streams already. Unix-socket peers
    /// are not limited here: they are local (the socket file's permissions decide who
    /// connects) and often a reverse proxy carrying every client; the global and per-mount
    /// limits still apply to them.
    fn admit(self: &Arc<Self>, peer: Peer) -> Option<Option<IpSlot>> {
        let key = Key::of(peer);
        if key == Key::Unix {
            return Some(None);
        }
        let max = self.max.load(std::sync::atomic::Ordering::Relaxed);
        // Counted even with no limit (0), so a reload that sets one sees the open streams.
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let n = open.entry(key).or_insert(0);
        if max != 0 && *n >= max {
            return None;
        }
        *n += 1;
        Some(Some(IpSlot {
            ips: Arc::clone(self),
            key,
        }))
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut open = self.ips.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = open.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// Serves the push channel of `mount`.
pub(crate) async fn serve<S>(
    mut stream: S,
    peer: Peer,
    head: RequestHead,
    mount: Admitted,
    hsts: Option<String>,
    ctx: Arc<Ctx>,
) where
    S: AsyncRead + Wire + crate::sockopt::Tune,
{
    let path = mount.path.clone();
    let admitted = ctx.push_per_ip.admit(peer).and_then(|ip| {
        mount
            .admit_push(&ctx.listeners, ctx.cfg().limits.max_listeners)
            .map(|slot| (ip, slot))
    });
    let Some(_slots) = admitted else {
        tracing::debug!(mount = %path, %peer, "metadata stream refused: limit reached");
        let r = response::simple(
            head.version,
            503,
            "Service Unavailable",
            &[("Retry-After", "30")],
            "too many metadata streams\n",
            head.method == Method::Head,
        );
        let _ = timeout(WRITE_STALL, stream.write_all(&r)).await;
        let _ = timeout(Duration::from_secs(1), stream.shutdown()).await;
        return;
    };
    stream.tune_listener(&TUNING);
    let end = run(stream, head, &mount, hsts, &ctx.sessions).await;
    tracing::debug!(mount = %path, %peer, reason = end.as_str(), "metadata stream closed");
}

/// Why a stream ended, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    Head,
    ClientClosed,
    WriteStalled,
    WriteError,
    MountRemoved,
    LoggedOut,
    /// `session_ttl`, or its token has expired (`enforce_expiry`).
    TimeUp,
}

impl End {
    fn as_str(self) -> &'static str {
        match self {
            Self::Head => "HEAD request",
            Self::ClientClosed => "client closed the connection",
            Self::WriteStalled => "write stalled (client too slow or gone)",
            Self::WriteError => "write error",
            Self::MountRemoved => "mount removed",
            Self::LoggedOut => "its login is not valid any more",
            Self::TimeUp => "its time is up (session_ttl, or its token has expired)",
        }
    }
}

fn response_head(version: Version, cors: &Cors<'_>, private: bool) -> String {
    let cache = if private {
        "private, no-store"
    } else {
        "no-cache"
    };
    let mut out = format!(
        "{} 200 OK\r\nServer: {SERVER}\r\nContent-Type: text/event-stream; charset=utf-8\r\n\
         Cache-Control: {cache}, no-transform\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\
         X-Content-Type-Options: nosniff\r\n",
        version.as_str()
    );
    cors.write(&mut out, None);
    out.push_str("\r\n");
    out
}

/// `Last-Event-ID` as a `seq`; anything else counts as absent.
fn last_event_id(head: &RequestHead) -> Option<u64> {
    head.header_str("last-event-id")
        .and_then(|v| v.trim().parse().ok())
}

/// Appends `events` in SSE framing.
fn frame(out: &mut Vec<u8>, mount: &str, events: &[Arc<MetaState>]) {
    for e in events {
        out.extend_from_slice(e.sse_frame(mount));
    }
}

async fn write<W: Wire>(w: &mut W, data: &[u8]) -> Result<(), End> {
    match crate::wire::write_all(w, data, WRITE_STALL).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Err(End::WriteStalled),
        Err(_) => Err(End::WriteError),
    }
}

/// A pseudo-random number below `n`.
pub(crate) fn jitter_ms(n: u64) -> u64 {
    use std::hash::BuildHasher;
    std::hash::RandomState::new().hash_one(0u8) % n.max(1)
}

/// How long a `?session=` stream waits for its audio listener to connect.
pub(crate) const SYNC_WAIT: Duration = Duration::from_secs(10);

/// `?session=<id>` if valid.
fn session_param(head: &RequestHead) -> Option<String> {
    let pairs = cmx_icy::query::parse(head.query.as_deref()?);
    let id = std::str::from_utf8(cmx_icy::query::get(&pairs, "session")?).ok()?;
    crate::sessions::valid_id(id).then(|| id.to_owned())
}

/// The `sync` event (spec "Timing"): the session's start time on the mount clock.
fn sync_event(session: &str, start_ms: u64) -> String {
    #[derive(serde::Serialize)]
    struct Sync<'a> {
        session: &'a str,
        start_time_ms: u64,
    }
    let data = serde_json::to_string(&Sync {
        session,
        start_time_ms: start_ms,
    })
    .unwrap_or_default();
    format!("event: sync\ndata: {data}\n\n")
}

pub(crate) async fn run<S>(
    mut stream: S,
    head: RequestHead,
    admitted: &Admitted,
    hsts: Option<String>,
    sessions: &Sessions,
) -> End
where
    S: AsyncRead + Wire,
{
    let (mount, user) = (&***admitted, admitted.user());
    let path = &*mount.path;
    let mut pending_sync = session_param(&head);
    let since = last_event_id(&head);
    let mut removed = mount.removed();
    // A reload counts as a change too. Watched before looking, so one since the login is seen.
    let mut changes = mount.chain_changed();
    changes.borrow_and_update();
    if mount.admits(user).is_none() {
        return End::LoggedOut;
    }
    // The first answer is built here and dropped: a replay can be hundreds of KB, and it
    // holds on to events the history has moved past.
    let (first, mut updates, mut last) = {
        let config = mount.config();
        let cors = Cors::of(&head, &config.settings);
        let mut out = response_head(head.version, &cors, config.is_private()).into_bytes();
        if let Some(value) = &hsts {
            out = crate::transport::with_header(out, "Strict-Transport-Security", value);
        }
        if head.method == Method::Head {
            let _ = write(&mut stream, &out).await;
            return End::Head;
        }
        let replay = mount.replay(since);
        if !replay.complete {
            tracing::debug!(mount = %path, since, "Last-Event-ID older than the history: some events are gone");
        }
        // The newest `seq` this client has: 0 when it has seen nothing (no title yet).
        let last = replay.missed.last().map(|e| e.seq).or(since).unwrap_or(0);
        // A `?session=` stream gets its `sync` event first, or once its listener connects.
        if let Some(id) = &pending_sync
            && let Some(start) = sessions.start_ms(id, path)
        {
            out.extend_from_slice(sync_event(id, start).as_bytes());
            pending_sync = None;
        }
        if !replay.missed.is_empty() {
            // Part of the first event: clients dropped by a restart come back spread over a
            // few seconds.
            out.extend_from_slice(format!("retry: {}\n", 2000 + jitter_ms(3000)).as_bytes());
        }
        frame(&mut out, path, &replay.missed);
        (out, replay.updates, last)
    };
    drop(head);
    let sync_deadline = Instant::now() + SYNC_WAIT;
    if let Err(end) = write(&mut stream, &first).await {
        return end;
    }
    drop(first);

    let mut keepalive = Instant::now() + KEEPALIVE;
    let limit = user.and_then(|u| u.time_left(&mount.config()));
    let time_up = limit.map(|t| Instant::now() + t);
    let mut scratch = [0u8; 512];
    loop {
        // Created before looking, so a registration in between still wakes us.
        let registered = sessions.registered();
        if let Some(id) = &pending_sync
            && let Some(start) = sessions.start_ms(id, path)
        {
            if let Err(end) = write(&mut stream, sync_event(id, start).as_bytes()).await {
                return end;
            }
            pending_sync = None;
        }
        tokio::select! {
            () = registered, if pending_sync.is_some() => {}
            () = sleep_until(sync_deadline), if pending_sync.is_some() => {
                pending_sync = None;
            }
            changed = updates.changed() => {
                if changed.is_err() {
                    return End::MountRemoved;
                }
                let newest = updates.borrow_and_update().clone();
                if let Some(e) = newest.filter(|e| e.seq == last + 1) {
                    // The usual case: one new event, encoded once for every client.
                    last = e.seq;
                    if let Err(end) = write(&mut stream, e.sse_frame(path)).await {
                        return end;
                    }
                } else {
                    // Read what was missed from the history (the watch only keeps the newest),
                    // with a fresh receiver taken under the same lock: no gap, no repeat.
                    let out = {
                        let r = mount.replay(Some(last));
                        updates = r.updates;
                        if let Some(e) = r.missed.last() {
                            last = e.seq;
                        }
                        let mut out = Vec::new();
                        frame(&mut out, path, &r.missed);
                        out
                    };
                    if out.is_empty() {
                        continue;
                    }
                    if let Err(end) = write(&mut stream, &out).await {
                        return end;
                    }
                }
                keepalive = Instant::now() + KEEPALIVE;
            }
            // A reload removed the mount.
            () = async { let _ = removed.wait_for(|r| *r).await.map(|_| ()); } => return End::MountRemoved,
            Ok(()) = changes.changed() => {
                if mount.admits(user).is_none() {
                    return End::LoggedOut;
                }
            }
            () = sleep_until(time_up.unwrap_or(keepalive)), if time_up.is_some() => return End::TimeUp,
            () = sleep_until(keepalive) => {
                if let Err(end) = write(&mut stream, b": keepalive\n\n").await {
                    return end;
                }
                keepalive = Instant::now() + KEEPALIVE;
            }
            // Notice a client that hangs up while idle. Anything it sends is discarded.
            n = stream.read(&mut scratch) => {
                if matches!(n, Ok(0) | Err(_)) {
                    return End::ClientClosed;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmx_icy::request::{HeadLimits, parse_head};
    use cmx_meta::Metadata;

    fn mount() -> Admitted {
        let cfg = cmx_core::config::Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/live\"\n",
        )
        .unwrap();
        let mounts = crate::mounts::Mounts::new(&cfg, &|_| None, || 0);
        Admitted::for_test(mounts.get("/live").unwrap())
    }

    /// Streams opened with no limit still count once a reload sets one.
    #[test]
    fn per_ip_counts_survive_a_new_limit() {
        let ips = PerIp::new(0);
        let peer = Peer::Tcp("203.0.113.7:4000".parse().unwrap());
        let open: Vec<_> = (0..5).map(|_| ips.admit(peer).unwrap()).collect();
        ips.set_max(3);
        assert!(ips.admit(peer).is_none(), "5 open, limit 3");
        let other = Peer::Tcp("203.0.113.8:4000".parse().unwrap());
        assert!(ips.admit(other).is_some());
        drop(open);
        assert!(ips.admit(peer).is_some(), "room again once they close");
    }

    fn req(extra: &str) -> RequestHead {
        let raw = format!("GET /live/metadata HTTP/1.1\r\nHost: x\r\n{extra}\r\n");
        parse_head(raw.as_bytes(), &HeadLimits::default())
            .unwrap()
            .unwrap()
            .0
    }

    async fn read_some(c: &mut tokio::io::DuplexStream) -> String {
        let mut buf = vec![0u8; 64 * 1024];
        let n = c.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_every_15_s_while_idle() {
        let m = mount();
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = {
            let m = m.clone();
            tokio::spawn(async move { run(server, req(""), &m, None, &Sessions::new(10)).await })
        };
        let head = read_some(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.ends_with("\r\n\r\n"), "no event yet: {head}");
        let t0 = Instant::now();
        assert_eq!(read_some(&mut client).await, ": keepalive\n\n");
        assert_eq!(t0.elapsed(), KEEPALIVE);
        // An event postpones the next keepalive.
        tokio::time::sleep(Duration::from_secs(5)).await;
        m.set_metadata(Metadata::from_song("A - B"));
        assert!(read_some(&mut client).await.starts_with("id: 1\ndata: {"));
        let t1 = Instant::now();
        assert_eq!(read_some(&mut client).await, ": keepalive\n\n");
        assert_eq!(t1.elapsed(), KEEPALIVE);
        drop(client);
        assert_eq!(task.await.unwrap(), End::ClientClosed);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_reads_nothing_is_dropped_without_blocking_the_mount() {
        let m = mount();
        // A tiny pipe that the client never drains.
        let (_client, server) = tokio::io::duplex(256);
        let task = {
            let m = m.clone();
            tokio::spawn(async move { run(server, req(""), &m, None, &Sessions::new(10)).await })
        };
        tokio::task::yield_now().await;
        // Updates keep being applied at full speed while the client is stuck.
        for i in 0..100 {
            m.set_metadata(Metadata::from_song(&format!("Song number {i}")));
            tokio::task::yield_now().await;
        }
        assert_eq!(m.metadata().unwrap().seq, 100);
        let end = tokio::time::timeout(WRITE_STALL * 2, task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(end, End::WriteStalled);
    }

    /// The replay a client got used to stay in memory, with its events, until it left.
    #[tokio::test]
    async fn a_replay_is_not_kept() {
        let m = mount();
        for i in 0..20 {
            m.set_metadata(Metadata::from_song(&format!("Old {i}")));
        }
        let old: Vec<_> = m.history().iter().map(Arc::downgrade).collect();
        let (mut client, server) = tokio::io::duplex(1024 * 1024);
        let task = {
            let m = m.clone();
            let head = req("Last-Event-ID: 0\r\n");
            tokio::spawn(async move { run(server, head, &m, None, &Sessions::new(10)).await })
        };
        let mut text = String::new();
        while text.matches("\nid: ").count() < 20 {
            text.push_str(&read_some(&mut client).await);
        }
        for i in 0..crate::mounts::HISTORY_LEN {
            m.set_metadata(Metadata::from_song(&format!("New {i}")));
            text.push_str(&read_some(&mut client).await);
        }
        assert!(old.iter().all(|w| w.upgrade().is_none()));
        drop(client);
        assert_eq!(task.await.unwrap(), End::ClientClosed);
    }

    #[tokio::test]
    async fn bursts_are_read_from_the_history_in_order() {
        let m = mount();
        let (mut client, server) = tokio::io::duplex(1024 * 1024);
        let task = {
            let m = m.clone();
            tokio::spawn(async move { run(server, req(""), &m, None, &Sessions::new(10)).await })
        };
        read_some(&mut client).await; // head
        // Ten updates at once: the watch keeps only the newest, the stream sends all ten.
        for i in 1..=10 {
            m.set_metadata(Metadata::from_song(&format!("S{i}")));
        }
        let mut text = String::new();
        while text.matches("\n\n").count() < 10 {
            text.push_str(&read_some(&mut client).await);
        }
        let ids: Vec<u64> = text
            .lines()
            .filter_map(|l| l.strip_prefix("id: "))
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(ids, (1..=10).collect::<Vec<_>>());
        drop(client);
        task.await.unwrap();
    }

    #[test]
    fn last_event_id_parsing() {
        assert_eq!(last_event_id(&req("Last-Event-ID: 42\r\n")), Some(42));
        assert_eq!(last_event_id(&req("Last-Event-ID:  7 \r\n")), Some(7));
        for bad in ["x", "-1", "", "1.5", "99999999999999999999999"] {
            assert_eq!(
                last_event_id(&req(&format!("Last-Event-ID: {bad}\r\n"))),
                None,
                "{bad}"
            );
        }
        assert_eq!(last_event_id(&req("")), None);
    }
}
