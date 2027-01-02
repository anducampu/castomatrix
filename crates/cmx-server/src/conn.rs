//! One client connection: read the request head within the header timeout, check the path,
//! route, answer.

use std::sync::Arc;

use bytes::{Buf, BytesMut};
use cmx_core::config::{Config, ListenConfig};
use cmx_icy::request::{HeadError, HeadLimits, Method, RequestHead, Version, parse_head};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, timeout_at};

use crate::admission::Denied;
use crate::callback::Channel;
use crate::denied::Why;
use crate::gate::{Refused, Slot};
use crate::metrics::Handshake;
use crate::mounts::Mounts;
use crate::response;
use crate::route::{Route, RouteError, route};

/// Shared by every connection.
#[derive(Debug)]
pub(crate) struct Ctx {
    /// The running config; replaced on reload. Read it with [`Ctx::cfg`].
    pub(crate) config: std::sync::RwLock<Arc<Config>>,
    pub(crate) head_limits: HeadLimits,
    pub(crate) mounts: Arc<Mounts>,
    /// Listeners across all mounts (for the global `limits.max_listeners`).
    pub(crate) listeners: Arc<std::sync::atomic::AtomicUsize>,
    /// The admin password; `None`: admin login disabled.
    pub(crate) admin_password: std::sync::RwLock<Option<Arc<crate::logins::Secret>>>,
    /// How long people listened.
    pub(crate) statistics: crate::statistics::Statistics,
    /// Access tokens.
    pub(crate) access: crate::access::Access,
    /// The queue for checking passwords against hashes.
    pub(crate) logins: crate::logins::Logins,
    /// Wrong-login counts per client address (source and admin).
    pub(crate) lockout: crate::lockout::Lockout,
    /// The same two for the listeners of private mounts ([`crate::admission`]).
    pub(crate) listener_logins: crate::logins::Logins,
    pub(crate) listener_lockout: crate::lockout::Lockout,
    /// The backends that decide about listeners of some private mounts.
    pub(crate) callbacks: crate::callback::Callbacks,
    /// Who listened without a login.
    pub(crate) previews: crate::preview::Previews,
    /// When the server started (`server_start` in status JSON).
    pub(crate) started: std::time::SystemTime,
    /// Server-wide counters for `/metrics`.
    pub(crate) metrics: crate::metrics::Metrics,
    /// Open connections, for `/metrics`.
    pub(crate) open_connections: Arc<std::sync::atomic::AtomicUsize>,
    /// Places for connections on listeners without the `listeners` role once
    /// `limits.max_connections` is reached.
    pub(crate) reserved: Arc<tokio::sync::Semaphore>,
    /// Listening sessions for timed titles (`Castomatrix-Session`, SSE `sync`).
    pub(crate) sessions: Arc<crate::sessions::Sessions>,
    /// Who may connect, and how often.
    pub(crate) gate: crate::gate::Gate,
    /// Open metadata push streams per client IP (`limits.max_push_per_ip`).
    pub(crate) push_per_ip: Arc<crate::sse::PerIp>,
    /// For the listeners with `tls`.
    pub(crate) tls: crate::tls::Tls,
    /// Who did what.
    pub(crate) audit: Arc<crate::audit::Audit>,
    /// Asks the main loop for a config reload.
    pub(crate) reloads: crate::reload::Reloads,
    /// Starting, ready or stopping (`/readyz`).
    pub(crate) readiness: crate::health::Readiness,
}

impl Ctx {
    /// A snapshot of the running config (cheap: an `Arc`).
    pub(crate) fn cfg(&self) -> Arc<Config> {
        Arc::clone(
            &self
                .config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Switches to `cfg` (reload).
    pub(crate) fn set_cfg(&self, cfg: Arc<Config>) {
        *self
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cfg;
    }
}

/// Who is on the other end.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Peer {
    Tcp(std::net::SocketAddr),
    Unix,
    /// A client behind a trusted reverse proxy (`trusted_proxies`): `via` is the proxy's
    /// address, `None` for a Unix-socket proxy.
    Forwarded {
        client: std::net::IpAddr,
        via: Option<std::net::SocketAddr>,
    },
}

impl Peer {
    /// The client's address; `None`: a Unix socket.
    pub(crate) fn address(self) -> Option<std::net::IpAddr> {
        match self {
            Self::Tcp(a) => Some(a.ip().to_canonical()),
            Self::Unix => None,
            Self::Forwarded { client, .. } => Some(client.to_canonical()),
        }
    }
}

impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(a) => write!(f, "{a}"),
            Self::Unix => f.write_str("unix"),
            Self::Forwarded {
                client,
                via: Some(v),
            } => write!(f, "{client} via {v}"),
            Self::Forwarded { client, via: None } => write!(f, "{client} via unix"),
        }
    }
}

pub(crate) enum ReadError {
    /// The client closed before sending a whole head.
    Closed,
    Io(std::io::Error),
    Head(HeadError),
}

/// Reads until a complete head is buffered. `buf` keeps any body bytes that followed it.
pub(crate) async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    limits: &HeadLimits,
) -> Result<(RequestHead, usize), ReadError> {
    loop {
        match parse_head(buf, limits) {
            Ok(Some(done)) => return Ok(done),
            Ok(None) => {}
            Err(e) => return Err(ReadError::Head(e)),
        }
        // `parse_head` rejects anything over `max_bytes`, so the buffer stays bounded.
        buf.reserve(4096);
        match stream.read_buf(buf).await {
            Ok(0) => return Err(ReadError::Closed),
            Ok(_) => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
}

/// An audio listener's request, on its way to [`crate::listen::begin`]. Rare long-lived handlers
/// (source, SSE, metadata POST) stay in [`answer`], boxed.
pub(crate) struct Listener<S> {
    pub(crate) stream: S,
    pub(crate) peer: Peer,
    pub(crate) head: RequestHead,
    pub(crate) mount: crate::admission::Admitted,
    /// `Strict-Transport-Security` for the answer.
    pub(crate) hsts: Option<String>,
    /// How it came, also if a trusted proxy says so.
    pub(crate) https: bool,
    /// It asked for another mount and was refused there.
    pub(crate) instead: Option<crate::denied::Instead>,
    pub(crate) ctx: Arc<Ctx>,
}

/// `allow_cidrs` on a listener with `proxy_protocol`: checks the client, not the balancer, which is
/// `trusted_proxies`' business. Connections the balancer makes for itself may always come in; a
/// client it can't name counts as the balancer.
fn allowed(listen: &ListenConfig, header: &cmx_icy::proxy::Header, peer: Peer) -> bool {
    let ip = match peer {
        Peer::Forwarded { client, .. } => client,
        Peer::Tcp(addr) => addr.ip(),
        Peer::Unix => return true, // allow_cidrs is for TCP listeners
    };
    listen.allow_cidrs.is_empty()
        || header.client == cmx_icy::proxy::Client::Local
        || listen.allow_cidrs.iter().any(|c| c.contains(ip))
}

/// Counts a client that a proxy names, now that it is known.
fn enter(
    peer: Peer,
    listen: &ListenConfig,
    ctx: &Ctx,
    slot: &mut Option<Slot>,
) -> Result<(), Refused> {
    let Some(ip) = peer.address() else {
        return Ok(());
    };
    match ctx.gate.enter(ip, crate::is_public(listen)) {
        Ok(s) => {
            *slot = s;
            Ok(())
        }
        Err(why) => {
            ctx.gate.refused(why, Some(ip));
            Err(why)
        }
    }
}

/// A connection whose request is still to come.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Greeted {
    pub(crate) peer: Peer,
    /// What its PROXY protocol header said, if the listener has them.
    named: Option<cmx_icy::proxy::Header>,
    /// One time limit for everything that comes before the answer.
    deadline: tokio::time::Instant,
    /// It speaks TLS with us.
    secure: bool,
}

/// Reads what comes before a request, or a TLS handshake: the PROXY protocol header, on a
/// listener that expects one. `None`: the connection is to be closed.
pub(crate) async fn greet<S>(
    stream: &mut S,
    peer: Peer,
    listen: &ListenConfig,
    trust: &crate::proxy::Trust,
    ctx: &Ctx,
    slot: &mut Option<Slot>,
) -> Option<Greeted>
where
    S: AsyncRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + ctx.cfg().limits.header_timeout.as_std();
    let mut named = None;
    let peer = match trust.header {
        None => peer,
        Some(version) => {
            let read = Box::pin(crate::proxy::read_header(stream, version));
            let header = match timeout_at(deadline, read).await {
                Ok(Ok(header)) => header,
                Ok(Err(crate::proxy::HeaderError::Nothing)) => return None,
                // Closed without an answer: what the peer speaks is not known.
                failed => {
                    ctx.metrics.proxy_header_failed();
                    let why = match failed {
                        Ok(Err(e)) => e.to_string(),
                        _ => "no complete PROXY protocol header in time".to_owned(),
                    };
                    if trust.warn_now() {
                        tracing::warn!(address = %listen.address, %peer, error = %why, "connection closed: this listener expects a PROXY protocol header (proxy_protocol)");
                    } else {
                        tracing::debug!(address = %listen.address, %peer, error = %why, "bad PROXY protocol header");
                    }
                    return None;
                }
            };
            let peer = crate::proxy::named(peer, &header);
            if !allowed(listen, &header, peer) {
                tracing::debug!(%peer, "connection refused by allow_cidrs");
                ctx.gate.refused(Refused::NotAllowed, peer.address());
                return None;
            }
            // Before TLS. If the balancer names another proxy, its request will say who it is.
            if let Peer::Forwarded { client, .. } = peer
                && !trust.trusts(client)
                && let Err(why) = enter(peer, listen, ctx, slot)
            {
                tracing::debug!(%peer, reason = why.as_str(), "connection refused");
                return None;
            }
            named = Some(header);
            peer
        }
    };
    Some(Greeted {
        peer,
        named,
        deadline,
        secure: false,
    })
}

/// The first byte of every TLS handshake.
const TLS_HANDSHAKE: u8 = 0x16;

/// A connection on a listener with TLS, ready for its request.
pub(crate) enum Secured {
    Tls(crate::tls::stream::TlsStream<tokio::net::TcpStream>),
    /// Plain HTTP on a port that takes both (`tls = "auto"`).
    Plain(tokio::net::TcpStream),
}

/// Does the TLS handshake. With `either`, a client that starts with something else goes on in
/// plain HTTP. `None`: the connection is to be closed.
pub(crate) async fn secure(
    mut stream: tokio::net::TcpStream,
    greeted: &mut Greeted,
    either: bool,
    ctx: &Ctx,
) -> Option<Secured> {
    let peer = greeted.peer;
    let failed = |result, why: &dyn std::fmt::Display| {
        ctx.metrics.handshake(result);
        tracing::debug!(%peer, error = %why, "TLS handshake failed");
    };
    // Left in the socket: the handshake reads it again.
    let mut first = [0];
    match timeout_at(greeted.deadline, stream.peek(&mut first)).await {
        // Port checks connect and leave.
        Ok(Ok(0) | Err(_)) => return None,
        Ok(Ok(_)) => {}
        // Like on a plain port, which answers that the time is over.
        Err(_) if either => return Some(Secured::Plain(stream)),
        Err(_) => {
            failed(Handshake::Timeout, &"nothing received in time");
            return None;
        }
    }
    if first[0] != TLS_HANDSHAKE && either {
        return Some(Secured::Plain(stream));
    }
    if first[0] != TLS_HANDSHAKE {
        failed(Handshake::Failed, &"not TLS");
        // Every HTTP method starts with a letter. Anything else gets no answer it could read.
        if first[0].is_ascii_alphabetic() {
            let r = response::simple(
                Version::Http11,
                400,
                "Bad Request",
                &[],
                "this port speaks HTTPS: use https://\n",
                false,
            );
            reply(&mut stream, &r, ctx.cfg().limits.header_timeout.as_std()).await;
            crate::wire::drain(&mut stream).await;
        }
        return None;
    }
    let Some(config) = ctx.tls.config() else {
        failed(Handshake::Failed, &"no certificate");
        return None;
    };
    let accept = crate::tls::stream::TlsStream::accept(stream, config, &ctx.tls.turns);
    match timeout_at(greeted.deadline, accept).await {
        Ok(Ok(mut stream)) => {
            ctx.metrics.handshake(Handshake::Ok);
            if stream.is_challenge() {
                // The handshake was all it came for.
                let _ = timeout_at(greeted.deadline, stream.shutdown()).await;
                return None;
            }
            greeted.secure = true;
            Some(Secured::Tls(stream))
        }
        Ok(Err(e)) => {
            failed(Handshake::Failed, &e);
            None
        }
        Err(_) => {
            failed(Handshake::Timeout, &"not finished in time");
            None
        }
    }
}

/// Reads and routes the request and answers it, except an audio listener's: that one is
/// returned.
pub(crate) async fn answer<S>(
    mut stream: S,
    greeted: Greeted,
    listen: Arc<ListenConfig>,
    trust: Arc<crate::proxy::Trust>,
    ctx: Arc<Ctx>,
    slot: &mut Option<Slot>,
) -> Option<Listener<S>>
where
    S: AsyncRead + crate::wire::Wire + crate::sockopt::Tune,
{
    let header_timeout = ctx.cfg().limits.header_timeout.as_std();
    let Greeted {
        peer,
        named,
        deadline,
        secure,
    } = greeted;
    let mut buf = BytesMut::with_capacity(4096);
    let head = match timeout_at(deadline, read_head(&mut stream, &mut buf, &ctx.head_limits)).await
    {
        Err(_) => {
            tracing::debug!(%peer, "header timeout");
            let r = response::simple(
                Version::Http11,
                408,
                "Request Timeout",
                &[],
                "request timeout\n",
                false,
            );
            reply(&mut stream, &r, header_timeout).await;
            return None;
        }
        Ok(Err(ReadError::Closed)) => return None,
        Ok(Err(ReadError::Io(e))) => {
            tracing::debug!(%peer, error = %e, "read error before request head");
            return None;
        }
        Ok(Err(ReadError::Head(e))) => {
            tracing::debug!(%peer, error = %e, "bad request head");
            let (status, reason) = e.status();
            let r = response::simple(
                Version::Http11,
                status,
                reason,
                &[],
                &format!("{e}\n"),
                false,
            );
            reply(&mut stream, &r, header_timeout).await;
            return None;
        }
        Ok(Ok((head, used))) => {
            buf.advance(used);
            head
        }
    };

    // The real client behind a trusted proxy: used from here on for limits, lockout, logs.
    let proxy_peer = peer;
    // With a PROXY protocol header, the address that counts is the one it names. If it names none,
    // the peer is the balancer: trusted, but its client's headers are not.
    let believe = named.is_none() || matches!(peer, Peer::Forwarded { .. });
    let peer = if believe {
        trust.resolve(peer, &head)
    } else {
        peer
    };
    let https = secure
        || named.is_some_and(|h| h.tls)
        || believe
            && trust.trusts_peer(proxy_peer)
            && head
                .header_str("x-forwarded-proto")
                .is_some_and(|p| p.eq_ignore_ascii_case("https"));
    let hsts = https
        .then(|| crate::transport::hsts(&ctx.cfg(), head.header_str("host")))
        .flatten();
    if !matches!(peer, Peer::Tcp(_) | Peer::Unix) {
        tracing::trace!(%peer, proxy = %proxy_peer, "client behind a trusted proxy");
    }
    let version = head.version;
    let head_only = head.method == Method::Head;
    if let Peer::Forwarded { .. } = peer
        && slot.is_none()
    {
        if let Err(why) = enter(peer, &listen, &ctx, slot) {
            tracing::debug!(%peer, reason = why.as_str(), "connection refused");
            let r = refusal(version, why, head_only);
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
    } else if let Peer::Tcp(addr) = peer
        && named.is_none()
        && !trust.trusts(addr.ip())
        && head.header("x-forwarded-for").is_some()
    {
        ctx.gate.names_others(addr.ip());
    }
    // Whatever this listener's host names and roles: the authority chooses the port, not us.
    if let Some(text) = ctx.tls.challenges.text(&head.path) {
        let r = response::simple(version, 200, "OK", &[], &text, head_only);
        reply(&mut stream, &r, header_timeout).await;
        return None;
    }
    if let Err(e) = cmx_core::path::check_path(&head.path) {
        // Observed: Icecast 2.4.4 closes without a reply; we say why.
        tracing::debug!(%peer, error = %e, "unsafe path");
        let r = response::simple(
            version,
            400,
            "Bad Request",
            &[],
            &format!("{e}\n"),
            head_only,
        );
        reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
        return None;
    }

    // Virtual hosts (`hostnames`): other names are not answered. Health checks are, since
    // probes often address the server by IP.
    let health = matches!(head.path.as_str(), "/healthz" | "/readyz");
    if !health && !listen.answers_host(head.header_str("host")) {
        tracing::debug!(%peer, "request for a host name this listener does not serve");
        let r = response::simple(version, 404, "Not Found", &[], "unknown host\n", head_only);
        reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
        return None;
    }

    let routed = route(head.method, &head.path, &ctx.cfg(), &listen);
    // A mount can be for HTTPS or plain HTTP only, or send clients from one to the other.
    let channel = match &routed {
        Ok(Route::Listen { mount }) => ctx.mounts.get(mount).map(|m| (m, Channel::Audio)),
        Ok(Route::MountMetadata { mount, .. }) => {
            ctx.mounts.get(mount).map(|m| (m, Channel::Metadata))
        }
        Ok(Route::Api { path }) if matches!(head.method, Method::Get | Method::Head) => {
            crate::api::history_mount(path, &ctx).map(|m| (m, Channel::History))
        }
        _ => None,
    };
    // On this machine or through HTTPS, so that nobody in between can read a login.
    let direct = (named.is_none() && !trust.trusts_peer(proxy_peer)).then_some(proxy_peer);
    let private = crate::api::is_private(https, direct, &head);
    let (mut admitted, mut instead) = (None, None);
    if let Some((mount, channel)) = channel {
        let cors = channel != Channel::Audio;
        let way = crate::transport::Way {
            cfg: &ctx.cfg(),
            listen: &listen,
            certificates: &ctx.tls.certificates(),
            https,
            local: private,
            client: peer.address(),
        };
        if !crate::transport::admits(&mount.config().settings, way.client) {
            tracing::debug!(%peer, mount = %mount.path, "refused by the mount's allow_cidrs or deny_cidrs");
            ctx.gate.refused(Refused::Mount, peer.address());
        }
        if let Some(r) = way.instead(&head, &mount.config(), cors) {
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        let config = mount.config();
        // Boxed: in place it would make every connection's future bigger.
        match Box::pin(crate::admission::admit(
            &ctx,
            Arc::clone(&mount),
            &head,
            peer,
            channel,
            private,
        ))
        .await
        {
            Ok(a) => admitted = Some(a),
            Err(denied) => {
                let refusal = denied.answer(&head, &config, cors, private);
                // Only what a login would change, and only sound: an operator's mistake must not
                // sound like a missing subscription.
                let other = if channel == Channel::Audio && denied == Denied::Login {
                    crate::denied::other(&ctx, &mount, Why::Login, refusal, (peer, https))
                } else {
                    Err(refusal)
                };
                match other {
                    Ok((other, why)) => (admitted, instead) = (Some(other), Some(why)),
                    Err(r) => {
                        reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
                        return None;
                    }
                }
            }
        }
    }
    let r = match routed {
        Ok(Route::Source { mount }) => {
            let Some(mount) = ctx.mounts.get(&mount) else {
                reply_with(
                    &mut stream,
                    gone(version, head_only),
                    hsts.as_deref(),
                    header_timeout,
                )
                .await;
                return None;
            };
            // `buf` now holds any body bytes that came with the head.
            Box::pin(crate::source::serve(stream, peer, head, buf, mount, ctx)).await;
            return None;
        }
        Ok(Route::Admin { endpoint }) if endpoint == "metadata" || endpoint == "metadata.xsl" => {
            let r = crate::admin::metadata(&head, peer, &ctx).await;
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::Admin { endpoint }) => {
            let request = crate::admin::Request {
                head: &head,
                endpoint: &endpoint,
                peer,
                listen: &listen,
                https,
                private,
            };
            let r = Box::pin(crate::admin::answer(request, &ctx)).await;
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::StatusPage) => {
            let r = crate::page::answer(&head, &ctx, peer.address());
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::StatusJson) => {
            let r = crate::status::json(&head, &listen, &ctx, https, peer.address());
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::MountMetadata {
            snapshot: false, ..
        }) => {
            let Some(mount) = admitted else {
                reply_with(
                    &mut stream,
                    gone(version, head_only),
                    hsts.as_deref(),
                    header_timeout,
                )
                .await;
                return None;
            };
            drop(buf);
            Box::pin(crate::sse::serve(stream, peer, head, mount, hsts, ctx)).await;
            return None;
        }
        Ok(Route::MountMetadata { snapshot: true, .. }) => {
            let Some(mount) = admitted else {
                reply_with(
                    &mut stream,
                    gone(version, head_only),
                    hsts.as_deref(),
                    header_timeout,
                )
                .await;
                return None;
            };
            let r = crate::snapshot::answer(&head, &mount);
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        // Without CORS headers: web pages may read a mount's JSON channels, not its audio.
        Ok(Route::MountOptions { allow }) => {
            let r = response::no_content(version, &[("Allow", allow)]);
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::Preflight { path }) => {
            let cfg = ctx.cfg();
            let mount = crate::cors::channel_mount(&path, &cfg).map(|m| &m.settings);
            let r = crate::cors::preflight(version, &head, mount);
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::Api { .. }) => {
            let r = Box::pin(crate::api::serve(
                &mut stream,
                peer,
                &head,
                buf,
                private,
                admitted,
                &ctx,
            ))
            .await;
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            if !matches!(head.method, Method::Get | Method::Head | Method::Options) {
                crate::wire::drain(&mut stream).await;
            }
            return None;
        }
        Ok(Route::AuthSession) => {
            let r = crate::auth_session::answer(&head, peer, private, &ctx);
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            crate::wire::drain(&mut stream).await;
            return None;
        }
        Ok(Route::Metrics) => {
            let body = crate::metrics::render(&ctx);
            let r = response::with_type(
                version,
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &[],
                &body,
            );
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::Health { ready }) => {
            let r = crate::health::answer(&head, ready, &ctx.readiness, ctx.access.is_unusable());
            reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
            return None;
        }
        Ok(Route::Listen { .. }) => {
            let Some(mount) = admitted else {
                reply_with(
                    &mut stream,
                    gone(version, head_only),
                    hsts.as_deref(),
                    header_timeout,
                )
                .await;
                return None;
            };
            // Not needed any more, and the client decided its size.
            drop(buf);
            return Some(Listener {
                stream,
                peer,
                head,
                mount,
                hsts,
                https,
                instead,
                ctx,
            });
        }
        Err(RouteError::NotFound) => {
            response::simple(version, 404, "Not Found", &[], "not found\n", head_only)
        }
        Err(RouteError::MethodNotAllowed { allow }) => response::simple(
            version,
            405,
            "Method Not Allowed",
            &[("Allow", allow)],
            "method not allowed\n",
            head_only,
        ),
    };
    reply_with(&mut stream, r, hsts.as_deref(), header_timeout).await;
    None
}

/// The answer to a proxy's client that doesn't get in.
fn refusal(version: Version, why: Refused, head_only: bool) -> Vec<u8> {
    if why == Refused::Denied {
        return response::simple(version, 403, "Forbidden", &[], "forbidden\n", head_only);
    }
    let text = "too many connections from this address; try again later\n";
    let wait = [("Retry-After", "10")];
    response::simple(version, 429, "Too Many Requests", &wait, text, head_only)
}

/// Writes a short response and closes, giving up after `limit` if the peer doesn't read.
/// The answer for a mount the config routes to but the mount table no longer (or not yet)
/// has: a reload is switching both at that moment.
fn gone(version: Version, head_only: bool) -> Vec<u8> {
    response::simple(version, 404, "Not Found", &[], "not found\n", head_only)
}

async fn reply<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8], limit: std::time::Duration) {
    let _ = timeout(limit, async {
        stream.write_all(bytes).await?;
        stream.shutdown().await
    })
    .await;
}

/// [`reply`], with `Strict-Transport-Security` if there is one to send.
async fn reply_with<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut response: Vec<u8>,
    hsts: Option<&str>,
    limit: std::time::Duration,
) {
    if let Some(value) = hsts {
        response = crate::transport::with_header(response, "Strict-Transport-Security", value);
    }
    reply(stream, &response, limit).await;
}
