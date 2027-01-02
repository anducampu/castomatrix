//! `/api/v1/...` (spec "Operations and observability"): who may ask, and which answer it is.
//!
//! The endpoints and what each needs are in [`cmx_api::Endpoint`]. Two ways lead here:
//! - [`serve`], over the network: with an access token as a `Bearer` token, and over HTTPS only
//!   ([`is_private`]). Titles are the exception ([`metadata`]).
//! - [`local`], through the control socket: whoever may use that may do everything.
//!
//! `Bearer` only: a browser would send a `Basic` login by itself, also for another web site.

use std::sync::Arc;

use bytes::BytesMut;
use cmx_api::{Endpoint, Need};
use cmx_audit::{Event, Record};
use cmx_auth::{Permission, Token};
use cmx_icy::auth::parse_basic;
use cmx_icy::request::{Method, RequestHead};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::access::Identity;
use crate::admission::Admitted;
use crate::conn::{Ctx, Peer};
use crate::metrics::AuthKind;
use crate::mounts::MountRuntime;
use crate::response;

mod audit;
mod listen_keys;
mod metadata;
pub(crate) mod people;
mod reload;
mod sessions;
mod show;
mod stats;
mod tokens;
mod webhooks;

/// Who asks.
#[derive(Debug, Clone)]
pub(crate) enum Who {
    /// Root or the server's user, through the control socket.
    Local,
    Token(Arc<Token>, Peer),
    /// The admin password, at Icecast's admin endpoints ([`crate::admin`]).
    Password(Peer),
}

impl Who {
    /// For the audit log: what they did, and from where.
    pub(crate) fn record(&self, event: Event, ctx: &Ctx) -> Record {
        let mut record = Record::new(event).by(match self {
            Self::Local => cmx_audit::Who::new(cmx_audit::Kind::Local),
            Self::Token(t, _) => crate::audit::who(t),
            Self::Password(_) => cmx_audit::Who::new(cmx_audit::Kind::Password),
        });
        if let Self::Token(_, peer) | Self::Password(peer) = self {
            record.address = ctx.audit.address(*peer);
        }
        record
    }

    pub(crate) fn may(&self, permission: Permission<'_>) -> bool {
        match self {
            Self::Local | Self::Password(_) => true,
            Self::Token(t, _) => t.allows(permission),
        }
    }

    /// The mounts that its token is for; `None`: all.
    fn only(&self) -> Option<Vec<String>> {
        let mounts = self.token().map(|t| t.mounts.clone());
        mounts.filter(|m| !m.is_empty())
    }

    /// Whether it may know of this mount, and how many listen: a token for some mounts may be one
    /// station's of several.
    pub(crate) fn sees(&self, mount: &str) -> bool {
        self.only().is_none_or(|own| own.iter().any(|m| m == mount))
    }

    fn token(&self) -> Option<Arc<Token>> {
        match self {
            Self::Local | Self::Password(_) => None,
            Self::Token(t, _) => Some(Arc::clone(t)),
        }
    }
}

/// For the log.
impl std::fmt::Display for Who {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Local => "local",
            Self::Token(t, _) => &t.id,
            Self::Password(_) => "admin password",
        })
    }
}

/// True if nobody on the way can read what this client sends: HTTPS, or the client is on this
/// machine and shows no sign of being a proxy, whose own client may be anywhere. `direct`: the
/// connection's peer, unless this listener's settings already say that it is a proxy.
///
/// A proxy here that isn't in `trusted_proxies`, adds no header and asks for `localhost` can't be
/// told from a client. A `[[listen]]` on a Unix socket is there for a proxy.
pub(crate) fn is_private(https: bool, direct: Option<Peer>, head: &RequestHead) -> bool {
    const PROXIED: [&str; 7] = [
        "forwarded",
        "via",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "cf-connecting-ip",
    ];
    let here = matches!(direct, Some(Peer::Tcp(a)) if a.ip().to_canonical().is_loopback());
    https
        || here
            && head.header_str("host").is_some_and(is_this_machine)
            && PROXIED.iter().all(|h| head.header(h).is_none())
}

/// Whether a `Host` header names this machine as only itself can: `localhost` or a loopback
/// address.
fn is_this_machine(host: &str) -> bool {
    let host = host.trim();
    if let Some(v6) = host.strip_prefix('[') {
        let ip = v6.split(']').next().unwrap_or("");
        return ip
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    let name = host.split(':').next().unwrap_or("");
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Answers a request that came over the network. `private`: see [`is_private`].
pub(crate) async fn serve<S>(
    stream: &mut S,
    peer: Peer,
    head: &RequestHead,
    body: BytesMut,
    private: bool,
    admitted: Option<Admitted>,
    ctx: &Arc<Ctx>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let answer = network(stream, peer, head, body, private, admitted, ctx).await;
    if head.method == Method::Head {
        return response::head_of(answer);
    }
    answer
}

async fn network<S>(
    stream: &mut S,
    peer: Peer,
    head: &RequestHead,
    body: BytesMut,
    private: bool,
    admitted: Option<Admitted>,
    ctx: &Arc<Ctx>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(endpoint) = Endpoint::find(&head.path) else {
        return error(head, 404, "Not Found", "not_found", "no such endpoint");
    };
    let need = match endpoint.need(head.method) {
        Some(need) => need,
        None if matches!(endpoint, Endpoint::History(_)) && head.method == Method::Options => {
            Need::Nothing
        }
        None => return wrong_method(head, &endpoint),
    };
    let who = match need {
        Need::Nothing => return public(head, &endpoint, admitted, ctx),
        Need::Titles => {
            return match endpoint.mount().and_then(|m| ctx.mounts.get(m)) {
                Some(m) => metadata::change_metadata(stream, peer, head, body, &m, ctx).await,
                None => unknown_mount(head),
            };
        }
        Need::View | Need::Operate | Need::ManageKeys | Need::Administer => {
            match login(head, peer, need, &endpoint, private, ctx) {
                Ok(token) => Who::Token(token, peer),
                Err(answer) => return answer,
            }
        }
    };
    let answer = answer(stream, head, body, &endpoint, &who, ctx).await;
    if let Who::Token(token, _) = &who
        && let Some(what) = used_for(&endpoint, head.method, &answer)
    {
        // An invented mount would be a line of its own.
        ctx.audit
            .used(peer, token, what, known_mount(&endpoint, ctx));
    }
    answer
}

/// What a request used its token for, if it changed nothing: a change has a line of its own.
fn used_for(endpoint: &Endpoint<'_>, method: Method, answer: &[u8]) -> Option<&'static str> {
    if matches!(method, Method::Get | Method::Head) {
        return Some(match endpoint {
            Endpoint::Listeners(_) => "listeners",
            Endpoint::Tokens => "tokens",
            Endpoint::ListenKeys | Endpoint::ListenKey(_) => "listen_keys",
            Endpoint::Audit => "audit",
            Endpoint::Sessions => "sessions",
            _ => "view",
        });
    }
    // `HTTP/1.1 200 OK`. A reload says itself what came of it.
    let done = answer.get(9) == Some(&b'2');
    (!done && *endpoint != Endpoint::Reload).then_some("failed_change")
}

/// On the control socket, a copy of the state file.
pub(crate) const BACKUP: &str = "/state";

/// Answers a request that came through the control socket.
pub(crate) async fn local<S>(
    stream: &mut S,
    head: &RequestHead,
    body: BytesMut,
    ctx: &Arc<Ctx>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Only here, so it is no part of the API: whoever has the copy has the hash of every token.
    if head.path == BACKUP && head.method == Method::Get {
        return tokens::backup(head, ctx).await;
    }
    let Some(endpoint) = Endpoint::find(&head.path) else {
        return error(head, 404, "Not Found", "not_found", "no such endpoint");
    };
    let answer = match endpoint.need(head.method) {
        Some(Need::Nothing) => {
            let mount = endpoint.mount().and_then(|m| ctx.mounts.get(m));
            public(head, &endpoint, mount.map(Admitted::local), ctx)
        }
        Some(_) => answer(stream, head, body, &endpoint, &Who::Local, ctx).await,
        None => wrong_method(head, &endpoint),
    };
    if head.method == Method::Head {
        return response::head_of(answer);
    }
    answer
}

/// The token of a request, if it is valid and allows `need`.
fn login(
    head: &RequestHead,
    peer: Peer,
    need: Need,
    endpoint: &Endpoint<'_>,
    private: bool,
    ctx: &Ctx,
) -> Result<Arc<Token>, Vec<u8>> {
    if ctx.cfg().api.require_tls && !private {
        let detail = "access tokens must not travel unencrypted: use https://, or see [api] require_tls. If a token was sent just now, revoke it";
        return Err(error(head, 403, "Forbidden", "https_required", detail));
    }
    if let Err(left) = ctx.lockout.check(peer) {
        tracing::debug!(%peer, "API refused: address locked out");
        return Err(crate::lockout::too_many(head.version, left));
    }
    let Some(candidate) = bearer(head) else {
        let detail = "send an access token: Authorization: Bearer cmxt_...";
        return Err(challenge(head, BEARER, detail));
    };
    let token = match crate::access::identify(ctx, candidate) {
        Identity::Known(token) => token,
        Identity::Unusable => return Err(crate::logins::busy(head.version)),
        Identity::Refused(why, token) => {
            let mount = known_mount(endpoint, ctx);
            let reason = crate::access::reason(why);
            ctx.audit.refused(peer, mount, reason, token.as_deref());
            ctx.lockout.failed(peer);
            ctx.metrics.auth_failed(AuthKind::Api);
            return Err(challenge(head, BEARER, "not a valid access token"));
        }
    };
    // A valid token is no guess, so what it may not do doesn't count towards the lockout.
    let permission = need.permission(endpoint.mount().unwrap_or_default());
    if permission.is_some_and(|p| token.role_allows(p)) {
        return Ok(token);
    }
    let mount = known_mount(endpoint, ctx);
    ctx.audit.refused(peer, mount, "not_allowed", Some(&token));
    tracing::info!(token = %token.id, role = %token.role, %peer, "API refused: the role does not allow it");
    let detail = format!(
        "this needs the role {}; the token has the role {}",
        need.role(),
        token.role
    );
    Err(error(head, 403, "Forbidden", "forbidden", &detail))
}

/// The endpoint's mount if there is one of that name: anything else is whatever the client sent.
fn known_mount<'a>(endpoint: &Endpoint<'a>, ctx: &Ctx) -> Option<&'a str> {
    endpoint.mount().filter(|m| ctx.mounts.get(m).is_some())
}

/// What nobody needs a token for. The history of a private mount is for those `admitted` to it.
fn public(
    head: &RequestHead,
    endpoint: &Endpoint<'_>,
    admitted: Option<Admitted>,
    ctx: &Ctx,
) -> Vec<u8> {
    match endpoint {
        Endpoint::Description => json(head, 200, "OK", cmx_api::OPENAPI),
        Endpoint::History(m) if head.method == Method::Options => match ctx.mounts.get(m) {
            Some(m) => metadata::history_preflight(head, &m),
            None => unknown_mount(head),
        },
        Endpoint::History(_) => match admitted {
            Some(m) => metadata::history_answer(head, &m),
            None => unknown_mount(head),
        },
        _ => error(head, 404, "Not Found", "not_found", "no such endpoint"),
    }
}

/// What a client gets that has the role for it. Whether its token is also good for the mount is
/// checked here.
async fn answer<S>(
    stream: &mut S,
    head: &RequestHead,
    body: BytesMut,
    endpoint: &Endpoint<'_>,
    who: &Who,
    ctx: &Arc<Ctx>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mount = match endpoint.mount() {
        None => None,
        Some(path) => {
            let permission = endpoint.need(head.method).and_then(|n| n.permission(path));
            let allowed = permission.is_some_and(|p| who.may(p)) && who.sees(path);
            // Not told apart: a token doesn't learn what else there is.
            match ctx.mounts.get(path).filter(|_| allowed) {
                Some(m) => Some(m),
                None => return unknown_mount(head),
            }
        }
    };
    match (endpoint, head.method, mount) {
        (Endpoint::Server, ..) => ok(head, &show::server(&ctx.cfg(), ctx)),
        (Endpoint::Mounts, ..) => json(head, 200, "OK", &show::mounts(who, ctx)),
        (Endpoint::Mount(_), _, Some(m)) => json(head, 200, "OK", &show::mount(&m, ctx)),
        (Endpoint::Source(_), Method::Get | Method::Head, Some(m)) => show::source(head, &m),
        (Endpoint::Source(_), _, Some(m)) => people::end_source(head, &m, who, ctx),
        (Endpoint::Listeners(_), Method::Patch, Some(m)) => {
            match read_json(stream, head, body, ctx).await {
                Ok(change) => people::change_mount(head, &m, change, who, ctx).await,
                Err(answer) => answer,
            }
        }
        (Endpoint::Listeners(_), _, Some(m)) => people::list(head, &m, who, ctx).await,
        (Endpoint::Listener(id), ..) => people::disconnect(head, id, who, ctx),
        (Endpoint::Metadata(_), _, Some(m)) => {
            metadata::apply_metadata(stream, head, body, &m, who.token().as_deref(), ctx).await
        }
        (Endpoint::Audit, ..) => audit::list(head, ctx).await,
        (Endpoint::Certificates, ..) => ok(head, &show::certificates(ctx)),
        (Endpoint::Tokens, Method::Post, _) => tokens::create(stream, head, body, who, ctx).await,
        (Endpoint::Tokens, ..) => tokens::list(head, ctx),
        (Endpoint::Token(id), Method::Patch, _) => {
            tokens::change(stream, head, body, id, who, ctx).await
        }
        (Endpoint::Token(id), ..) => tokens::revoke(head, id, who, ctx).await,
        (Endpoint::ListenKeys, Method::Post, _) => {
            listen_keys::create(stream, head, body, who, ctx).await
        }
        (Endpoint::ListenKeys, ..) => listen_keys::list(head, who, ctx).await,
        (Endpoint::ListenKey(id), Method::Get | Method::Head, _) => {
            listen_keys::show(head, id, who, ctx)
        }
        (Endpoint::ListenKey(id), Method::Patch, _) => {
            listen_keys::change(stream, head, body, id, who, ctx).await
        }
        (Endpoint::ListenKey(id), ..) => listen_keys::revoke(head, id, who, ctx).await,
        (Endpoint::Sessions, ..) => sessions::list(head, who, ctx).await,
        (Endpoint::Hours, ..) => stats::hours(head, who, ctx).await,
        (Endpoint::Songs, ..) => stats::songs(head, who, ctx).await,
        (Endpoint::Revoke, ..) => sessions::revoke(stream, head, body, who, ctx).await,
        (Endpoint::WebhookTest(name), ..) => webhooks::test(head, name, ctx).await,
        (Endpoint::Reload, ..) => reload::reload(stream, head, body, who, ctx).await,
        // Answered before this, or the endpoint has a mount and `mount` is there.
        _ => error(head, 404, "Not Found", "not_found", "no such endpoint"),
    }
}

const BEARER: &str = "Bearer realm=\"Castomatrix\"";
const JSON: &str = "application/json; charset=utf-8";

/// The mount whose history `path` is.
pub(crate) fn history_mount(path: &str, ctx: &Ctx) -> Option<Arc<MountRuntime>> {
    match Endpoint::find(path)? {
        Endpoint::History(m) => ctx.mounts.get(m),
        _ => None,
    }
}

fn unknown_mount(head: &RequestHead) -> Vec<u8> {
    error(head, 404, "Not Found", "unknown_mount", "no such mount")
}

fn wrong_method(head: &RequestHead, endpoint: &Endpoint<'_>) -> Vec<u8> {
    let mut allow = endpoint.allow();
    if matches!(endpoint, Endpoint::History(_)) {
        allow += ", OPTIONS";
    }
    response::with_type(
        head.version,
        405,
        "Method Not Allowed",
        JSON,
        &[("Allow", &allow)],
        &error_body("method_not_allowed", &format!("use {allow}")),
    )
}

pub(crate) fn json(head: &RequestHead, status: u16, reason: &str, body: &str) -> Vec<u8> {
    response::with_type(head.version, status, reason, JSON, &[], body)
}

/// `{"error": "<code>", "detail": "<text>"}` (spec "Sending metadata": honest answers).
#[derive(Serialize)]
struct ApiError<'a> {
    error: &'a str,
    detail: &'a str,
}

fn error_body(code: &str, detail: &str) -> String {
    serde_json::to_string(&ApiError {
        error: code,
        detail,
    })
    .unwrap_or_default()
}

pub(crate) fn error(
    head: &RequestHead,
    status: u16,
    reason: &str,
    code: &str,
    detail: &str,
) -> Vec<u8> {
    json(head, status, reason, &error_body(code, detail))
}

/// `200` with `body` as JSON.
fn ok(head: &RequestHead, body: &impl Serialize) -> Vec<u8> {
    done(head, 200, "OK", body)
}

fn done(head: &RequestHead, status: u16, reason: &str, body: &impl Serialize) -> Vec<u8> {
    match serde_json::to_string(body) {
        Ok(body) => json(head, status, reason, &body),
        Err(_) => error(head, 500, "Internal Server Error", "failed", "failed"),
    }
}

/// Largest accepted body (spec "Sending metadata": 16 KiB).
const MAX_BODY: usize = 16 * 1024;

/// Reads the body. `None`: the request has none. The error is the answer.
async fn read_body<S>(
    stream: &mut S,
    head: &RequestHead,
    mut buf: BytesMut,
    ctx: &Ctx,
) -> Result<Option<BytesMut>, Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if head.header("transfer-encoding").is_some() {
        return Err(error(
            head,
            411,
            "Length Required",
            "length_required",
            "send Content-Length, not chunked",
        ));
    }
    let Some(len) = head.header_str("content-length") else {
        return Ok(None);
    };
    let Ok(len) = len.parse::<usize>() else {
        return Err(error(
            head,
            411,
            "Length Required",
            "length_required",
            "send Content-Length",
        ));
    };
    if len > MAX_BODY {
        return Err(error(
            head,
            413,
            "Content Too Large",
            "too_large",
            "the body is limited to 16 KiB",
        ));
    }
    if head
        .header_str("expect")
        .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"))
    {
        let cont = format!("{} 100 Continue\r\n\r\n", head.version.as_str());
        if stream.write_all(cont.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return Err(Vec::new());
        }
    }
    let limit = ctx.cfg().limits.header_timeout.as_std();
    let read = timeout(limit, async {
        while buf.len() < len {
            if stream.read_buf(&mut buf).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    if !matches!(read, Ok(Ok(()))) {
        return Err(error(
            head,
            400,
            "Bad Request",
            "incomplete_body",
            "the body ended early or took too long",
        ));
    }
    buf.truncate(len);
    Ok(Some(buf))
}

/// Reads the body as JSON; an empty one is `None`.
async fn read_json<S, T>(
    stream: &mut S,
    head: &RequestHead,
    buf: BytesMut,
    ctx: &Ctx,
) -> Result<Option<T>, Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: DeserializeOwned,
{
    let body = read_body(stream, head, buf, ctx).await?;
    let Some(body) = body.filter(|b| !b.is_empty()) else {
        return Ok(None);
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| error(head, 400, "Bad Request", "invalid_json", &e.to_string()))
}

/// `Authorization: Bearer <token>`. Never logged.
pub(crate) fn bearer(head: &RequestHead) -> Option<&[u8]> {
    let value = head.header("authorization")?.trim_ascii();
    let space = value.iter().position(|&b| b == b' ')?;
    let (scheme, token) = value.split_at(space);
    let token = token.trim_ascii();
    (scheme.eq_ignore_ascii_case(b"bearer") && !token.is_empty()).then_some(token)
}

/// The password for a mount's titles: a `Bearer` token or Basic (any user name). Never logged.
fn credential(head: &RequestHead) -> Option<Vec<u8>> {
    if let Some(basic) = head.header("authorization").and_then(parse_basic) {
        return Some(basic.password);
    }
    bearer(head).map(<[u8]>::to_vec)
}

/// For the endpoints that also take a password.
fn unauthorized(head: &RequestHead, detail: &str) -> Vec<u8> {
    let schemes = "Bearer realm=\"Castomatrix\", Basic realm=\"Castomatrix\"";
    challenge(head, schemes, detail)
}

fn challenge(head: &RequestHead, schemes: &str, detail: &str) -> Vec<u8> {
    response::with_type(
        head.version,
        401,
        "Unauthorized",
        JSON,
        &[("WWW-Authenticate", schemes)],
        &error_body("unauthorized", detail),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn check_config_knows_the_endpoints() {
        assert_eq!(cmx_core::config::ENDPOINT_NAMES, cmx_api::NO_MOUNT_SUFFIX);
    }
}
