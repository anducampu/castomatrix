//! Who may listen to a private mount (spec "Listener authentication and premium streams"): for the
//! stream, the metadata channels and the history alike.
//!
//! Everything that a listener can get from a mount is made from an [`Admitted`], and only this module
//! makes one. So an output added later can't forget to ask.
//!
//! - One refusal, whatever the reason: no login, an unknown user, a wrong password, another mount's
//!   user. Also while the mount is off air, and before a relay that runs on demand is started.
//! - An unknown user costs a hash too, so the time doesn't tell who exists.
//! - Wrong logins count towards a lockout of the listeners' own, and wait in a queue of their own: a
//!   radio that keeps trying an old password must not lock out, or hold up, the encoder next to it.
//! - It uses only what this server has in memory, so an edge can decide the same way.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use cmx_auth::Permission;
use cmx_auth::listener::{Grant, Refused};
use cmx_core::config::{AuthMethod, MountConfig};
use cmx_icy::auth::{BasicCredentials, parse_basic};
use cmx_icy::request::{Method, RequestHead, Version};

use crate::access::Identity;
use crate::callback::{Channel, Consent, Credential, Outcome, Question};
use crate::conn::{Ctx, Peer};
use crate::cors::Cors;
use crate::keyed::Keyed;
use crate::logins::{Login, Secret};
use crate::metrics::AuthKind;
use crate::mounts::MountRuntime;
use crate::preview::Preview;
use crate::response;
use crate::streams::{Counted, Who};

/// Who a listener of a private mount is.
#[derive(Debug)]
pub(crate) enum User {
    Named(Named),
    /// Whoever a platform gave a token to.
    Token(Grant),
    /// A device with a listen key.
    Key(Keyed),
    /// Whoever the station's backend let in.
    Asked(Consent),
    /// Nobody knows who: for a minute or so.
    Preview(Preview),
}

impl User {
    pub(crate) fn preview(&self) -> Option<&Preview> {
        match self {
            Self::Preview(p) => Some(p),
            _ => None,
        }
    }

    /// The name of a user with a password, or what the platform calls them (`sub`).
    pub(crate) fn name(&self) -> Option<&str> {
        match self {
            Self::Named(u) => Some(&u.name),
            Self::Token(t) => t.subject(),
            Self::Key(k) => k.key().sub.as_deref(),
            Self::Asked(c) => c.sub(),
            Self::Preview(_) => None,
        }
    }

    /// The ID of the listen key they came with.
    pub(crate) fn listen_key(&self) -> Option<&str> {
        match self {
            Self::Named(_) | Self::Token(_) | Self::Asked(_) | Self::Preview(_) => None,
            Self::Key(k) => Some(&k.key().id),
        }
    }

    /// The longest that a connection of theirs to a mount with this `config` may last from now on. For a
    /// listen key it isn't known yet ([`crate::keyed::end_expired`]).
    pub(crate) fn time_left(&self, config: &MountConfig) -> Option<Duration> {
        match self {
            Self::Token(t) => {
                let left = || t.time_left(cmx_auth::unix_now());
                let left = config.enforce_expiry.then(left);
                t.session_ttl().into_iter().chain(left).min()
            }
            Self::Asked(c) => c.session_ttl(),
            // That of a preview runs from its first connection: `crate::preview`.
            Self::Named(_) | Self::Key(_) | Self::Preview(_) => None,
        }
    }

    /// What their streams are counted by on a mount with this `config`. `None`: nobody knows who they are,
    /// or a backend for Icecast counts them.
    pub(crate) fn counted<'a>(&'a self, config: &'a MountConfig) -> Option<Counted<'a>> {
        let sub = self.name().map(Who::Sub);
        let (who, own, key) = match self {
            Self::Named(u) => (Some(Who::Login(&u.name)), None, None),
            Self::Token(t) => (sub, t.max_streams(), None),
            Self::Key(k) => (sub, None, Some((k.key().id.as_str(), k.key().max_streams))),
            Self::Preview(_) => return None,
            Self::Asked(c) if c.counts_itself() => return None,
            Self::Asked(c) => (sub, c.max_streams(), None),
        };
        (who.is_some() || key.is_some()).then(|| Counted {
            group: config.user_group(),
            who,
            most: own.or(config.max_streams),
            key,
            on_limit: config.on_limit,
        })
    }

    /// The number that a backend for Icecast knows them by.
    pub(crate) fn client(&self) -> Option<u32> {
        match self {
            Self::Asked(c) => c.client(),
            _ => None,
        }
    }

    /// The session ID that the backend was told.
    pub(crate) fn session(&self) -> Option<&str> {
        match self {
            Self::Asked(c) => c.session(),
            _ => None,
        }
    }
}

/// A user with a password.
#[derive(Debug)]
pub(crate) struct Named {
    name: Box<str>,
    secret: Arc<Secret>,
}

impl Named {
    fn is_same(&self, other: &Self) -> bool {
        self.name == other.name && self.secret.is_same(&other.secret)
    }
}

/// The users of a mount who have a password, by name. Those whose secret is not set can't log in, and are left out.
#[derive(Debug, Default)]
pub(crate) struct Users(HashMap<Box<str>, Arc<User>>);

fn named(user: &Arc<User>) -> Option<&Named> {
    match &**user {
        User::Named(u) => Some(u),
        User::Token(_) | User::Key(_) | User::Asked(_) | User::Preview(_) => None,
    }
}

impl Users {
    /// A user of `old` who is still the same stays, and with them what is known about their
    /// password.
    pub(crate) fn load(
        m: &MountConfig,
        env: &dyn Fn(&str) -> Option<String>,
        old: Option<&Self>,
    ) -> Self {
        let user = |(name, var): (&str, &str)| {
            let new = Named {
                name: name.into(),
                secret: Arc::new(Secret::load(Some(var), env)?),
            };
            let old = old
                .and_then(|o| o.0.get(name))
                .filter(|o| named(o).is_some_and(|o| o.is_same(&new)))
                .cloned();
            Some((
                name.into(),
                old.unwrap_or_else(|| Arc::new(User::Named(new))),
            ))
        };
        Self(m.users().filter_map(user).collect())
    }

    pub(crate) fn get(&self, name: &str) -> Option<Arc<User>> {
        self.0.get(name).cloned()
    }

    /// Clients that are here as this user: each of them, and nothing else, keeps the user it logged in
    /// as.
    pub(crate) fn clients(&self, name: &str) -> usize {
        self.0.get(name).map_or(0, |u| Arc::strong_count(u) - 1)
    }

    /// The same user here, if there is one with the same secret.
    pub(crate) fn same(&self, user: &Named) -> Option<Arc<User>> {
        let here = self.0.get(&user.name)?;
        named(here)?.is_same(user).then(|| Arc::clone(here))
    }
}

/// A mount, for a client that may have what it sends.
#[derive(Debug, Clone)]
pub(crate) struct Admitted {
    mount: Arc<MountRuntime>,
    user: Option<Arc<User>>,
}

impl Admitted {
    /// For a client on the control socket: root or the server's own user.
    pub(crate) fn local(mount: Arc<MountRuntime>) -> Self {
        Self { mount, user: None }
    }

    /// For one with a listen key, which [`crate::keyed`] has checked.
    pub(crate) fn by_key(mount: Arc<MountRuntime>, user: User) -> Self {
        let user = Some(Arc::new(user));
        Self { mount, user }
    }

    /// A mount that everybody may hear. If a reload makes it private meanwhile, [`MountRuntime::admits`]
    /// finds nobody here who may.
    pub(crate) fn public(mount: Arc<MountRuntime>) -> Self {
        Self { mount, user: None }
    }

    #[cfg(test)]
    pub(crate) fn for_test(mount: Arc<MountRuntime>) -> Self {
        Self { mount, user: None }
    }

    pub(crate) fn user(&self) -> Option<&Arc<User>> {
        self.user.as_ref()
    }

    pub(crate) fn into_parts(self) -> (Arc<MountRuntime>, Option<Arc<User>>) {
        (self.mount, self.user)
    }
}

impl Deref for Admitted {
    type Target = Arc<MountRuntime>;
    fn deref(&self) -> &Self::Target {
        &self.mount
    }
}

/// Why a client doesn't get in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Denied {
    Login,
    /// Too many logins are waiting.
    Busy,
    LockedOut(Duration),
    /// A login came over plain HTTP. It was not looked at.
    Readable,
}

/// What a request shows to get in. One thing only: if that is refused, nothing else is tried.
enum Shown<'a> {
    /// A listener token.
    Token(Cow<'a, [u8]>),
    /// One that the browser keeps.
    Cookie(&'a [u8]),
    /// A listen key.
    Key(Cow<'a, [u8]>),
    /// An access token, for the API.
    Api(&'a [u8]),
    Login(BasicCredentials),
    /// Whatever there is, for the station's backend.
    Ask(Question),
}

/// What of a request counts on this mount. Other ways to log in than the mount's are passed over: a
/// browser sends the login for one mount to all of them.
///
/// `safe`: nobody on the way can read the request. Else only a listen key counts, and what goes to a
/// backend for Icecast.
fn shown<'a>(
    head: &'a RequestHead,
    config: &MountConfig,
    channel: Channel,
    safe: bool,
) -> Option<Shown<'a>> {
    let api_tokens = channel == Channel::History;
    let token = safe && config.takes(AuthMethod::Token);
    let key = config.takes(AuthMethod::Key);
    let ask = config.takes(AuthMethod::Callback) && (safe || config.asks_over_http());
    let is_key = |sent: &[u8]| sent.starts_with(cmx_auth::listen_key::PREFIX.as_bytes());
    // Where there is a backend too, it gets what can't be one of ours.
    let is_token = |sent: &[u8]| !ask || sent.iter().filter(|b| **b == b'.').count() == 2;
    // In the address first: it was made for this request.
    if config.takes(AuthMethod::Token)
        && let Some(sent) = in_query(head, "token")
        && is_token(&sent)
    {
        if !safe {
            return None;
        }
        return Some(Shown::Token(Cow::Owned(sent)));
    }
    if key
        && let Some(sent) = in_query(head, "key")
        && (!ask || is_key(&sent))
    {
        return Some(Shown::Key(Cow::Owned(sent)));
    }
    if let Some(bearer) = crate::api::bearer(head) {
        if is_key(bearer) {
            return key.then_some(Shown::Key(Cow::Borrowed(bearer)));
        }
        if !safe {
            return None;
        }
        if ask && !(token && is_token(bearer)) && !is_ours(bearer) {
            return question(head, channel, safe).map(Shown::Ask);
        }
        return if token && !bearer.starts_with(cmx_auth::PREFIX.as_bytes()) {
            Some(Shown::Token(Cow::Borrowed(bearer)))
        } else {
            api_tokens.then_some(Shown::Api(bearer))
        };
    }
    let sent = head.header("authorization").and_then(parse_basic);
    if let Some(sent) = sent {
        // For players and relays with no other field for it. Any user name will do.
        if key && is_key(&sent.password) {
            return Some(Shown::Key(Cow::Owned(sent.password)));
        }
        if safe && config.takes(AuthMethod::Basic) {
            return Some(Shown::Login(sent));
        }
    }
    let cookie = crate::auth_session::token(head).filter(|_| token);
    let question = ask.then(|| question(head, channel, safe)).flatten();
    match (question, cookie) {
        // The browser sends the cookie by itself; the rest was made for this request.
        (Some(q), Some(cookie)) if q.credential.is_none() && q.query.is_none() => {
            Some(Shown::Cookie(cookie))
        }
        (Some(q), _) => Some(Shown::Ask(q)),
        (None, cookie) => cookie.map(Shown::Cookie),
    }
}

/// A token or key that this server made.
fn is_ours(sent: &[u8]) -> bool {
    [cmx_auth::PREFIX, cmx_auth::listen_key::PREFIX]
        .iter()
        .any(|p| sent.starts_with(p.as_bytes()))
}

/// What the backend is asked. `None`: the request has one of our own tokens or keys, which are nobody
/// else's business.
fn question(head: &RequestHead, channel: Channel, safe: bool) -> Option<Question> {
    // Old players send Latin-1.
    let text = |bytes: &[u8]| match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => bytes.iter().map(|b| char::from(*b)).collect(),
    };
    let basic = head.header("authorization").and_then(parse_basic);
    let credential = match (crate::api::bearer(head), basic) {
        (Some(token), _) if is_ours(token) => return None,
        (_, Some(sent)) if is_ours(&sent.password) => return None,
        (Some(token), _) => Some(Credential::Bearer(text(token))),
        (None, Some(sent)) => Some(Credential::Basic {
            user: text(&sent.user),
            password: text(&sent.password),
        }),
        (None, None) => None,
    };
    let query = head.query.as_deref().unwrap_or_default();
    let pairs = cmx_icy::query::parse(query);
    if pairs.iter().any(|(_, v)| is_ours(v)) {
        return None;
    }
    let session = cmx_icy::query::get(&pairs, "session")
        .and_then(|v| std::str::from_utf8(v).ok())
        .filter(|id| crate::sessions::valid_id(id))
        .map_or_else(crate::sessions::new_id, str::to_owned);
    let authority = head.header_str("host");
    let authority = authority.filter(|h| crate::status::valid_authority(h));
    let host = authority.map_or("localhost", crate::transport::host_of);
    let port = authority.and_then(|a| a.strip_prefix(host)?.strip_prefix(':')?.parse().ok());
    let port = port.unwrap_or(if safe { 443 } else { 80 });
    let others = query
        .split('&')
        .filter(|p| !p.is_empty() && *p != "session" && !p.starts_with("session="));
    let others = others.collect::<Vec<_>>().join("&");
    Some(Question {
        channel,
        credential,
        query: Some(others).filter(|q| !q.is_empty()),
        user_agent: head.header("user-agent").map(text),
        session: (channel == Channel::Audio).then(|| session.into()),
        host: host.to_owned(),
        port,
    })
}

/// A parameter of the address, unless it is empty.
fn in_query(head: &RequestHead, name: &str) -> Option<Vec<u8>> {
    let pairs = cmx_icy::query::parse(head.query.as_deref()?);
    let found = pairs.into_iter().find(|(k, _)| k == name)?;
    Some(found.1).filter(|v| !v.is_empty())
}

/// Whether a request has nothing that somebody meant as a login. A cookie is none: the browser sends it by
/// itself, and a bad one counts as no login ([`by_token`]).
fn has_login(head: &RequestHead, config: &MountConfig) -> bool {
    let query = cmx_icy::query::parse(head.query.as_deref().unwrap_or_default());
    // For a backend anything can be one.
    let login = |name: &str| {
        name == "token" || name == "key" || config.takes(AuthMethod::Callback) && name != "session"
    };
    head.header("authorization").is_some() || query.iter().any(|(k, v)| login(k) && !v.is_empty())
}

/// Decides about a request for `mount`: [`log_in`], and if nobody tried to, perhaps a preview of the sound.
pub(crate) async fn admit(
    ctx: &Ctx,
    mount: Arc<MountRuntime>,
    head: &RequestHead,
    peer: Peer,
    channel: Channel,
    safe: bool,
) -> Result<Admitted, Denied> {
    let asked_for = Arc::clone(&mount);
    let denied = match log_in(ctx, mount, head, peer, channel, safe).await {
        Err(Denied::Login) if channel == Channel::Audio => Denied::Login,
        other => return other,
    };
    if has_login(head, &asked_for.config()) {
        return Err(denied);
    }
    let player = head.header("user-agent");
    let preview = Preview::of(ctx, &asked_for, peer, player).ok_or(denied)?;
    tracing::debug!(mount = %asked_for.path, %peer, "listener without a login hears a preview");
    Ok(Admitted {
        mount: asked_for,
        user: Some(Arc::new(User::Preview(preview))),
    })
}

/// Who a request for `mount` comes from. For the history, which is part of the API, an access token that may
/// look at the mounts will do as well. `safe`: it came over HTTPS, or from this machine.
async fn log_in(
    ctx: &Ctx,
    mount: Arc<MountRuntime>,
    head: &RequestHead,
    peer: Peer,
    channel: Channel,
    safe: bool,
) -> Result<Admitted, Denied> {
    let config = mount.config();
    if !config.is_private() {
        return Ok(Admitted { mount, user: None });
    }
    // `crate::transport` has refused it, unless a reload came in between.
    if !safe && config.require_tls {
        return Err(Denied::Readable);
    }
    // Every browser starts without a login: that is no guess.
    let Some(shown) = shown(head, &config, channel, safe) else {
        let other = head.header("authorization").is_some() || in_query(head, "token").is_some();
        return Err(if other && !safe {
            Denied::Readable
        } else {
            Denied::Login
        });
    };
    ctx.listener_lockout
        .check(peer)
        .map_err(Denied::LockedOut)?;
    let sent = match shown {
        Shown::Login(sent) => sent,
        Shown::Token(token) => return by_token(ctx, mount, &token, peer, false),
        Shown::Cookie(token) => return by_token(ctx, mount, token, peer, true),
        Shown::Key(key) => return crate::keyed::admit(ctx, mount, &key, peer, !safe),
        Shown::Api(token) => return by_api_token(ctx, mount, token, peer),
        Shown::Ask(question) => return by_asking(ctx, mount, question, peer, !safe).await,
    };
    let user = std::str::from_utf8(&sent.user)
        .ok()
        .and_then(|name| mount.user(name));
    let secret = user.as_ref().and_then(named).map(|u| &u.secret);
    let login = ctx
        .listener_logins
        .check_listener(&ctx.listener_lockout, peer, secret, &sent.password)
        .await;
    match login {
        // Who, if not somebody here: nobody else has a secret to match.
        Login::Ok if user.is_some() => {
            if let Some(name) = user.as_ref().and_then(|u| u.name()) {
                tracing::debug!(mount = %mount.path, user = %name, %peer, "listener logged in");
            }
            Ok(Admitted { mount, user })
        }
        Login::Ok | Login::Wrong => {
            // Without the name that was sent: people type passwords there.
            tracing::debug!(mount = %mount.path, %peer, "listener refused: wrong login");
            ctx.audit
                .refused(peer, Some(&mount.path), "wrong_password", None);
            ctx.metrics.auth_failed(AuthKind::Listener);
            Err(Denied::Login)
        }
        Login::LockedOut(left) => Err(Denied::LockedOut(left)),
        Login::Busy => Err(Denied::Busy),
    }
}

/// With a listener token. Quick enough to do here: some 50 µs. `cookie`: the browser sent it by
/// itself, so a bad one is the same as none.
fn by_token(
    ctx: &Ctx,
    mount: Arc<MountRuntime>,
    token: &[u8],
    peer: Peer,
    cookie: bool,
) -> Result<Admitted, Denied> {
    match mount.grant(token, peer.address(), cmx_auth::unix_now()) {
        // It would get around the limit.
        Ok(grant) if grant.subject().is_none() && mount.config().max_streams.is_some() => {
            let why = Refused::Claim("sub");
            Err(refused_token(ctx, Some(&mount.path), peer, why))
        }
        Ok(grant) => {
            tracing::debug!(
                mount = %mount.path, key = grant.key().id(), user = grant.subject(), jti = grant.id(),
                %peer, "listener came with a token"
            );
            let user = Some(Arc::new(User::Token(grant)));
            Ok(Admitted { mount, user })
        }
        Err(why) if cookie => {
            tracing::debug!(mount = %mount.path, %peer, reason = %why, "listener's cookie is not good");
            Err(Denied::Login)
        }
        Err(why) => Err(refused_token(ctx, Some(&mount.path), peer, why)),
    }
}

/// Asks the station's backend. `plain`: the login came over plain HTTP.
async fn by_asking(
    ctx: &Ctx,
    mount: Arc<MountRuntime>,
    question: Question,
    peer: Peer,
    plain: bool,
) -> Result<Admitted, Denied> {
    // A reload is going on.
    let backend = ctx.callbacks.of(&mount.path).ok_or(Denied::Busy)?;
    let ((allowed, mark), answered) = match backend.decide(ctx, &question, peer).await {
        Outcome::Allowed(allowed, mark) => ((allowed, mark), true),
        Outcome::Down if backend.fails_open() => (Default::default(), false),
        Outcome::Down | Outcome::Unclear | Outcome::Busy => return Err(Denied::Busy),
        Outcome::LockedOut(left) => return Err(Denied::LockedOut(left)),
        Outcome::Refused => {
            tracing::debug!(mount = %mount.path, %peer, "listener refused by the callback");
            ctx.audit
                .refused(peer, Some(&mount.path), "refused_by_callback", None);
            ctx.metrics.auth_failed(AuthKind::Listener);
            return Err(Denied::Login);
        }
    };
    let (config, keys) = (mount.config(), ctx.mounts.keys());
    // Who is let in without an answer has no name either, and is let in all the same.
    if answered && let Some(why) = allowed.problem(&config, keys.tiers()) {
        backend.unusable(&why, peer);
        return Err(Denied::Busy);
    }
    let tier = allowed.join_tier(keys.tiers());
    let consent = backend.consent(
        (allowed, mark),
        question,
        &mount.path,
        mount.asked(),
        plain,
        tier,
    );
    if !consent.may_hear(&mount.path, &config, &keys) {
        if consent.in_other_tier(&mount.path, keys.tiers()) {
            // They are who they say, so it is no guess.
            tracing::debug!(mount = %mount.path, user = consent.sub(), %peer, "listener refused: their tier doesn't have this mount");
            ctx.audit
                .refused(peer, Some(&mount.path), "refused_by_callback", None);
            ctx.metrics.auth_failed(AuthKind::Listener);
            return Err(Denied::Login);
        }
        // The settings have changed meanwhile, or the user's streams were ended.
        return Err(Denied::Busy);
    }
    tracing::debug!(mount = %mount.path, user = consent.sub(), %peer, "listener let in by the callback");
    let user = Some(Arc::new(User::Asked(consent)));
    Ok(Admitted { mount, user })
}

/// Counts a token that was refused.
pub(crate) fn refused_token(ctx: &Ctx, mount: Option<&str>, peer: Peer, why: Refused) -> Denied {
    tracing::debug!(mount, %peer, reason = %why, "listener refused: token");
    ctx.audit.refused(peer, mount, why.reason(), None);
    // An old link is no guess. One player that tries it again and again must not lock out
    // everybody behind its address.
    if why.is_guess() {
        ctx.listener_lockout.failed(peer);
    }
    ctx.metrics.auth_failed(AuthKind::Listener);
    Denied::Login
}

/// With an access token: for the history, which is part of the API.
fn by_api_token(
    ctx: &Ctx,
    mount: Arc<MountRuntime>,
    token: &[u8],
    peer: Peer,
) -> Result<Admitted, Denied> {
    match crate::access::identify(ctx, token) {
        Identity::Known(t) if t.role_allows(Permission::View) => Ok(Admitted { mount, user: None }),
        // Valid, so no guess.
        Identity::Known(_) => Err(Denied::Login),
        Identity::Unusable => Err(Denied::Busy),
        Identity::Refused(why, token) => {
            let reason = crate::access::reason(why);
            ctx.audit
                .refused(peer, Some(&mount.path), reason, token.as_deref());
            ctx.listener_lockout.failed(peer);
            ctx.metrics.auth_failed(AuthKind::Listener);
            Err(Denied::Login)
        }
    }
}

const BASIC: &str = "Basic realm=\"Castomatrix\", charset=\"UTF-8\"";
const BEARER: &str = "Bearer realm=\"Castomatrix\"";

impl Denied {
    /// The answer where only tokens are taken.
    pub(crate) fn by_token_only(self, version: Version) -> Vec<u8> {
        self.with_ways(version, &[("WWW-Authenticate", BEARER)])
    }

    fn with_ways(self, version: Version, ways: &[(&str, &str)]) -> Vec<u8> {
        match self {
            Self::Busy => crate::logins::busy(version),
            Self::LockedOut(left) => crate::lockout::too_many(version, left),
            Self::Readable => {
                let text = "over plain HTTP only with a listen key: use https://\n";
                response::simple(version, 403, "Forbidden", &[], text, false)
            }
            Self::Login => {
                let text = "a login is needed\n";
                response::simple(version, 401, "Unauthorized", ways, text, false)
            }
        }
    }

    /// The answer. `cors`: it is for a JSON channel, and pages of the mount's `cors_origins` may
    /// see it. `safe`: as for [`admit`].
    pub(crate) fn answer(
        self,
        head: &RequestHead,
        config: &MountConfig,
        cors: bool,
        safe: bool,
    ) -> Vec<u8> {
        let key = config.takes(AuthMethod::Key);
        let browser = crate::transport::is_browser(head);
        // A web page with a ticket in the address needs another ticket, not a question for a password.
        let asked = config.takes(AuthMethod::Callback) && (safe || config.asks_over_http());
        let asks = asked && !(browser && head.query.is_some());
        // `Basic` makes a browser ask for a name and a password, so only where there are some, and
        // not where anybody could read them. Other players wait for it before they send a login
        // from the address, which can be a listen key.
        let basic = safe && config.takes(AuthMethod::Basic) || key && !browser || asks;
        let bearer = safe && config.takes(AuthMethod::Token) || key;
        let ways = [(basic, BASIC), (bearer, BEARER)]
            .into_iter()
            .filter(|(takes, _)| *takes)
            .map(|(_, text)| ("WWW-Authenticate", text));
        let mut answer = self.with_ways(head.version, &ways.collect::<Vec<_>>());
        if cors {
            answer = Cors::of(head, &config.settings).add_to(answer);
        }
        if head.method == Method::Head {
            response::head_of(answer)
        } else {
            answer
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmx_core::config::Config;

    fn users(text: &str, env: &[(&str, &str)], old: Option<&Users>) -> Users {
        let config = Config::parse(&format!(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/a\"\naccess = \"private\"\nauth = [\"basic\"]\n[mount.basic.users]\n{text}"
        ))
        .unwrap();
        let env = |var: &str| {
            let found = env.iter().find(|(n, _)| *n == var);
            found.map(|(_, v)| (*v).to_owned())
        };
        Users::load(&config.mounts[0], &env, old)
    }

    #[test]
    fn a_user_stays_the_same_until_the_secret_changes() {
        let same = |users: &Users, user| users.same(named(user).unwrap());
        let text = "ana = \"A\"\nbo = \"B\"\nunset = \"U\"";
        let hash = cmx_core::password::hash("anas-password").unwrap();
        let first = users(text, &[("A", &hash), ("B", "bos-password")], None);
        assert_eq!(first.0.len(), 2, "without a secret nobody can log in");
        let (ana, bo) = (&first.0["ana"], &first.0["bo"]);

        let kept = users(text, &[("A", &hash), ("B", "bos-password")], Some(&first));
        assert!(Arc::ptr_eq(&kept.0["ana"], ana) && Arc::ptr_eq(&kept.0["bo"], bo));
        // Even the same password: with another hash nobody can tell.
        let again = cmx_core::password::hash("anas-password").unwrap();
        let next = users(text, &[("A", &again), ("B", "another-one")], Some(&first));
        assert!(same(&next, ana).is_none() && same(&next, bo).is_none());
        // The name counts too.
        let swapped = users("ana = \"B\"", &[("B", "bos-password")], None);
        assert!(same(&swapped, ana).is_none() && same(&swapped, bo).is_none());
        // On another mount, or after a reload that kept nothing.
        let other = users("bo = \"X\"", &[("X", "bos-password")], None);
        assert!(same(&other, bo).is_some());
    }
}
