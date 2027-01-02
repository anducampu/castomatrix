//! Icecast-compatible admin endpoints (spec "Icecast compatibility and migration").
//!
//! `GET /admin/metadata?mode=updinfo&mount=/live&song=Artist%20-%20Title` (also at
//! `/admin/metadata.xsl`), as sent by BUTT, Traktor, Mixxx, RadioDJ and others. Observed
//! (Icecast 2.4.4, `tests/fixtures/observed/icecast-2.4.4/updinfo-responses.txt`): source and
//! admin credentials are both accepted; success answers an `iceresponse` XML document. Where
//! Icecast refuses Opus and FLAC mounts while still reporting success, Castomatrix accepts
//! every codec and reports failures as failures.
//!
//! The others ([`answer`]) are for existing tools; the REST API does more. Observed on 2.4.4, whose
//! format they have (`tests/fixtures/observed/icecast-2.4.4/README.md`, "Admin endpoints"). Unlike
//! there, a source password opens none of them: who sends would see the addresses of who listens.

use std::sync::Arc;

use cmx_auth::Permission;
use cmx_core::config::ListenConfig;
use cmx_icy::auth::parse_basic;
use cmx_icy::query;
use cmx_icy::request::RequestHead;
use cmx_meta::Metadata;

use crate::api::Who;
use crate::api::people::{self, MoveEnd};
use crate::conn::{Ctx, Peer};
use crate::logins::{Login, Logins};
use crate::metrics::AuthKind;
use crate::mounts::{EndSource, MetadataUpdate, MountRuntime};
use crate::response;

mod show;
pub(crate) mod xml;

/// `iceresponse` XML, the body shape Icecast encoders expect.
fn ice_response(head: &RequestHead, status: u16, reason: &str, message: &str, ok: bool) -> Vec<u8> {
    let mut x = xml::Xml::new();
    x.open("iceresponse");
    x.text("message", message);
    x.number("return", u8::from(ok));
    x.close("iceresponse");
    let body = x.finish();
    response::with_type(
        head.version,
        status,
        reason,
        "text/xml; charset=utf-8",
        &[],
        &body,
    )
}

fn unauthorized(head: &RequestHead) -> Vec<u8> {
    response::simple(
        head.version,
        401,
        "Authentication Required",
        &[("WWW-Authenticate", "Basic realm=\"Castomatrix\"")],
        "You need to authenticate\n",
        false,
    )
}

/// True if a page on another web site made a browser send this. The browser adds the credentials it
/// has for us by itself, so such a page could change titles through whoever is logged in.
///
/// Browsers say so in `Sec-Fetch-Site`, over HTTPS and to loopback addresses only. Over plain HTTP
/// there is `Origin`, but not for a simple `GET` (an image, a link). A browser then has to show with
/// `Referer` that the page is ours: another one can hide it, but not claim it. So an address typed
/// into a browser is refused there too. Encoders send none of these.
fn from_another_site(head: &RequestHead) -> bool {
    if let Some(site) = head.header_str("sec-fetch-site") {
        // `none`: typed, or from a bookmark. `same-site` is another subdomain, which may be
        // somebody else's.
        return !["same-origin", "none"]
            .iter()
            .any(|ours| site.eq_ignore_ascii_case(ours));
    }
    let Some(page) = head.header("origin").or_else(|| head.header("referer")) else {
        return crate::transport::is_browser(head);
    };
    let host = std::str::from_utf8(page)
        .ok()
        .and_then(|p| p.split_once("://"))
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next());
    !host
        .zip(head.header_str("host"))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Handles `/admin/metadata`.
pub(crate) async fn metadata(head: &RequestHead, peer: Peer, ctx: &Ctx) -> Vec<u8> {
    if from_another_site(head) {
        // Before the credentials: a page must not get its visitors locked out either.
        tracing::info!(%peer, "updinfo refused: sent by a page on another web site");
        return ice_response(
            head,
            403,
            "Forbidden",
            "Not accepted from another web site",
            false,
        );
    }
    if let Err(left) = ctx.lockout.check(peer) {
        // Credentials are not even looked at while the address is locked out.
        tracing::debug!(%peer, "updinfo refused: address locked out");
        return crate::lockout::too_many(head.version, left);
    }
    let pairs = query::parse(head.query.as_deref().unwrap_or(""));
    let param = |k: &str| query::get(&pairs, k);
    let charset = param("charset").map(|c| String::from_utf8_lossy(c).into_owned());

    // Credentials: Basic auth, or a `pass` query parameter (SHOUTcast-style encoders). Never
    // logged: neither the header nor the query string goes into a log line.
    let (user, password) = match head.header("authorization").and_then(parse_basic) {
        Some(c) => (c.user, c.password),
        None => match param("pass") {
            Some(p) => (b"source".to_vec(), p.to_vec()),
            None => return unauthorized(head),
        },
    };

    let mount_path = param("mount").map(|m| String::from_utf8_lossy(m).into_owned());
    let mount = mount_path.as_deref().and_then(|p| ctx.mounts.get(p));
    let secret = match &*user {
        b"admin" => ctx
            .admin_password
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        b"source" => mount.as_ref().and_then(|m| m.source_password()),
        _ => None,
    };
    // An access token goes with any user name.
    let may = Permission::SetMetadata(mount.as_ref().map_or("", |m| &*m.path));
    let secrets = secret.as_slice();
    let (login, token) = Logins::check(ctx, peer, AuthKind::Admin, secrets, &password, may).await;
    match login {
        Login::LockedOut(left) => return crate::lockout::too_many(head.version, left),
        Login::Busy => return crate::logins::busy(head.version),
        Login::Ok | Login::Wrong => {}
    }
    if login != Login::Ok {
        // Only a known mount's name: anything else is whatever the client sent.
        let mount = mount.as_ref().map_or("-", |m| &*m.path);
        tracing::info!(mount, %peer, "updinfo refused: bad credentials");
        return unauthorized(head);
    }
    if let Some(token) = &token {
        ctx.audit
            .used(peer, token, "titles", mount.as_ref().map(|m| &*m.path));
    }

    if param("mode") != Some(b"updinfo".as_slice()) {
        return ice_response(head, 400, "Bad Request", "Unsupported mode", false);
    }
    let Some(mount) = mount else {
        return ice_response(head, 400, "Bad Request", "Source does not exist", false);
    };
    if !mount.config().settings.allow_updinfo {
        return ice_response(
            head,
            403,
            "Forbidden",
            "Metadata updates by updinfo are disabled on this mount",
            false,
        );
    }
    // A connected source is enough: encoders send their first title right after connecting,
    // often before the server has seen enough audio to know the codec (and call the mount
    // live). The title is kept and goes out with the first audio.
    if !mount.is_source_connected() {
        return ice_response(head, 400, "Bad Request", "Source does not exist", false);
    }

    let text = |k: &str| param(k).map(|v| query::text(v, charset.as_deref()));
    let metadata = match (text("song"), text("title")) {
        (Some(song), _) => Metadata::from_song(&song),
        // Extension: separate `artist`/`title`, for encoders that have them.
        (None, Some(title)) => Metadata {
            title: Some(cmx_meta::sanitize(&title)).filter(|t| !t.is_empty()),
            artist: text("artist")
                .map(|a| cmx_meta::sanitize(&a))
                .filter(|a| !a.is_empty()),
            origin: cmx_meta::Origin::Updinfo,
            ..Metadata::default()
        },
        (None, None) => return ice_response(head, 400, "Bad Request", "No song given", false),
    };
    let title = metadata.display_title();
    match mount.update_metadata(metadata) {
        MetadataUpdate::Applied(seq) => {
            tracing::info!(mount = %mount.path, seq, %title, "metadata updated (updinfo)");
        }
        MetadataUpdate::Deferred => {
            tracing::debug!(mount = %mount.path, %title, "metadata update held by the rate limit");
        }
    }
    ice_response(head, 200, "OK", "Metadata update successful", true)
}

/// A request to an admin endpoint, and what is known about its connection.
pub(crate) struct Request<'a> {
    pub(crate) head: &'a RequestHead,
    /// What follows `/admin/`.
    pub(crate) endpoint: &'a str,
    pub(crate) peer: Peer,
    pub(crate) listen: &'a ListenConfig,
    pub(crate) https: bool,
    /// See [`crate::api::is_private`].
    pub(crate) private: bool,
}

/// Handles the endpoints other than `metadata`.
pub(crate) async fn answer(r: Request<'_>, ctx: &Ctx) -> Vec<u8> {
    let (head, peer) = (r.head, r.peer);
    let pairs = query::parse(head.query.as_deref().unwrap_or(""));
    let param = |k: &str| query::get(&pairs, k).map(String::from_utf8_lossy);
    let changes = matches!(r.endpoint, "killclient" | "killsource" | "moveclients");
    if !changes && !matches!(r.endpoint, "stats" | "listmounts" | "listclients") {
        let head_only = head.method == cmx_icy::request::Method::Head;
        return response::simple(
            head.version,
            404,
            "Not Found",
            &[],
            "not found\n",
            head_only,
        );
    }
    let bad = |why: &str| ice_response(head, 400, "Bad Request", why, false);
    // These change something with a `GET`, which any page can make a browser send.
    if changes && from_another_site(head) {
        tracing::info!(%peer, endpoint = r.endpoint, "admin request refused: sent by a page on another web site");
        let why = "Not accepted from another web site";
        return ice_response(head, 403, "Forbidden", why, false);
    }
    let name = param("mount");
    let mount = name.as_deref().and_then(|m| ctx.mounts.get(m));
    // An unknown mount is nobody's: a token for some mounts doesn't learn which there are.
    let may = match r.endpoint {
        "stats" | "listmounts" => Permission::View,
        _ => Permission::Operate(mount.as_ref().map_or("", |m| &*m.path)),
    };
    let who = match login(&r, may, ctx).await {
        Ok(who) => who,
        Err(answer) => return answer,
    };
    let mount = mount.filter(|m| who.sees(&m.path));
    let unknown = || bad("Source does not exist");
    let missing = || bad("Missing parameter");
    let body = match (r.endpoint, &name, &mount) {
        ("stats", Some(_), _) if mount.as_ref().is_none_or(|m| m.live_info().is_none()) => {
            return unknown();
        }
        ("stats", ..) => show::stats(head, r.listen, r.https, mount.as_ref(), &who, ctx),
        ("listmounts", ..) => show::mounts(None, &who, ctx),
        (_, None, _) => return missing(),
        (_, _, None) => return unknown(),
        ("listclients", _, Some(m)) => {
            tracing::info!(mount = %m.path, by = %who, "list of listeners shown");
            show::listeners(m, ctx).await
        }
        ("killclient", _, Some(m)) => {
            let Some(id) = param("id") else {
                return missing();
            };
            // Observed: what is no number is taken as 0, which nobody has.
            let number = id.parse().unwrap_or(0);
            let (message, ok) = end_listener(m, number, &who, ctx).await;
            return ice_response(head, 200, "OK", &message, ok);
        }
        ("moveclients", _, Some(m)) => match param("destination") {
            // Icecast says which mounts there are.
            None => show::mounts(Some(m), &who, ctx),
            Some(to) => return move_listeners(head, m, &to, &who, ctx).await,
        },
        (_, _, Some(m)) => {
            return match people::stop_source(m, &who, ctx) {
                EndSource::Ended(_) => ice_response(head, 200, "OK", "Source Removed", true),
                EndSource::None => unknown(),
                EndSource::Relay => {
                    let why = "The mount plays its relay, which would connect again; remove it from the config file";
                    ice_response(head, 200, "OK", why, false)
                }
            };
        }
    };
    if let Who::Token(token, _) = &who {
        let what = if r.endpoint == "listclients" {
            "listeners"
        } else {
            "view"
        };
        ctx.audit
            .used(peer, token, what, mount.as_ref().map(|m| &*m.path));
    }
    response::with_type(
        head.version,
        200,
        "OK",
        "text/xml; charset=utf-8",
        &[("Cache-Control", "no-store")],
        &body,
    )
}

/// The admin password as `admin`, or an access token with any user name. The error is the answer.
async fn login(r: &Request<'_>, may: Permission<'_>, ctx: &Ctx) -> Result<Who, Vec<u8>> {
    let (head, peer) = (r.head, r.peer);
    if let Err(left) = ctx.lockout.check(peer) {
        tracing::debug!(%peer, "admin request refused: address locked out");
        return Err(crate::lockout::too_many(head.version, left));
    }
    let Some(given) = head.header("authorization").and_then(parse_basic) else {
        return Err(unauthorized(head));
    };
    // Old tools know only plain HTTP, so the password is taken there. A token can do as much here as
    // in the API, and has the same rule.
    let token = given.password.starts_with(cmx_auth::PREFIX.as_bytes());
    if token && !r.private && ctx.cfg().api.require_tls {
        let why = "Access tokens must not travel unencrypted: use https://, or see [api] require_tls. Revoke this one";
        return Err(ice_response(head, 403, "Forbidden", why, false));
    }
    let password = ctx
        .admin_password
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .filter(|_| given.user == b"admin");
    let secrets = password.as_slice();
    let checked = Logins::check(ctx, peer, AuthKind::Admin, secrets, &given.password, may).await;
    match checked {
        (Login::Ok, Some(token)) => Ok(Who::Token(token, peer)),
        (Login::Ok, None) => Ok(Who::Password(peer)),
        (Login::Wrong, _) => {
            tracing::info!(%peer, endpoint = r.endpoint, "admin request refused: bad credentials");
            Err(unauthorized(head))
        }
        (Login::LockedOut(left), _) => Err(crate::lockout::too_many(head.version, left)),
        (Login::Busy, _) => Err(crate::logins::busy(head.version)),
    }
}

/// The message, and whether somebody was disconnected.
async fn end_listener(m: &Arc<MountRuntime>, number: u64, who: &Who, ctx: &Ctx) -> (String, bool) {
    let id = ctx.sessions.by_number(Arc::clone(&m.path), number).await;
    let there = |mount: &str| *mount == *m.path;
    let ended = id.is_some_and(|id| !people::end_listener(&id, there, who, ctx).is_empty());
    if ended {
        (format!("Client {number} removed"), true)
    } else {
        (format!("Client {number} not found"), false)
    }
}

/// Icecast says that it moved everybody also when it moved nobody (observed, to a mount of another
/// format). Here the message has the numbers, and success is when nobody stayed.
async fn move_listeners(
    head: &RequestHead,
    from: &Arc<MountRuntime>,
    to: &str,
    who: &Who,
    ctx: &Ctx,
) -> Vec<u8> {
    let bad = |why| ice_response(head, 400, "Bad Request", why, false);
    let allowed = |m: &Arc<MountRuntime>| who.may(Permission::Operate(&m.path));
    let Some(to) = ctx.mounts.get(to).filter(allowed) else {
        return bad("No such destination");
    };
    let (moved, stayed) = match people::move_listeners(from, &to, who, ctx).await {
        MoveEnd::Done { moved, stayed } => (moved, stayed),
        MoveEnd::SameMount => return bad("supplied mountpoints are identical"),
        MoveEnd::OffAir => return bad("No such destination"),
        MoveEnd::Busy => return bad("They are being moved just now"),
    };
    let mut message = format!("Clients moved from {} to {}: {moved}", from.path, to.path);
    if stayed > 0 {
        message += &format!(
            ". Not moved: {stayed}, because of another format, no room, no access or no answer"
        );
    }
    ice_response(head, 200, "OK", &message, stayed == 0)
}
