//! Icecast-compatible admin endpoints (spec "Icecast compatibility and migration").
//!
//! `GET /admin/metadata?mode=updinfo&mount=/live&song=Artist%20-%20Title` (also at
//! `/admin/metadata.xsl`), as sent by BUTT, Traktor, Mixxx, RadioDJ and others. Observed
//! (Icecast 2.4.4, `tests/fixtures/observed/icecast-2.4.4/updinfo-responses.txt`): source and
//! admin credentials are both accepted; success answers an `iceresponse` XML document. Where
//! Icecast refuses Opus and FLAC mounts while still reporting success, Castomatrix accepts
//! every codec and reports failures as failures.

use cmx_auth::Permission;
use cmx_icy::auth::parse_basic;
use cmx_icy::query;
use cmx_icy::request::RequestHead;
use cmx_meta::Metadata;

use crate::conn::{Ctx, Peer};
use crate::logins::{Login, Logins};
use crate::metrics::AuthKind;
use crate::mounts::MetadataUpdate;
use crate::response;

/// `iceresponse` XML, the body shape Icecast encoders expect.
fn ice_response(head: &RequestHead, status: u16, reason: &str, message: &str, ok: bool) -> Vec<u8> {
    // `message` is one of our own fixed strings, never user input, so it needs no escaping.
    let body = format!(
        "<?xml version=\"1.0\"?>\n<iceresponse><message>{message}</message><return>{}</return></iceresponse>\n",
        u8::from(ok)
    );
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
