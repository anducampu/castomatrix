//! Source connections: `PUT /<mount>` and legacy `SOURCE`.
//!
//! Handshake bytes match Icecast 2.4.4 exactly (observed,
//! `tests/fixtures/observed/icecast-2.4.4/source-handshakes.txt`), because embedded encoders
//! such as the ESP32 mic streamer parse them literally:
//! - with `Expect: 100-continue`: `HTTP/1.1 100 Continue` + `Content-Length: 0`, then
//!   `HTTP/1.0 200 OK` with no headers once the first body bytes arrive;
//! - without it: `HTTP/1.0 200 OK` with no headers straight away.
//!
//! What happens to the body is in [`crate::session`].

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::BytesMut;
use cmx_audit::{Event, Record};
use cmx_auth::Permission;
use cmx_icy::auth::parse_basic;
use cmx_icy::request::{RequestHead, Version};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::conn::{Ctx, Peer};
use crate::logins::{Login, Logins};
use crate::metrics::AuthKind;
use crate::mounts::{Busy, MountRuntime};
use crate::response;
use crate::session::{Session, WRITE_TIMEOUT, write};
use crate::turn::Holder;

/// Observed Icecast 2.4.4 reply to `Expect: 100-continue` on a source `PUT`.
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n";
/// Observed Icecast 2.4.4 acceptance of a source: no headers at all.
const SOURCE_OK: &[u8] = b"HTTP/1.0 200 OK\r\n\r\n";
/// How long a taking-over source waits for the connected one to let go. The old session
/// notices at its next read, so this only matters if it is stuck writing its handshake.
const TAKEOVER_WAIT: Duration = Duration::from_secs(3);

/// Serves an authenticated-or-not source request on `mount`. `pending` holds body bytes that
/// arrived together with the request head.
pub(crate) async fn serve<S>(
    mut stream: S,
    peer: Peer,
    head: RequestHead,
    mut pending: BytesMut,
    mount: Arc<MountRuntime>,
    ctx: Arc<Ctx>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let path = mount.path.clone();

    let password = mount.source_password();
    if password.is_none() && !ctx.access.may_have_tokens() {
        tracing::info!(mount = %path, %peer, "source refused: mount has no source password configured");
        let r = response::simple(
            Version::Http10,
            403,
            "Forbidden",
            &[],
            "Mount does not accept sources\n",
            false,
        );
        return reply(&mut stream, &r).await;
    }
    if let Err(left) = ctx.lockout.check(peer) {
        // Credentials are not even looked at while the address is locked out.
        tracing::debug!(mount = %path, %peer, "source refused: address locked out");
        return reply(
            &mut stream,
            &crate::lockout::too_many(Version::Http10, left),
        )
        .await;
    }
    let credentials = head.header("authorization").and_then(parse_basic);
    // Only wrong credentials count: a request without any is the first leg of a challenge.
    let (login, token) = match &credentials {
        Some(c) => {
            // An access token goes with any user name.
            let secrets = match &password {
                Some(p) if c.user == b"source" => std::slice::from_ref(p),
                _ => &[],
            };
            let may = Permission::Publish(&path);
            Logins::check(&ctx, peer, AuthKind::Source, secrets, &c.password, may).await
        }
        None => (Login::Wrong, None),
    };
    match login {
        Login::LockedOut(left) => {
            tracing::debug!(mount = %path, %peer, "source refused: address locked out");
            let r = crate::lockout::too_many(Version::Http10, left);
            return reply(&mut stream, &r).await;
        }
        Login::Busy => {
            tracing::debug!(mount = %path, %peer, "source refused: too many logins at once");
            return reply(&mut stream, &crate::logins::busy(Version::Http10)).await;
        }
        Login::Ok | Login::Wrong => {}
    }
    if login != Login::Ok {
        // Never log the credentials, only that they were wrong. Requests without any are not
        // limited by the lockout, so they must not be able to fill the log.
        if credentials.is_some() {
            tracing::info!(mount = %path, %peer, "source refused: bad credentials");
        } else {
            tracing::debug!(mount = %path, %peer, "source refused: no credentials");
        }
        return reply(&mut stream, &unauthorized()).await;
    }

    let takeover = mount.config().settings.takeover;
    let new = Holder::source(token.clone());
    let slot = match mount.take_over(TAKEOVER_WAIT, new.clone(), takeover).await {
        Ok(slot) => slot,
        Err(why) => {
            let (reason, on_air) = match &why {
                Busy::Stays(on_air) => ("mount_in_use", Some(on_air)),
                Busy::Stuck => ("no_answer", None),
                Busy::Removed => ("mount_removed", None),
            };
            ctx.audit.source_refused(peer, &path, &new, on_air, reason);
            match why {
                Busy::Stays(on_air) => {
                    tracing::info!(mount = %path, %peer, source = %new, %on_air, "source refused: mount is busy");
                }
                Busy::Stuck => {
                    tracing::warn!(mount = %path, %peer, source = %new, "source refused: the one before did not leave in time");
                }
                Busy::Removed => {
                    tracing::info!(mount = %path, %peer, "source refused: the mount was removed");
                }
            }
            // Observed body text, which some encoders show to the user.
            let r = response::simple(
                Version::Http10,
                403,
                "Forbidden",
                &[],
                "Mountpoint in use",
                false,
            );
            return reply(&mut stream, &r).await;
        }
    };
    slot.set_from(peer);
    let record = |event| {
        let mut record = Record::new(event).on(&path).by(crate::audit::holder(&new));
        record.address = ctx.audit.address(peer);
        record
    };
    if let Some(replaced) = slot.replaced() {
        let mut replacing = record(Event::SourceReplaced);
        replacing.source = Some(crate::audit::holder(replaced));
        ctx.audit.often(replacing);
        tracing::info!(mount = %path, %peer, source = %new, %replaced, "source took over from the connected one");
    }
    if let Some(token) = &token {
        // Revoked since the check above; after this, revoking it ends the session.
        if crate::access::is_revoked(&ctx, token) {
            tracing::info!(mount = %path, %peer, token = %token.id, "source refused: token revoked meanwhile");
            return reply(&mut stream, &unauthorized()).await;
        }
    }
    let Some(writer) = slot.writer() else {
        return;
    };

    // Before the reply: some encoders send their first title as soon as they see it.
    let mut session = Session::new(&mount, &head.headers, head.body, slot.explicit_before());

    let expect_continue = head
        .header_str("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));
    let first = if expect_continue { CONTINUE } else { SOURCE_OK };
    if !write(&mut stream, first).await {
        return;
    }
    let name = token.as_ref().map_or("-", |t| &*t.id);
    tracing::info!(mount = %path, %peer, token = name, priority = new.priority(), "source connected");
    ctx.metrics.sources.fetch_add(1, Ordering::Relaxed);
    let mut connected = record(Event::SourceConnected);
    connected.priority = Some(new.priority());
    let on_air = ctx.audit.on_air(connected, Event::SourceDisconnected);
    // Those that asked for `100 Continue` get the `200` with their first body bytes.
    let ok = expect_continue.then_some(SOURCE_OK);
    let end = session
        .run(&mut stream, &mut pending, ok, &slot, writer, &ctx)
        .await;
    session.finish(writer);
    let s = session.summary();
    on_air.end(end.code(), s.bytes, s.codec.clone());
    tracing::info!(
        mount = %path,
        %peer,
        reason = end.as_str(),
        codec = s.codec,
        bytes = s.bytes,
        frames = s.frames,
        audio_ms = s.audio_ms,
        junk = s.dropped.junk,
        tag_bytes = s.dropped.tags,
        bad_pages = s.dropped.bad_pages,
        "source disconnected"
    );
    drop(slot);
    let _ = timeout(WRITE_TIMEOUT, stream.shutdown()).await;
}

fn unauthorized() -> Vec<u8> {
    response::simple(
        Version::Http10,
        401,
        "Authentication Required",
        &[("WWW-Authenticate", "Basic realm=\"Castomatrix\"")],
        "You need to authenticate\n",
        false,
    )
}

async fn reply<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) {
    let _ = timeout(WRITE_TIMEOUT, async {
        stream.write_all(bytes).await?;
        stream.shutdown().await
    })
    .await;
    // Refused sources are often sending already.
    crate::wire::drain(stream).await;
}
