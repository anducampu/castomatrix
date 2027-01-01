//! `POST /auth/session`: a web player gives its listener token and gets it back as a cookie, which
//! the browser then sends with the sound and the titles by itself. So the token is in no address.
//!
//! - The cookie holds the token and ends with it. Nothing is kept here, so every server of a
//!   cluster understands it. The player brings a new token before the old one ends.
//! - The token comes in the `Authorization` header only. A page on another site can't send that
//!   unless a mount with tokens lists it in `cors_origins`.
//! - `DELETE` removes the cookie. Who listens already goes on.

use cmx_icy::request::{Method, RequestHead};

use crate::admission::{Denied, refused_token};
use crate::conn::{Ctx, Peer};
use crate::cors::Cors;
use crate::response;

/// `__Host-`: browsers take it over HTTPS only, and only from this very host, not from its
/// neighbours (RFC 6265bis section 4.1.3.2).
const NAME: &str = "__Host-cmx_listener";
/// Longest token for a cookie: browsers drop cookies over 4096 bytes, name and attributes included.
const MAX_TOKEN: usize = 3800;

/// The token in the cookie, if there is one.
pub(crate) fn token(head: &RequestHead) -> Option<&[u8]> {
    let all = head.headers.iter().filter(|(name, _)| name == "cookie");
    all.flat_map(|(_, value)| value.split(|b| *b == b';'))
        .find_map(|pair| {
            let value = pair.trim_ascii().strip_prefix(NAME.as_bytes())?;
            value.strip_prefix(b"=").filter(|v| !v.is_empty())
        })
}

fn cookie(token: &str, seconds: u64) -> String {
    format!("{NAME}={token}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Lax")
}

/// Answers `POST`, `DELETE` and `OPTIONS`. `private`: nobody on the way can read the request.
pub(crate) fn answer(head: &RequestHead, peer: Peer, private: bool, ctx: &Ctx) -> Vec<u8> {
    let cfg = ctx.cfg();
    let cors = Cors::for_tokens(&cfg.mounts, head.header_str("origin"));
    let done = |cookie: &str| {
        let extra = [("Cache-Control", "no-store"), ("Set-Cookie", cookie)];
        response::no_content(head.version, &extra)
    };
    let answer = if head.method == Method::Options {
        return crate::cors::preflight_for_session(head.version, &cors);
    } else if !private {
        let text = "only over HTTPS: use https://\n";
        response::simple(head.version, 403, "Forbidden", &[], text, false)
    } else if head.method == Method::Delete {
        done(&cookie("", 0))
    } else {
        match session(head, peer, ctx) {
            Ok(cookie) => done(&cookie),
            Err(denied) => denied.by_token_only(head.version),
        }
    };
    cors.add_to(answer)
}

fn session(head: &RequestHead, peer: Peer, ctx: &Ctx) -> Result<String, Denied> {
    let sent = crate::api::bearer(head).ok_or(Denied::Login)?;
    ctx.listener_lockout
        .check(peer)
        .map_err(Denied::LockedOut)?;
    let now = cmx_auth::unix_now();
    let text = std::str::from_utf8(sent).ok();
    let text = text.filter(|t| t.len() <= MAX_TOKEN);
    let checked = ctx.mounts.keys().check(sent, peer.address(), now);
    match (checked, text) {
        // For a token in its last minute, when the clocks differ.
        (Ok(grant), Some(text)) => Ok(cookie(text, grant.expires().saturating_sub(now).max(1))),
        (Ok(_), None) => {
            tracing::debug!(%peer, "listener token too long for a cookie");
            Err(Denied::Login)
        }
        (Err(why), _) => Err(refused_token(ctx, None, peer, why)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmx_icy::request::{HeadLimits, parse_head};

    #[test]
    fn the_cookie_among_others() {
        let found = |lines: &str| {
            let raw = format!("GET /a HTTP/1.1\r\n{lines}\r\n");
            let (head, _) = parse_head(raw.as_bytes(), &HeadLimits::default())
                .unwrap()
                .unwrap();
            token(&head).map(|t| String::from_utf8(t.to_vec()).unwrap())
        };
        let is = |t: &str| Some(t.to_owned());
        assert_eq!(found("Cookie: __Host-cmx_listener=a.b.c\r\n"), is("a.b.c"));
        assert_eq!(
            found("Cookie: x=1; __Host-cmx_listener=a.b.c; y=2\r\n"),
            is("a.b.c")
        );
        assert_eq!(
            found("Cookie: x=1\r\nCookie: __Host-cmx_listener=a\r\n"),
            is("a")
        );
        for none in [
            "",
            "Cookie: \r\n",
            "Cookie: __Host-cmx_listener\r\n",
            "Cookie: __Host-cmx_listener=\r\n",
            "Cookie: __Host-cmx_listener2=a\r\n",
            "Cookie: cmx_listener=a; x__Host-cmx_listener=b\r\n",
            "X-Cookie: __Host-cmx_listener=a\r\n",
        ] {
            assert_eq!(found(none), None, "{none}");
        }
    }
}
