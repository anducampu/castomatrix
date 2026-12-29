//! The control socket: `castomatrix token …` on the server's own machine.
//!
//! It answers on a Unix socket (`server.control_socket`), only to root and to the user the server
//! runs as. The kernel says who connects, so there is no password, and none to set up first:
//! - `GET /api/v1/tokens`: `{"tokens":[…]}`, the oldest first, without anything secret.
//! - `POST /api/v1/tokens`: `{"name", "role", "mounts", "expires_in"}` (seconds) → `201` with the
//!   token's text in `token`, this once.
//! - `DELETE /api/v1/tokens/{id}`: revokes it → `{"id", "sources_ended": ["/live"]}`.

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use cmx_auth::{ChangeError, NewToken, Role, Token, unix_now};
use cmx_icy::request::{HeadLimits, Method, RequestHead};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::ServerError;
use crate::api::{MAX_BODY, error, json};
use crate::conn::Ctx;
use crate::response::rfc3339_date;

pub use cmx_auth::PRIORITIES;

/// Where the socket is unless `server.control_socket` says otherwise (systemd's
/// `RuntimeDirectory=castomatrix`).
pub const SOCKET: &str = "/run/castomatrix/control.sock";

/// For a whole request and its answer.
const LIMIT: Duration = Duration::from_secs(10);
/// Requests at once.
const CONNECTIONS: usize = 8;
/// Longest time a token can be made for: 100 years.
const MAX_EXPIRES_IN: u64 = 36_525 * 24 * 3600;

/// The bound socket. Its file goes with it.
pub(crate) struct Control {
    listener: UnixListener,
    path: PathBuf,
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Binds the socket. Without `configured`, a server that has no place for it goes without.
pub(crate) fn bind(configured: Option<&Path>) -> Result<Option<Control>, ServerError> {
    let path = configured.unwrap_or(Path::new(SOCKET));
    if configured.is_none()
        && let Some(dir) = path.parent()
    {
        // For root without systemd. Otherwise the bind below says what is wrong.
        let _ = std::fs::create_dir(dir);
    }
    let bound = crate::bind_unix(path, &format!("unix:{}", path.display())).and_then(|listener| {
        let private = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, private).map_err(|source| ServerError::Bind {
            address: format!("unix:{}", path.display()),
            source,
        })?;
        Ok(Control {
            listener,
            path: path.to_owned(),
        })
    });
    match bound {
        Ok(control) => Ok(Some(control)),
        Err(e) if configured.is_none() => {
            let why = std::error::Error::source(&e).map_or(String::new(), |s| format!(": {s}"));
            tracing::info!("no control socket (castomatrix token): {e}{why}");
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Answers on the socket until the task is aborted.
pub(crate) async fn run(control: Control, ctx: Arc<Ctx>) {
    tracing::info!(path = %control.path.display(), "control socket ready");
    let places = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let Ok(place) = Arc::clone(&places).acquire_owned().await else {
            return;
        };
        let stream = match control.listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::warn!(error = %e, "control socket: accept failed");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            if timeout(LIMIT, serve(stream, &ctx)).await.is_err() {
                tracing::debug!("control socket: request took too long");
            }
            drop(place);
        });
    }
}

/// The user this process runs as. (`/proc/self` belongs to it.)
fn own_uid() -> io::Result<u32> {
    Ok(std::fs::metadata("/proc/self")?.uid())
}

async fn serve(mut stream: UnixStream, ctx: &Ctx) {
    let allowed = match (stream.peer_cred(), own_uid()) {
        (Ok(peer), Ok(own)) => peer.uid() == 0 || peer.uid() == own,
        _ => false,
    };
    let mut buf = BytesMut::new();
    let Ok((head, used)) =
        crate::conn::read_head(&mut stream, &mut buf, &HeadLimits::default()).await
    else {
        return;
    };
    let _ = buf.split_to(used);
    let answer = if allowed {
        answer(&mut stream, &head, buf, ctx).await
    } else {
        tracing::warn!("control socket: refused another user");
        error(
            &head,
            403,
            "Forbidden",
            "forbidden",
            "only root and the server's own user may do this",
        )
    };
    if stream.write_all(&answer).await.is_ok() {
        let _ = stream.shutdown().await;
    }
}

/// A token as it is shown.
#[derive(Serialize)]
struct Shown<'a> {
    id: &'a str,
    name: &'a str,
    role: Role,
    /// Empty: all of them.
    mounts: &'a [String],
    /// Only of a token that may publish.
    priority: Option<u8>,
    created: String,
    expires: Option<String>,
    expired: bool,
    last_used: Option<String>,
    /// Only in the answer that makes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'a str>,
}

impl<'a> Shown<'a> {
    fn new(t: &'a Token, now: u64, token: Option<&'a str>) -> Self {
        Self {
            id: &t.id,
            name: &t.name,
            role: t.role,
            mounts: &t.mounts,
            priority: t.role.publishes().then(|| t.priority()),
            created: date(t.created),
            expires: t.expires.map(date),
            expired: t.is_expired(now),
            last_used: t.last_used().map(date),
            token,
        }
    }
}

fn date(unix: u64) -> String {
    rfc3339_date(
        UNIX_EPOCH
            .checked_add(Duration::from_secs(unix))
            .unwrap_or(SystemTime::UNIX_EPOCH),
    )
}

#[derive(Serialize)]
struct List<'a> {
    tokens: Vec<Shown<'a>>,
}

#[derive(Serialize)]
struct Revoked<'a> {
    id: &'a str,
    sources_ended: Vec<String>,
}

/// What `POST /api/v1/tokens` takes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    role: Role,
    #[serde(default)]
    mounts: Vec<String>,
    /// Seconds from now. Without it the token doesn't expire.
    #[serde(default)]
    expires_in: Option<u64>,
    /// 1 to 100. Without it: 50.
    #[serde(default)]
    priority: Option<u8>,
}

/// What `PATCH /api/v1/tokens/{id}` takes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    priority: u8,
}

fn no_body(head: &RequestHead) -> Vec<u8> {
    error(
        head,
        400,
        "Bad Request",
        "incomplete_body",
        "send Content-Length and a body of at most 16 KiB",
    )
}

async fn answer(stream: &mut UnixStream, head: &RequestHead, body: BytesMut, ctx: &Ctx) -> Vec<u8> {
    let tokens = match ctx.access.tokens() {
        Ok(t) => t,
        Err(why) => {
            return error(
                head,
                503,
                "Service Unavailable",
                "no_state_file",
                &format!("the server has no usable state file: {why}"),
            );
        }
    };
    let ok = |status, reason, body: Result<String, serde_json::Error>| match body {
        Ok(body) => json(head, status, reason, &body),
        Err(_) => error(head, 500, "Internal Server Error", "failed", "failed"),
    };
    let id = head.path.strip_prefix("/api/v1/tokens/");
    match (head.method, head.path.as_str(), id) {
        (Method::Get, "/api/v1/tokens", _) => {
            let all = tokens.list();
            let now = unix_now();
            let tokens = all.iter().map(|t| Shown::new(t, now, None)).collect();
            ok(200, "OK", serde_json::to_string(&List { tokens }))
        }
        (Method::Post, "/api/v1/tokens", _) => {
            let Some(body) = read_body(stream, head, body).await else {
                return no_body(head);
            };
            let new: Create = match serde_json::from_slice(&body) {
                Ok(new) => new,
                Err(e) => return error(head, 400, "Bad Request", "invalid_json", &e.to_string()),
            };
            if new.expires_in.is_some_and(|s| s > MAX_EXPIRES_IN) {
                let e = "expires_in is more than 100 years";
                return error(head, 400, "Bad Request", "invalid_field", e);
            }
            let now = unix_now();
            let new = NewToken {
                name: new.name,
                role: new.role,
                mounts: new.mounts,
                expires: new.expires_in.map(|s| now.saturating_add(s)),
                priority: new.priority,
            };
            let made = tokio::task::spawn_blocking(move || tokens.create(new, now))
                .await
                .unwrap_or(Err(ChangeError::Failed));
            match made {
                Ok((t, secret)) => {
                    tracing::info!(token = %t.id, name = %t.name, role = %t.role, mounts = ?t.mounts, priority = t.priority(), "token created");
                    let shown = Shown::new(&t, now, Some(secret.reveal()));
                    ok(201, "Created", serde_json::to_string(&shown))
                }
                Err(e) => failed(head, &e),
            }
        }
        (Method::Patch, _, Some(id)) => {
            let Some(body) = read_body(stream, head, body).await else {
                return no_body(head);
            };
            let change: Change = match serde_json::from_slice(&body) {
                Ok(change) => change,
                Err(e) => return error(head, 400, "Bad Request", "invalid_json", &e.to_string()),
            };
            let id = id.to_owned();
            let done =
                tokio::task::spawn_blocking(move || tokens.set_priority(&id, change.priority))
                    .await
                    .unwrap_or(Err(ChangeError::Failed));
            match done {
                Ok(t) => {
                    tracing::info!(token = %t.id, priority = t.priority(), "token priority changed");
                    let shown = Shown::new(&t, unix_now(), None);
                    ok(200, "OK", serde_json::to_string(&shown))
                }
                Err(e) => failed(head, &e),
            }
        }
        (Method::Delete, _, Some(id)) => match crate::access::revoke(ctx, tokens, id).await {
            Ok(sources_ended) => ok(
                200,
                "OK",
                serde_json::to_string(&Revoked { id, sources_ended }),
            ),
            Err(e) => failed(head, &e),
        },
        _ => error(head, 404, "Not Found", "not_found", "no such endpoint"),
    }
}

fn failed(head: &RequestHead, e: &ChangeError) -> Vec<u8> {
    let (status, reason, code) = match e {
        ChangeError::Token(_) => (400, "Bad Request", "invalid_field"),
        ChangeError::TooMany => (409, "Conflict", "too_many_tokens"),
        ChangeError::NoSuchToken => (404, "Not Found", "unknown_token"),
        ChangeError::Store(_) | ChangeError::RevokedInMemoryOnly(_) | ChangeError::Failed => {
            tracing::error!("tokens: {e}");
            (500, "Internal Server Error", "not_saved")
        }
    };
    error(head, status, reason, code, &e.to_string())
}

async fn read_body(
    stream: &mut UnixStream,
    head: &RequestHead,
    mut body: BytesMut,
) -> Option<BytesMut> {
    let length: usize = head.header_str("content-length")?.parse().ok()?;
    if length > MAX_BODY {
        return None;
    }
    while body.len() < length {
        if stream.read_buf(&mut body).await.ok()? == 0 {
            return None;
        }
    }
    body.truncate(length);
    Some(body)
}
