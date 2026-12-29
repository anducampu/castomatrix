//! The control socket: the REST API ([`crate::api`]) on the server's own machine, for
//! `castomatrix token …`.
//!
//! It answers on a Unix socket (`server.control_socket`), only to root and to the user the server
//! runs as. The kernel says who connects, so there is no password, and none to set up first.

use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use cmx_icy::request::HeadLimits;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::ServerError;
use crate::api::error;
use crate::conn::Ctx;

pub use cmx_auth::PRIORITIES;

/// Where the socket is unless `server.control_socket` says otherwise (systemd's
/// `RuntimeDirectory=castomatrix`).
pub const SOCKET: &str = "/run/castomatrix/control.sock";

/// For a whole request and its answer.
const LIMIT: Duration = Duration::from_secs(10);
/// Requests at once.
const CONNECTIONS: usize = 8;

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

async fn serve(mut stream: UnixStream, ctx: &Arc<Ctx>) {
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
        crate::api::local(&mut stream, &head, buf, ctx).await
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
