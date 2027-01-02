//! Access tokens in the running server: opening the state file, checking a token in place of a
//! password, and ending the sources of a revoked one.
//!
//! A state file that can't be used never stops the server. The config's passwords go on working,
//! tokens are answered `503`, and `/readyz` fails. A reload tries the file again.

use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};

use cmx_audit::{Record, TokenRef};
use cmx_auth::revoked::Revoked;
use cmx_auth::store::FILE;
use cmx_auth::{ChangeError, Permission, Presented, Refused, Store, Token, Tokens, unix_now};

use cmx_core::config::{AuthMethod, Config};

use crate::conn::Ctx;

/// Where the state file is unless `server.state_dir` says otherwise (systemd's
/// `StateDirectory=castomatrix`).
pub(crate) const STATE_DIR: &str = "/var/lib/castomatrix";

#[derive(Debug, Clone)]
enum State {
    /// No directory for it: nothing was ever stored.
    Off(Arc<str>),
    /// There is a file, or should be, but it can't be used.
    Unusable(Arc<str>),
    On(Arc<Tokens>),
}

/// The server's tokens, if it can have any.
#[derive(Debug)]
pub(crate) struct Access(RwLock<State>);

/// What came of a token.
pub(crate) enum Answer {
    Ok(Arc<Token>),
    /// With the token, if the client showed all of it.
    Refused(Refused, Option<Arc<Token>>),
    /// Whether it is right can't be said now.
    Unusable,
}

impl Access {
    /// Without tokens, until [`Self::open`].
    pub(crate) fn off() -> Self {
        Self(RwLock::new(State::Off(
            "server.state_dir is not set".into(),
        )))
    }

    fn state(&self) -> State {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Opens the state file, unless it is open. `configured` is `server.state_dir`; whom it says was revoked
    /// goes into `revoked`. Waits for the disk.
    pub(crate) fn open(&self, configured: Option<&Path>, revoked: &Arc<Revoked>) {
        if self.tokens().is_ok() {
            return;
        }
        let dir = configured.unwrap_or(Path::new(STATE_DIR));
        let state = match Store::open(dir).and_then(|s| Tokens::load_with(s, Arc::clone(revoked))) {
            Ok(tokens) => {
                tracing::info!(dir = %dir.display(), tokens = tokens.list().len(), "access tokens loaded");
                State::On(Arc::new(tokens))
            }
            // Run by hand, without the directory a packaged server has: nothing is lost.
            Err(e) if configured.is_none() && is_missing(&dir.join(FILE)) => {
                tracing::info!("no access tokens: {e} (server.state_dir sets another directory)");
                State::Off(e.to_string().into())
            }
            Err(e) => {
                tracing::error!(dir = %dir.display(), "the state file can't be used, so every access token is refused, and it is not known which listeners were revoked; passwords and signed tokens work. Solve this, then reload: {e}");
                State::Unusable(e.to_string().into())
            }
        };
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = state;
    }

    /// The tokens, or why there are none.
    pub(crate) fn tokens(&self) -> Result<Arc<Tokens>, Arc<str>> {
        match self.state() {
            State::On(t) => Ok(t),
            State::Off(why) | State::Unusable(why) => Err(why),
        }
    }

    /// Says so in the log if listeners can't come with their listen keys.
    pub(crate) fn warn_about_keys(&self, cfg: &Config) {
        let Err(why) = self.tokens() else {
            return;
        };
        for m in cfg.mounts.iter().filter(|m| m.takes(AuthMethod::Key)) {
            tracing::warn!(mount = %m.path, "nobody can come with a listen key: {why}");
        }
    }

    /// True if there is a state file that can't be used.
    pub(crate) fn is_unusable(&self) -> bool {
        matches!(self.state(), State::Unusable(_))
    }

    /// True if some token might be good for something.
    pub(crate) fn may_have_tokens(&self) -> bool {
        match self.state() {
            State::On(t) => !t.is_empty(),
            State::Unusable(_) => true,
            State::Off(_) => false,
        }
    }

    /// Writes down when tokens were last used.
    pub(crate) async fn save_use(&self) {
        let Ok(tokens) = self.tokens() else {
            return;
        };
        match tokio::task::spawn_blocking(move || tokens.save_use()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!("could not write to the state file: {e}"),
            Err(e) => tracing::error!(error = %e, "writing to the state file failed"),
        }
    }
}

/// True if it is certain that there is no such file.
fn is_missing(file: &Path) -> bool {
    std::fs::symlink_metadata(file).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// Whether `token` was revoked since it logged in. Not whether it expired: a show outlives its
/// token.
pub(crate) fn is_revoked(ctx: &Ctx, token: &Token) -> bool {
    ctx.access
        .tokens()
        .is_ok_and(|t| t.get(&token.id).is_none())
}

/// Whose token it is.
pub(crate) enum Identity {
    Known(Arc<Token>),
    /// With the token, if the client showed all of it.
    Refused(Refused, Option<Arc<Token>>),
    /// The state file can't be used, so nobody can say.
    Unusable,
}

/// The refused token, unless the client only knew its ID.
fn shown(tokens: &Tokens, why: Refused, id: &str) -> Option<Arc<Token>> {
    match why {
        Refused::Unknown => None,
        Refused::Expired | Refused::NotAllowed => tokens.get(id),
    }
}

/// For the audit log.
pub(crate) fn reason(why: Refused) -> &'static str {
    match why {
        Refused::Unknown => "unknown_token",
        Refused::Expired => "expired_token",
        Refused::NotAllowed => "not_allowed",
    }
}

/// Finds out whose token `candidate` is, whatever it allows.
pub(crate) fn identify(ctx: &Ctx, candidate: &[u8]) -> Identity {
    let tokens = match ctx.access.state() {
        State::On(tokens) => tokens,
        State::Off(_) => return Identity::Refused(Refused::Unknown, None),
        State::Unusable(_) => return Identity::Unusable,
    };
    match tokens.identify(candidate, unix_now()) {
        Ok(token) => Identity::Known(token),
        Err(why) => {
            // Without the ID only if it hasn't one: it could be a password.
            let id = Presented::parse(candidate).map_or("-", |p| p.id());
            tracing::info!(token = id, reason = %why, "token refused");
            Identity::Refused(why, shown(&tokens, why, id))
        }
    }
}

/// Checks `candidate` if it has the form of a token. `None`: it is a password.
pub(crate) fn check(ctx: &Ctx, candidate: &[u8], permission: Permission<'_>) -> Option<Answer> {
    let id = Presented::parse(candidate)?.id();
    let tokens = match ctx.access.state() {
        State::On(tokens) => tokens,
        State::Off(_) => return None,
        State::Unusable(_) => {
            tracing::debug!(
                token = id,
                "token not checked: the state file can't be used"
            );
            return Some(Answer::Unusable);
        }
    };
    let why = match tokens.check(candidate, permission, unix_now()) {
        Ok(token) => return Some(Answer::Ok(token)),
        Err(why) => why,
    };
    // A show that is on air when its token expires goes on, and so do its titles.
    if let (Refused::Expired, Permission::SetMetadata(path)) = (why, permission)
        && ctx.mounts.get(path).is_some_and(|m| m.source_used(id))
        && let Some(token) = tokens.get(id)
    {
        return Some(Answer::Ok(token));
    }
    tracing::info!(token = id, reason = %why, "token refused");
    Some(Answer::Refused(why, shown(&tokens, why, id)))
}

/// Revokes a token and ends the sources that logged in with it. Returns the mounts of those.
pub(crate) async fn revoke(
    ctx: &Ctx,
    tokens: Arc<Tokens>,
    id: &str,
    by: &(dyn std::fmt::Display + Sync),
    mut record: Record,
) -> Result<Vec<String>, ChangeError> {
    let owned = id.to_owned();
    let name = tokens.get(id).map_or(String::new(), |t| t.name.clone());
    let result = tokio::task::spawn_blocking(move || tokens.revoke(&owned))
        .await
        .unwrap_or(Err(ChangeError::Failed));
    if matches!(result, Err(ChangeError::NoSuchToken)) {
        return result.map(|_| Vec::new());
    }
    // Whatever became of the file, it is refused from now on.
    let mut ended = Vec::new();
    for mount in ctx.mounts.sorted() {
        if mount.end_source_of(id) {
            ended.push(mount.path.to_string());
        }
    }
    tracing::info!(token = id, sources = ended.len(), %by, "token revoked");
    record.token = Some(TokenRef::new(id, &name));
    record.mounts.clone_from(&ended);
    // It is refused all the same, until the server starts again.
    record.reason = result.is_err().then_some("not_saved");
    ctx.audit.record(record);
    result.map(|_| ended)
}
