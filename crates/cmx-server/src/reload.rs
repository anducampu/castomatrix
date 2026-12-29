//! Reloads that are asked for through the API. The server's main loop does them, one after the
//! other with those of `SIGHUP`.

use std::sync::{Arc, OnceLock};

use cmx_core::config::Config;
use cmx_core::config::reload::Change;
use tokio::sync::{Semaphore, mpsc, oneshot};

/// Reads and checks the config file; the error says what is wrong with it. May wait for the disk.
pub(crate) type Loader = Arc<dyn Fn() -> Result<Config, String> + Send + Sync>;

/// What the client allows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mode {
    pub(crate) dry_run: bool,
    pub(crate) allow_drops: bool,
}

impl Mode {
    /// `SIGHUP`.
    pub(crate) const SIGNAL: Self = Self {
        dry_run: false,
        allow_drops: true,
    };
}

#[derive(Debug)]
pub(crate) enum Outcome {
    /// Applied, apart from the changes that say otherwise.
    Done(Vec<Change>),
    /// Only looked at.
    Planned(Vec<Change>),
    /// Somebody would be disconnected, so nothing was changed.
    Refused(Vec<Change>),
}

/// Why nothing was changed.
#[derive(Debug)]
pub(crate) enum Failed {
    /// What is wrong with the config, or with a file it names.
    Config(String),
    /// Another one is running.
    Busy,
    /// There is no config file.
    NoFile,
}

/// A config for the main loop to switch to.
pub(crate) struct Wanted {
    pub(crate) config: Config,
    pub(crate) mode: Mode,
    pub(crate) reply: oneshot::Sender<Result<Outcome, String>>,
}

/// How the API reaches the main loop.
pub(crate) struct Reloads {
    loader: OnceLock<Loader>,
    wanted: mpsc::Sender<Wanted>,
    one: Semaphore,
}

impl std::fmt::Debug for Reloads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reloads").finish_non_exhaustive()
    }
}

impl Reloads {
    pub(crate) fn new() -> (Self, mpsc::Receiver<Wanted>) {
        let (wanted, rx) = mpsc::channel(1);
        let reloads = Self {
            loader: OnceLock::new(),
            wanted,
            one: Semaphore::new(1),
        };
        (reloads, rx)
    }

    pub(crate) fn set_loader(&self, loader: Loader) {
        let _ = self.loader.set(loader);
    }

    pub(crate) async fn ask(&self, mode: Mode) -> Result<Outcome, Failed> {
        let loader = Arc::clone(self.loader.get().ok_or(Failed::NoFile)?);
        let _one = self.one.try_acquire().map_err(|_| Failed::Busy)?;
        let broke_off = |_| Failed::Config("the reload broke off; see the log".to_owned());
        let config = tokio::task::spawn_blocking(move || loader())
            .await
            .map_err(broke_off)?
            .map_err(Failed::Config)?;
        let (reply, answer) = oneshot::channel();
        let wanted = Wanted {
            config,
            mode,
            reply,
        };
        // Neither fails but when the server stops.
        self.wanted.send(wanted).await.map_err(|_| Failed::Busy)?;
        let outcome = answer.await.map_err(|_| Failed::Busy)?;
        outcome.map_err(Failed::Config)
    }
}
