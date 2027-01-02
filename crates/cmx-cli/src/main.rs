//! `castomatrix` — command-line entry point.

#![forbid(unsafe_code)]

mod logging;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use cmx_cli::{
    audit, hash_password, hours, import, listen_key, listener_token, sessions, songs, token,
    webhook,
};
use cmx_core::config::{Config, Warning};
use logging::LogFormat;

#[derive(Parser)]
#[command(
    name = "castomatrix",
    version,
    about = "Modern, Icecast-compatible streaming server"
)]
struct Cli {
    /// Log format. Logs go to stderr; the level filter comes from `RUST_LOG` (default `info`).
    #[arg(long, value_enum, default_value_t = LogFormat::Text, global = true)]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Run {
        #[arg(short, long, default_value = "castomatrix.toml")]
        config: PathBuf,
    },
    /// Validate a config file and exit. Warnings go to stderr; exit code 1 on an invalid file.
    CheckConfig {
        #[arg(short, long, default_value = "castomatrix.toml")]
        config: PathBuf,
        /// Print the resolved config (defaults filled in) as TOML on stdout.
        #[arg(long)]
        print_effective: bool,
    },
    /// Hash a password for server.secrets_file. Asks for it, or reads one line from a pipe.
    HashPassword {
        /// The name the config uses (e.g. CMX_SOURCE_LIVE): prints the whole line for the file.
        name: Option<String>,
        /// Make a random password, printed on stderr.
        #[arg(long)]
        generate: bool,
    },
    /// Convert an icecast.xml into a config with hashed passwords, and say what to look at.
    Import(import::Args),
    /// Make a key pair for signed listener tokens: the private key into a file, the lines for the config on stdout.
    Keygen(listener_token::Keygen),
    /// Make, list and revoke access tokens on the running server (as root); sign listener tokens.
    Token(token::Args),
    /// Make, list and revoke listen keys, for radios and apps that keep one address for years (as root).
    ListenKey(listen_key::Args),
    /// Show who listened, or end all streams of a user at once (as root).
    Sessions(sessions::Args),
    /// Show how long people listened, by mount and hour, day or month (as root).
    Hours(hours::Args),
    /// Show the songs, and how many heard them (as root).
    Songs(songs::Args),
    /// Send a webhook a test event, and show what it answers (as root).
    Webhook(webhook::Args),
    /// Show the audit log: who was on air, who changed what, refused logins (as root).
    Audit(audit::Args),
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let _flush = logging::init(cli.log_format);

    match cli.command {
        Command::CheckConfig {
            config,
            print_effective,
        } => {
            let cfg = load(&config)?;
            // Files the config points to are checked too (the Cloudflare preset's ranges).
            if let Some(ranges) = cfg.cloudflare_ips()? {
                tracing::info!(ranges = ranges.len(), "Cloudflare IP ranges loaded");
            }
            cfg.denied()?;
            cmx_auth::listener::Keys::load(cfg.listener_tokens.as_ref(), &cfg.tiers, None)?;
            let mut warnings = report_warnings(&cfg)?.len();
            for c in cmx_server::tls::cert::Certificates::for_config(&cfg)?.iter() {
                tracing::info!(cert = %c.files().cert.display(), names = %c.names().join(", "), "certificate loaded");
                for w in c.warnings(std::time::SystemTime::now()) {
                    tracing::warn!("{w}");
                    warnings += 1;
                }
            }
            if let Some(dir) = &cfg.server.state_dir
                && (cfg.audit.enabled || cfg.sessions.enabled)
                && !dir.is_dir()
            {
                tracing::warn!(
                    "server.state_dir {} is not there: no audit log or session records can be written, and no access tokens",
                    dir.display()
                );
                warnings += 1;
            }
            if print_effective {
                print!("{}", cfg.to_printable_toml()?);
            } else {
                println!(
                    "{}: OK ({} mounts, {} warnings)",
                    config.display(),
                    cfg.mounts.len(),
                    warnings
                );
            }
            Ok(())
        }
        Command::Run { config } => {
            let cfg = load(&config)?;
            let warnings = report_warnings(&cfg)?;
            refuse_weak_passwords(&cfg, &warnings)?;
            let runtime = runtime()?;
            runtime.block_on(run(config, cfg))
        }
        Command::HashPassword { name, generate } => hash_password::run(name.as_deref(), generate),
        Command::Import(args) => import::run(&args),
        Command::Keygen(args) => listener_token::keygen(&args),
        Command::Token(args) => token::run(args),
        Command::ListenKey(args) => listen_key::run(args),
        Command::Sessions(args) => sessions::run(args),
        Command::Hours(args) => hours::run(args),
        Command::Songs(args) => songs::run(args),
        Command::Webhook(args) => webhook::run(&args),
        Command::Audit(args) => audit::run(args),
    }
}

/// Runs the server until SIGINT or SIGTERM.
async fn run(path: PathBuf, cfg: Config) -> Result<()> {
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "castomatrix starting");
    tracing::info!(mounts = cfg.mounts.len(), "config loaded");
    // Before anything else: an unhandled SIGHUP would end the process.
    let (reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);
    let hangup = hangup_signal()?;
    let config = path.clone();
    let server = cmx_server::Server::bind(cfg)
        .await?
        .with_loader(move || load_checked(&path).map_err(|e| format!("{e:#}")));
    let refused = server.reload_refused();
    tokio::spawn(reload_on_sighup(hangup, config, reload_tx, refused));
    let shutdown = shutdown_signal()?;
    server.run_with_reload(shutdown, reload_rx).await;
    Ok(())
}

/// The control runtime: accepting, requests, sources, SSE, the API and
/// reloads. One worker: listeners, the bulk of the work, have threads of their own
/// (`server.workers`).
fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("starting the async runtime")
}

fn load(path: &Path) -> Result<Config> {
    Config::load(path).with_context(|| format!("loading {}", path.display()))
}

/// The config for a reload: it has to be as good as one to start with.
fn load_checked(path: &Path) -> Result<Config> {
    let cfg = load(path)?;
    let warnings = report_warnings(&cfg)?;
    refuse_weak_passwords(&cfg, &warnings)?;
    Ok(cfg)
}

/// Resolves on Ctrl+C (SIGINT) or SIGTERM (systemd stop, `docker stop`).
fn shutdown_signal() -> Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).context("installing the SIGTERM handler")?;
    Ok(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    })
}

/// From now on `SIGHUP` waits for its handler and doesn't end the process.
fn hangup_signal() -> Result<tokio::signal::unix::Signal> {
    use tokio::signal::unix::{SignalKind, signal};
    signal(SignalKind::hangup()).context("installing the SIGHUP handler")
}

/// On each `SIGHUP` (`systemctl reload`): re-reads and validates the config file and hands
/// it to the server, which applies what it can live and reports each change. A file that
/// doesn't load is reported and the running config stays.
async fn reload_on_sighup(
    mut hup: tokio::signal::unix::Signal,
    path: PathBuf,
    tx: tokio::sync::mpsc::Sender<cmx_server::ReloadRequest>,
    refused: impl Fn(&str),
) {
    while hup.recv().await.is_some() {
        tracing::info!(config = %path.display(), "SIGHUP: reloading the config");
        let cfg = match load_checked(&path) {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::error!("reload refused, the running config stays: {e:#}");
                refused(&format!("{e:#}"));
                continue;
            }
        };
        let (reply, answer) = tokio::sync::oneshot::channel();
        if tx
            .send(cmx_server::ReloadRequest { config: cfg, reply })
            .await
            .is_err()
        {
            return;
        }
        match answer.await {
            Ok(Ok(changes)) if changes.is_empty() => tracing::info!("reload: nothing changed"),
            Ok(Ok(changes)) => {
                // The server logged the plan before applying it; here, what didn't apply.
                for c in changes.iter().filter(|c| !c.applied) {
                    tracing::warn!(setting = %c.what, change = %c.detail, "reload: not applied");
                }
                let pending = changes.iter().filter(|c| !c.applied).count();
                tracing::info!(
                    changes = changes.len(),
                    not_applied = pending,
                    "reload done"
                );
            }
            Ok(Err(e)) => tracing::error!("reload refused, the running config stays: {e}"),
            Err(_) => return,
        }
    }
}

/// Logs every config warning. Secret values are never part of a warning. Fails if the secrets
/// file can't be used.
fn report_warnings(cfg: &Config) -> Result<Vec<Warning>> {
    let env = |var: &str| std::env::var(var).ok();
    let secrets = cfg.secrets_file(env)?;
    let warnings = cfg.warnings(|var| secrets.get(var).map(str::to_owned).or_else(|| env(var)));
    for warning in &warnings {
        tracing::warn!("{warning}");
    }
    Ok(warnings)
}

/// Weak passwords stop `run` unless `server.allow_weak_passwords` is set (spec "Security
/// model"). `check-config` only warns.
fn refuse_weak_passwords(cfg: &Config, warnings: &[Warning]) -> Result<()> {
    let weak = warnings
        .iter()
        .filter(|w| matches!(w, Warning::WeakPassword { .. }))
        .count();
    if weak > 0 && !cfg.server.allow_weak_passwords {
        anyhow::bail!(
            "refusing to start: {weak} weak password(s), see the warnings above \
             (set server.allow_weak_passwords = true to override)"
        );
    }
    Ok(())
}
