//! Castomatrix server: binds every `[[listen]]` block, accepts connections within the
//! configured limits, parses requests and routes them (spec "Network listeners").

#![forbid(unsafe_code)]

mod access;
mod accounts;
mod admin;
mod admission;
mod api;
mod audit;
mod auth_session;
mod callback;
mod conn;
pub mod control;
mod cors;
mod denied;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
mod gate;
mod health;
mod http_client;
mod keyed;
mod listen;
mod lockout;
mod logins;
mod metrics;
mod mounts;
mod page;
mod preview;
mod proxy;
mod pull;
mod records;
mod relays;
mod reload;
mod response;
pub mod route;
mod session;
mod sessions;
mod shards;
mod snapshot;
mod sockopt;
mod source;
mod sse;
mod statistics;
mod status;
mod streams;
mod systemd;
pub mod tls;
mod transport;
mod turn;
mod webhooks;
mod wire;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cmx_audit::{Event, Kind, Record, Who};
use cmx_auth::listener::Keys;
use cmx_core::config::{AuthMethod, Config, ListenAddress, ListenConfig, SecretsFile};
use cmx_icy::request::HeadLimits;
use thiserror::Error;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use conn::{Ctx, Peer};
use gate::Refused;
pub use mounts::{MetadataUpdate, MountStats, Mounts};
use reload::Outcome;

/// Where a new mount's metadata `seq` starts: the time in milliseconds. After a restart it is
/// past anything handed out before (titles are far rarer than one per millisecond), so the
/// `ETag` or `Last-Event-ID` a client kept never matches a new title. Below 2^53 (JavaScript).
pub(crate) fn clock_seq() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

/// Why the server could not start.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("cannot listen on {address}")]
    Bind {
        address: String,
        #[source]
        source: io::Error,
    },
    #[error("cannot listen on {address}: a file that is not a socket is in the way")]
    NotASocket { address: String },
    #[error("cannot listen on {address}: another process is serving on that socket")]
    SocketInUse { address: String },
    #[error("cannot start the listener threads")]
    Shards(#[source] io::Error),
    #[error("cannot load trusted proxies")]
    TrustedProxies(#[source] cmx_core::config::ConfigError),
    #[error("cannot load the deny list")]
    DenyList(#[source] cmx_core::config::ConfigError),
    #[error("cannot load the passwords")]
    Secrets(#[source] cmx_core::config::ConfigError),
    #[error(transparent)]
    ListenerKeys(#[from] cmx_auth::listener::DamagedKey),
    #[error("cannot use the TLS certificates")]
    Certificates(#[from] tls::cert::CertError),
    #[error("cannot set up TLS")]
    Tls(#[from] rustls::Error),
}

enum Socket {
    Tcp(TcpListener),
    /// `owned`: we created the socket file and remove it when done (not for sockets
    /// inherited from systemd, which owns them).
    Unix(UnixListener, PathBuf, bool),
}

/// What a listener's accept loop needs from the config; replaced on reload.
#[derive(Clone)]
struct ListenState {
    listen: Arc<ListenConfig>,
    trust: Arc<proxy::Trust>,
}

impl ListenState {
    fn new(listen: &ListenConfig, cfg: &Config, cloudflare: &[cmx_core::config::Cidr]) -> Self {
        Self {
            trust: Arc::new(proxy::Trust::new(
                listen,
                &cfg.server.trusted_proxies,
                cloudflare,
            )),
            listen: Arc::new(listen.clone()),
        }
    }
}

struct Bound {
    socket: Socket,
    state: ListenState,
    /// Passed in by systemd (socket activation), which keeps its own copy open.
    inherited: bool,
}

/// A running accept loop, as the server controls it.
struct LoopCtl {
    state: watch::Sender<ListenState>,
    /// Set to stop accepting while letting open connections finish (listener removed).
    retire: watch::Sender<bool>,
    /// The socket came from systemd.
    inherited: bool,
    /// Turns true once the loop has closed its socket (after retiring or stopping).
    closed: watch::Receiver<bool>,
}

/// A reload request: the new config, and where the result goes.
pub struct ReloadRequest {
    /// The newly loaded config.
    pub config: Config,
    /// Receives the applied changes, or why the reload was refused.
    pub reply: tokio::sync::oneshot::Sender<Result<Vec<cmx_core::config::reload::Change>, String>>,
}

/// Who waits for a reload.
enum Reply {
    Signal(tokio::sync::oneshot::Sender<Result<Vec<cmx_core::config::reload::Change>, String>>),
    Api(tokio::sync::oneshot::Sender<Result<Outcome, String>>),
}

/// How often the state file learns which tokens were used.
const SAVE_TOKEN_USE_EVERY: Duration = Duration::from_secs(60);

pub(crate) type Env = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Secrets by name: the secrets file's, else the environment's (never both,
/// [`Config::secrets_file`]).
fn lookup<'a>(
    file: &'a SecretsFile,
    env: &'a dyn Fn(&str) -> Option<String>,
) -> impl Fn(&str) -> Option<String> + 'a {
    |name| file.get(name).map(str::to_owned).or_else(|| env(name))
}

/// A bound, not yet running server.
pub struct Server {
    ctx: Arc<Ctx>,
    connections: Arc<Semaphore>,
    bound: Vec<Bound>,
    /// Accept loops accepting (the systemd watchdog pings only while all expected ones are).
    alive: Arc<std::sync::atomic::AtomicUsize>,
    /// For `castomatrix token`.
    control: Option<control::Control>,
    /// Reloads that the API asks for.
    wanted: tokio::sync::mpsc::Receiver<reload::Wanted>,
    /// Secrets lookup, kept for reloads.
    env: Env,
    /// The secrets file as last read.
    secrets: SecretsFile,
    /// Where listeners are served, once their request is read.
    shards: Arc<shards::Shards>,
    check_certificates: Duration,
    /// What relays check `https://` servers against.
    authorities: http_client::Authorities,
    /// What proving names by DNS needs besides the config.
    outside: tls::dns::Outside,
    /// How long relays that run on demand go on without listeners.
    relay_linger: Duration,
}

impl Server {
    /// Binds every `[[listen]]` block, reading secrets from the process environment. Fails on
    /// the first address that can't be bound.
    pub async fn bind(cfg: Config) -> Result<Self, ServerError> {
        let shards = shard_count(&cfg);
        let server =
            Self::bind_inner(cfg, |var| std::env::var(var).ok(), clock_seq, shards).await?;
        server.with_state(true)
    }

    /// Like [`Server::bind`], with secrets looked up through `env` and metadata `seq`s from 1
    /// (for tests). `CMX_TEST_SHARDS` in the process environment sets the number of listener
    /// shards where the config doesn't, so that the same tests run with one and with several.
    pub async fn bind_with_env(
        cfg: Config,
        env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Result<Self, ServerError> {
        let shards = std::env::var("CMX_TEST_SHARDS")
            .ok()
            .filter(|_| cfg.server.workers.is_none())
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| shard_count(&cfg));
        let server = Self::bind_inner(cfg, env, || 0, shards).await?;
        server.with_state(false)
    }

    /// Opens the state file and the control socket: where the config says, or, with `defaults`,
    /// in the directories a packaged server has.
    fn with_state(mut self, defaults: bool) -> Result<Self, ServerError> {
        let cfg = self.ctx.cfg();
        let (state, socket) = (&cfg.server.state_dir, &cfg.server.control_socket);
        if defaults || state.is_some() {
            let keys = self.ctx.mounts.keys();
            self.ctx.access.open(state.as_deref(), keys.revoked());
            let dir = state.as_deref().unwrap_or(Path::new(access::STATE_DIR));
            self.ctx.audit.open(dir, state.is_some());
            self.ctx.statistics.open(dir, state.is_some());
            let records = self.ctx.sessions.records();
            records.set_config(cfg.sessions);
            records.open(dir, cfg.limits.max_listeners);
        }
        self.ctx.access.warn_about_keys(&cfg);
        if defaults || socket.is_some() {
            self.control = control::bind(socket.as_deref())?;
        }
        Ok(self)
    }

    async fn bind_inner(
        cfg: Config,
        env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
        first_seq: fn() -> u64,
        shards: usize,
    ) -> Result<Self, ServerError> {
        let cloudflare = cfg
            .cloudflare_ips()
            .map_err(ServerError::TrustedProxies)?
            .unwrap_or_default();
        let denied = cfg.denied().map_err(ServerError::DenyList)?;
        let env: Env = Arc::new(env);
        let secrets = cfg.secrets_file(&*env).map_err(ServerError::Secrets)?;
        let keys = Keys::load(cfg.listener_tokens.as_ref(), &cfg.tiers, None)?;
        let tls = tls::Tls::new()?;
        if cfg.uses_tls() {
            let read = tls::cert::Certificates::default().reread(&cfg.tls)?;
            tls.apply(read, &cfg.tls)?;
        }
        // Sockets from systemd socket activation, matched to [[listen]] blocks by address.
        let mut inherited = systemd::inherited();
        let mut bound = Vec::with_capacity(cfg.listen.len());
        for listen in &cfg.listen {
            let (socket, from_systemd) = open_socket(listen, &mut inherited)?;
            bound.push(Bound {
                socket,
                state: ListenState::new(listen, &cfg, &cloudflare),
                inherited: from_systemd,
            });
        }
        for extra in inherited {
            let what = match &extra {
                systemd::Inherited::Tcp(_, a) => a.to_string(),
                systemd::Inherited::Unix(_, p) => p.display().to_string(),
            };
            tracing::warn!(socket = %what, "systemd passed a socket no [[listen]] block uses; closed");
        }
        let count = shards;
        let shards = shards::Shards::start(count)
            .await
            .map_err(ServerError::Shards)?;
        tracing::info!(count, "listener threads started");
        warn_on_fd_limit(cfg.limits.max_connections);
        let connections = Arc::new(Semaphore::new(cfg.limits.max_connections));
        let mounts = Arc::new(Mounts::with_keys(
            &cfg,
            &lookup(&secrets, &*env),
            keys,
            first_seq,
        ));
        let admin_password = logins::Secret::load(
            cfg.server.admin_password_env.as_deref(),
            &lookup(&secrets, &*env),
        );
        let (reloads, wanted) = reload::Reloads::new();
        let audit = Arc::new(audit::Audit::new(cfg.audit));
        Ok(Self {
            ctx: Arc::new(Ctx {
                access: access::Access::off(),
                statistics: statistics::Statistics::default(),
                logins: logins::Logins::new(&cfg.limits),
                lockout: lockout::Lockout::new(&cfg.limits).with_audit(Arc::clone(&audit)),
                listener_logins: logins::Logins::for_listeners(&cfg.limits),
                listener_lockout: lockout::Lockout::new(&cfg.limits).with_audit(Arc::clone(&audit)),
                callbacks: callback::Callbacks::default(),
                previews: preview::Previews::default(),
                audit,
                started: std::time::SystemTime::now(),
                readiness: health::Readiness::default(),
                reloads,
                tls,
                gate: gate::Gate::new(&cfg.limits, denied),
                push_per_ip: sse::PerIp::new(cfg.limits.max_push_per_ip),
                sessions: sessions::Sessions::new(cfg.limits.max_listeners),
                metrics: metrics::Metrics::default(),
                open_connections: Arc::default(),
                reserved: Arc::new(Semaphore::new(RESERVED_CONNECTIONS)),
                config: std::sync::RwLock::new(Arc::new(cfg)),
                head_limits: HeadLimits::default(),
                mounts,
                listeners: Arc::default(),
                admin_password: std::sync::RwLock::new(admin_password.map(Arc::new)),
            }),
            connections,
            bound,
            alive: Arc::default(),
            control: None,
            wanted,
            outside: tls::dns::Outside::new(Arc::clone(&env)),
            env,
            secrets,
            shards: Arc::new(shards),
            check_certificates: tls::CHECK_FILES_EVERY,
            authorities: http_client::Authorities::default(),
            relay_linger: pull::LINGER,
        })
    }

    /// Lets `POST /api/v1/reload` read the config again: `load` reads and checks the file, and may
    /// wait for the disk. Its error goes to the client and the log.
    #[must_use]
    pub fn with_loader(
        self,
        load: impl Fn() -> Result<Config, String> + Send + Sync + 'static,
    ) -> Self {
        self.ctx.reloads.set_loader(Arc::new(load));
        self
    }

    /// Looks for changed certificate files this often instead of every 30 s (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn check_certificates_every(mut self, every: Duration) -> Self {
        self.check_certificates = every;
        self
    }

    /// Holds connections from this machine to the limits per IP too (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn limit_loopback(self) -> Self {
        self.ctx.gate.count_loopback();
        self
    }

    /// Writes refused logins and uses of tokens into the audit log this often instead of once a minute
    /// and once an hour (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn audit_counts_every(self, refused: Duration, used: Duration) -> Self {
        self.ctx.audit.set_periods(audit::Periods { refused, used });
        self
    }

    /// Relays that run on demand go on this long without listeners instead of 30 s (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn relays_linger(mut self, time: Duration) -> Self {
        self.relay_linger = time;
        self
    }

    /// Webhooks try again so many times sooner (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn hurry_webhooks(self, faster: u32) -> Self {
        self.ctx.mounts.webhooks().hurry(faster);
        self
    }

    /// Lets relays trust servers whose certificate `root` signed (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn trust_for_relays(mut self, root: rustls::pki_types::CertificateDer<'static>) -> Self {
        self.authorities.extra.push(root);
        self
    }

    /// Name servers are asked at this port, and Cloudflare's API is there (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn dns_elsewhere(mut self, port: u16, cloudflare: &str) -> Self {
        self.outside.port = port;
        cloudflare.clone_into(&mut self.outside.cloudflare);
        self
    }

    /// Writes a line into the audit log when a `SIGHUP` came to nothing because the config file can't
    /// be used; takes what is wrong with it.
    pub fn reload_refused(&self) -> impl Fn(&str) + Send + Sync + 'static {
        let ctx = Arc::clone(&self.ctx);
        move |why| {
            let record = reload::refused(by_signal(), "invalid_config", why);
            ctx.audit.record(record);
        }
    }

    /// Runtime state of every mount (stats for status pages, metrics and tests).
    pub fn mounts(&self) -> Arc<Mounts> {
        Arc::clone(&self.ctx.mounts)
    }

    /// The bound addresses, in `[[listen]]` order, with port 0 resolved.
    pub fn local_addresses(&self) -> Vec<ListenAddress> {
        self.bound
            .iter()
            .map(|b| local_address(&b.socket, &b.state.listen.address))
            .collect()
    }

    /// Serves until `shutdown` completes, then stops accepting, closes open connections and
    /// removes Unix socket files.
    pub async fn run<F: Future<Output = ()>>(self, shutdown: F) {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        self.run_with_reload(shutdown, rx).await;
    }

    /// Like [`Server::run`], applying configs sent on `reloads` (`SIGHUP`) as they arrive.
    pub async fn run_with_reload<F: Future<Output = ()>>(
        self,
        shutdown: F,
        mut reloads: tokio::sync::mpsc::Receiver<ReloadRequest>,
    ) {
        let Self {
            ctx,
            connections,
            bound,
            alive,
            control,
            mut wanted,
            env,
            mut secrets,
            shards,
            check_certificates,
            authorities,
            outside,
            relay_linger,
        } = self;
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut loops = JoinSet::new();
        let mut running: std::collections::HashMap<String, LoopCtl> =
            std::collections::HashMap::new();
        let expected = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spawn = |loops: &mut JoinSet<()>,
                     running: &mut std::collections::HashMap<String, LoopCtl>,
                     b: Bound| {
            let address = b.state.listen.address.to_string();
            tracing::info!(
                %address,
                roles = %b.state.listen.roles.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
                "listening"
            );
            let (state_tx, state_rx) = watch::channel(b.state.clone());
            let (retire_tx, retire_rx) = watch::channel(false);
            let (closed_tx, closed_rx) = watch::channel(false);
            expected.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            loops.spawn(accept_loop(
                b.socket,
                state_rx,
                Arc::clone(&ctx),
                Arc::clone(&connections),
                stop_rx.clone(),
                retire_rx,
                closed_tx,
                Arc::clone(&alive),
                Arc::clone(&shards),
            ));
            running.insert(
                address,
                LoopCtl {
                    state: state_tx,
                    retire: retire_tx,
                    inherited: b.inherited,
                    closed: closed_rx,
                },
            );
        };
        for b in bound {
            spawn(&mut loops, &mut running, b);
        }
        let authorities = Arc::new(authorities);
        ctx.callbacks.trust(&authorities);
        ctx.callbacks.apply(&ctx.cfg(), &*env);
        ctx.mounts.webhooks().trust(&authorities);
        ctx.mounts.webhooks().apply(&ctx.cfg(), &*env);
        let mut pulls = pull::Pulls::new(authorities, relay_linger);
        pulls.apply(&ctx, &ctx.cfg(), &*env);
        ctx.readiness.set_ready();
        ctx.audit.record(by_server(Event::ServerStarted));
        let notifier = systemd::Notifier::from_env();
        if let Some(n) = &notifier {
            n.notify(&format!(
                "READY=1\nSTATUS=serving on {} listener(s)",
                running.len()
            ));
        }
        let watchdog = systemd::watchdog_from_env()
            .filter(|_| notifier.is_some())
            .map(|every| {
                let expected = Arc::clone(&expected);
                let alive = Arc::clone(&alive);
                let shards = Arc::clone(&shards);
                tracing::info!(?every, "systemd watchdog enabled");
                tokio::spawn(async move {
                    let Some(n) = systemd::Notifier::from_env() else {
                        return;
                    };
                    let mut tick = tokio::time::interval(every);
                    loop {
                        tick.tick().await;
                        // A wedged server misses pings and systemd restarts it; so does one
                        // whose accept loops died, or with a listener thread that is stuck.
                        let want = expected.load(std::sync::atomic::Ordering::Acquire);
                        let listening = alive.load(std::sync::atomic::Ordering::Acquire) >= want;
                        if listening && tokio::time::timeout(every, shards.ping()).await.is_ok() {
                            n.notify("WATCHDOG=1");
                        }
                    }
                })
            });
        let certificates = tokio::spawn({
            let ctx = Arc::clone(&ctx);
            async move {
                loop {
                    tokio::time::sleep(check_certificates).await;
                    let cfg = ctx.cfg();
                    if cfg.uses_tls() {
                        ctx.tls.check_files(&cfg.tls).await;
                    }
                }
            }
        });
        let control = control.map(|c| tokio::spawn(control::run(c, Arc::clone(&ctx))));
        let time_limits = tokio::spawn({
            let ctx = Arc::clone(&ctx);
            async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    for mount in ctx.sessions.time_up() {
                        ctx.mounts.nudge_chain(&mount);
                    }
                    keyed::end_expired(&ctx, cmx_auth::unix_now());
                }
            }
        });
        let token_use = tokio::spawn({
            let ctx = Arc::clone(&ctx);
            async move {
                loop {
                    tokio::time::sleep(SAVE_TOKEN_USE_EVERY).await;
                    ctx.access.save_use().await;
                    ctx.gate.report();
                }
            }
        });
        let statistics = tokio::spawn(statistics::run(Arc::clone(&ctx)));
        let songs = tokio::spawn(statistics::listen(Arc::clone(&ctx)));
        let acme = tokio::spawn(tls::acme::run(
            Arc::clone(&ctx),
            check_certificates,
            outside,
        ));
        let mut conn_max = ctx.cfg().limits.max_connections;
        let shutdown = std::pin::pin!(shutdown);
        let mut shutdown = shutdown;
        let mut reloads_open = true;
        loop {
            let (config, mode, record, reply) = tokio::select! {
                () = &mut shutdown => break,
                req = reloads.recv(), if reloads_open => {
                    let Some(req) = req else {
                        reloads_open = false;
                        continue;
                    };
                    (req.config, reload::Mode::SIGNAL, by_signal(), Reply::Signal(req.reply))
                }
                // The other end is in `ctx`, so this never ends.
                Some(w) = wanted.recv() => (w.config, w.mode, w.record, Reply::Api(w.reply)),
            };
            let notifier = notifier.as_ref().filter(|_| !mode.dry_run);
            if let Some(n) = notifier {
                n.notify("RELOADING=1");
            }
            let result = apply_reload(
                &ctx,
                &env,
                &mut secrets,
                &connections,
                &mut conn_max,
                config,
                mode,
                |b, loops_running| spawn(&mut loops, loops_running, b),
                &mut running,
                &expected,
            )
            .await;
            if let Some(record) = reload::outcome(record, &result) {
                ctx.audit.record(record);
            }
            if !mode.dry_run {
                ctx.callbacks.apply(&ctx.cfg(), &*env);
                ctx.mounts.webhooks().apply(&ctx.cfg(), &*env);
                pulls.apply(&ctx, &ctx.cfg(), &*env);
            }
            if let Some(n) = notifier {
                n.notify(&format!(
                    "READY=1\nSTATUS=serving on {} listener(s)",
                    running.len()
                ));
            }
            match reply {
                Reply::Api(reply) => {
                    let _ = reply.send(result);
                }
                Reply::Signal(reply) => {
                    let _ = reply.send(result.map(|o| match o {
                        Outcome::Done(c) | Outcome::Planned(c) | Outcome::Refused(c) => c,
                    }));
                }
            }
        }
        tracing::info!("shutting down");
        ctx.audit.stopping();
        ctx.sessions.records().stopping();
        if let Some(n) = &notifier {
            n.notify("STOPPING=1");
        }
        if let Some(w) = watchdog {
            w.abort();
        }
        pulls.stop().await;
        certificates.abort();
        acme.abort();
        token_use.abort();
        statistics.abort();
        songs.abort();
        time_limits.abort();
        if let Some(c) = control {
            c.abort();
        }
        // `/readyz` fails first, so in-flight checks see it before the sockets close.
        ctx.readiness.set_stopping();
        stop_tx.send_replace(true);
        while loops.join_next().await.is_some() {}
        // Last: nothing hands listeners over any more.
        shards.stop().await;
        tokio::join!(
            ctx.callbacks.settle(Duration::from_secs(5)),
            ctx.mounts.webhooks().settle(Duration::from_secs(5)),
        );
        ctx.access.save_use().await;
        // Nobody listens any more, so this is all of it.
        statistics::save(&ctx, true).await;
        ctx.sessions.records().close().await;
        ctx.audit.record(by_server(Event::ServerStopped));
        ctx.audit.close().await;
    }
}

/// For the audit log: the server itself did it.
fn by_server(event: Event) -> Record {
    let mut record = Record::new(event).by(Who::new(Kind::Server));
    record.version = Some(env!("CARGO_PKG_VERSION"));
    record
}

/// For the audit log: a reload by `SIGHUP`.
fn by_signal() -> Record {
    Record::new(Event::Reloaded).by(Who::new(Kind::Signal))
}

/// Listener shards for `cfg` on this machine.
fn shard_count(cfg: &Config) -> usize {
    cfg.server.workers.unwrap_or_else(|| {
        cmx_core::config::default_workers(
            std::thread::available_parallelism().map_or(1, usize::from),
        )
    })
}

/// The mounts and names of the listeners whose password is the secret `name`.
fn users_of<'a>(name: &str, cfg: &'a Config) -> Vec<(&'a str, &'a str)> {
    let private = cfg.mounts.iter().filter(|m| m.is_private());
    private
        .flat_map(|m| m.users().map(move |(user, var)| (&*m.path, user, var)))
        .filter(|(_, _, var)| *var == name)
        .map(|(path, user, _)| (path, user))
        .collect()
}

/// How many clients have to go because of the change `what`, if it is one of who may listen.
fn logged_out(what: &str, old: &Config, new: &Config, ctx: &Ctx) -> Option<usize> {
    let clients =
        |(path, user): (&str, &str)| ctx.mounts.get(path).map_or(0, |m| m.clients_of(user));
    if let Some(name) = what.strip_prefix("secret ") {
        return Some(users_of(name, old).into_iter().map(clients).sum());
    }
    if let Some(id) = what.strip_prefix("listener_tokens.key ") {
        return Some(ctx.mounts.keys().clients(id));
    }
    if let Some(name) = what.strip_prefix("tier ") {
        return Some(ctx.mounts.keys().tiers().clients(name));
    }
    old.mounts.iter().find_map(|m| {
        let setting = what.strip_prefix("mount ")?.strip_prefix(&*m.path)?;
        let setting = setting.strip_prefix(": ")?;
        if setting == "access" {
            let m = ctx.mounts.get(&m.path)?;
            return Some(m.listeners() + m.push_clients());
        }
        if setting == "auth" {
            let here = ctx.mounts.get(&m.path)?;
            let gone = |way| {
                let after = new.mounts.iter().find(|n| n.path == m.path);
                m.takes(way) && !after.is_some_and(|n| n.takes(way))
            };
            let tokens = gone(AuthMethod::Token).then(|| here.clients_with_tokens());
            let keys = gone(AuthMethod::Key).then(|| here.keyed().all());
            let asked = gone(AuthMethod::Callback).then(|| here.asked().all());
            return Some(tokens.unwrap_or(0) + keys.unwrap_or(0) + asked.unwrap_or(0));
        }
        if setting == "preview" {
            let here = ctx.mounts.get(&m.path)?;
            return Some(here.previews().load(std::sync::atomic::Ordering::Acquire));
        }
        if setting == "callback" {
            let here = ctx.mounts.get(&m.path)?;
            let (before, after) = (old.mount(&m.path)?.asks()?, new.mount(&m.path)?.asks()?);
            return (!before.is_same_backend(after)).then(|| here.asked().all());
        }
        if setting == "require_tls" {
            let here = ctx.mounts.get(&m.path)?;
            return Some(here.keyed().plain() + here.asked().plain());
        }
        let user = m
            .users()
            .find(|(u, _)| setting == format!("listener {u:?}"))?;
        Some(clients((&m.path, user.0)))
    })
}

/// Applies a reload: plans it, binds new listeners, then switches every setting. Returns the
/// changes as applied (a failed bind is reported, not fatal; the listeners being removed then
/// stay), or why nothing was applied. `mode` can ask to change nothing, or only if nobody is
/// disconnected by it.
#[allow(clippy::too_many_arguments)]
async fn apply_reload(
    ctx: &Arc<Ctx>,
    env: &Env,
    secrets: &mut SecretsFile,
    connections: &Arc<Semaphore>,
    conn_max: &mut usize,
    new: Config,
    mode: reload::Mode,
    mut spawn: impl FnMut(Bound, &mut std::collections::HashMap<String, LoopCtl>),
    running: &mut std::collections::HashMap<String, LoopCtl>,
    expected: &Arc<std::sync::atomic::AtomicUsize>,
) -> Result<Outcome, String> {
    use cmx_core::config::reload::plan;
    let old = ctx.cfg();
    let plan = plan(&old, &new).map_err(|e| e.to_string())?;
    let mut changes = plan.changes;
    let new_secrets = plan
        .config
        .secrets_file(&**env)
        .map_err(|e| e.to_string())?;
    for name in secrets.changed(&new_secrets) {
        // Of a listener who could log in so far.
        let listener = secrets.get(name).is_some() && !users_of(name, &old).is_empty();
        changes.push(cmx_core::config::reload::Change {
            what: format!("secret {}", cmx_core::config::shown_var(name)),
            detail: if listener {
                "changed in server.secrets_file: listeners who logged in with it are disconnected"
                    .to_owned()
            } else {
                "changed in server.secrets_file (new logins)".to_owned()
            },
            applied: true,
            drops: listener,
        });
    }
    // Even with nothing changed, a reload re-reads the deny list and the Cloudflare ranges file (its refresh
    // script reloads afterwards) and retries listeners that could not be bound before.
    let unchanged = changes.is_empty();
    let cfg = plan.config;
    let cloudflare = cfg
        .cloudflare_ips()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let denied = cfg.denied().map_err(|e| e.to_string())?;
    // Read before anything changes: with one that can't be used, nothing does.
    let certificates = if cfg.uses_tls() {
        Some(ctx.tls.read(&cfg.tls).await?)
    } else {
        None
    };
    let old_keys = ctx.mounts.keys();
    let keys = Keys::load(cfg.listener_tokens.as_ref(), &cfg.tiers, Some(&old_keys))
        .map_err(|e| e.to_string())?;
    // The plan, before anything changes (spec: a change that would drop something is
    // reported before it applies).
    let mut somebody = false;
    for c in &mut changes {
        if !c.drops {
            continue;
        }
        // Say what it drops, before it does.
        let mount = c
            .what
            .strip_prefix("mount ")
            .and_then(|p| ctx.mounts.get(p));
        if let Some(m) = mount {
            let (listeners, clients) = (m.listeners(), m.push_clients());
            let source = m.is_source_connected();
            somebody |= listeners + clients > 0 || source;
            c.detail = format!(
                "{} ({listeners} listener(s), {clients} metadata client(s){})",
                c.detail,
                if source { ", a source" } else { "" }
            );
        } else if let Some(clients) = logged_out(&c.what, &old, &cfg, ctx) {
            somebody |= clients > 0;
            c.detail = format!("{} ({clients} connected)", c.detail);
        }
    }
    if mode.dry_run {
        return Ok(Outcome::Planned(changes));
    }
    if somebody && !mode.allow_drops {
        return Ok(Outcome::Refused(changes));
    }
    for c in &changes {
        if c.drops {
            tracing::warn!(setting = %c.what, change = %c.detail, "reload plan: drops connections");
        } else {
            tracing::info!(setting = %c.what, change = %c.detail, "reload plan: apply");
        }
    }

    // New addresses are bound before anything changes: if one can't be, the listeners this
    // reload removes stay, so a typo in an address never takes the server off the air.
    let added: Vec<&ListenConfig> = cfg
        .listen
        .iter()
        .filter(|l| !running.contains_key(&l.address.to_string()))
        .collect();
    let gone: Vec<String> = running
        .keys()
        .filter(|a| !cfg.listen.iter().any(|l| l.address.to_string() == **a))
        .cloned()
        .collect();
    let mut sockets: Vec<(&ListenConfig, Socket)> = Vec::new();
    // In the way of their own successor (`0.0.0.0:p` becoming `127.0.0.1:p`): Linux refuses a
    // bind that clashes with a listening socket, so these wait for the old one to close.
    let mut clashing: Vec<&ListenConfig> = Vec::new();
    let mut failed: Vec<(&ListenConfig, String)> = Vec::new();
    for l in added {
        match open_socket(l, &mut Vec::new()) {
            Ok((socket, _)) => sockets.push((l, socket)),
            Err(ServerError::Bind { source, .. })
                if source.kind() == io::ErrorKind::AddrInUse
                    && gone.iter().any(|g| same_port(g, &l.address)) =>
            {
                clashing.push(l);
            }
            Err(e) => failed.push((l, error_chain(&e))),
        }
    }

    if unchanged {
        tracing::info!(
            "reload: no setting changed; Cloudflare ranges and deny list re-read, listeners checked"
        );
    } else {
        *secrets = new_secrets;
        ctx.mounts.set_keys(keys);
        apply_settings(ctx, &lookup(secrets, &**env), connections, conn_max, &cfg);
    }

    // Also with nothing else changed: the file may have.
    ctx.gate.set(&cfg.limits, denied);

    if ctx.access.is_unusable() {
        let (ctx, cfg) = (Arc::clone(ctx), Arc::clone(&ctx.cfg()));
        let keys = ctx.mounts.keys();
        let open = move || {
            ctx.access
                .open(cfg.server.state_dir.as_deref(), keys.revoked());
        };
        let _ = tokio::task::spawn_blocking(open).await;
    }
    let again = {
        let (ctx, cfg) = (Arc::clone(ctx), Arc::clone(&ctx.cfg()));
        move || {
            let dir = cfg.server.state_dir.as_deref();
            ctx.statistics
                .open_again(dir.unwrap_or(Path::new(access::STATE_DIR)));
        }
    };
    let _ = tokio::task::spawn_blocking(again).await;
    ctx.access.warn_about_keys(&cfg);

    // Before any listener needs it.
    if let Some(certificates) = certificates {
        ctx.tls
            .apply(certificates, &cfg.tls)
            .map_err(|e| e.to_string())?;
    }

    // Listeners: new state for the ones that stay, then the added, then retire the removed.
    for (address, ctl) in running.iter() {
        if let Some(l) = cfg
            .listen
            .iter()
            .find(|l| l.address.to_string() == *address)
        {
            ctl.state
                .send_replace(ListenState::new(l, &cfg, &cloudflare));
        }
    }
    for (l, socket) in sockets {
        if unchanged {
            tracing::info!(address = %l.address, "reload: listener bound on retry");
        }
        spawn(
            Bound {
                socket,
                state: ListenState::new(l, &cfg, &cloudflare),
                inherited: false,
            },
            running,
        );
    }
    if failed.is_empty() {
        let mut closing = Vec::new();
        let mut retired = Vec::new();
        for address in gone {
            if let Some(ctl) = running.remove(&address) {
                if ctl.inherited {
                    tracing::warn!(%address, "this socket came from systemd, which keeps it open: new connections to it will wait unanswered. Remove its ListenStream= from castomatrix.socket and restart the socket unit");
                }
                ctl.retire.send_replace(true);
                expected.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                tracing::info!(%address, "listener removed: no longer accepting; open connections continue");
                retired.push((address, ctl.state.borrow().clone(), ctl.inherited));
                closing.push(ctl.closed);
            }
        }
        for mut closed in closing {
            let _ = tokio::time::timeout(RETIRE_WAIT, closed.wait_for(|c| *c)).await;
        }
        for l in clashing {
            match open_socket(l, &mut Vec::new()) {
                Ok((socket, _)) => spawn(
                    Bound {
                        socket,
                        state: ListenState::new(l, &cfg, &cloudflare),
                        inherited: false,
                    },
                    running,
                ),
                Err(e) => {
                    failed.push((l, error_chain(&e)));
                    // Take the old address back rather than serve nothing on this port.
                    for (address, state, inherited) in &retired {
                        if *inherited || !same_port(address, &l.address) {
                            continue;
                        }
                        match open_socket(&state.listen, &mut Vec::new()) {
                            Ok((socket, _)) => {
                                spawn(
                                    Bound {
                                        socket,
                                        state: state.clone(),
                                        inherited: false,
                                    },
                                    running,
                                );
                                not_applied(&mut changes, address, KEPT.to_owned());
                            }
                            Err(e) => {
                                tracing::error!(%address, error = %error_chain(&e), "reload: cannot listen on the old address again");
                            }
                        }
                    }
                }
            }
        }
    } else {
        for l in clashing {
            failed.push((l, "its port is in use by a listener that stays".to_owned()));
        }
        for address in &gone {
            tracing::warn!(%address, "reload: listener kept, another one could not be bound");
            not_applied(&mut changes, address, KEPT.to_owned());
        }
    }
    for (l, why) in failed {
        let address = l.address.to_string();
        let detail = format!("cannot listen: {why}");
        tracing::warn!(%address, %detail, "reload: listener not added");
        not_applied(&mut changes, &address, detail);
    }
    Ok(Outcome::Done(changes))
}

/// Why a removed listener is still there after a reload.
const KEPT: &str = "kept: another listener could not be bound (reload again once it can)";

/// Marks a `[[listen]]` change as not applied.
fn not_applied(changes: &mut Vec<cmx_core::config::reload::Change>, address: &str, detail: String) {
    let what = format!("listen {address}");
    if let Some(c) = changes.iter_mut().find(|c| c.what == what) {
        c.applied = false;
        c.drops = false;
        c.detail = detail;
    } else {
        changes.push(cmx_core::config::reload::Change {
            what,
            detail,
            applied: false,
            drops: false,
        });
    }
}

/// True if two TCP listen addresses (the first as text) have the same port.
fn same_port(a: &str, b: &ListenAddress) -> bool {
    match (a.parse::<SocketAddr>(), b) {
        (Ok(a), ListenAddress::Tcp(b)) => a.port() == b.port(),
        _ => false,
    }
}

/// The non-listener part of a reload: settings, secrets, mounts and limits.
fn apply_settings(
    ctx: &Ctx,
    secret: &dyn Fn(&str) -> Option<String>,
    connections: &Arc<Semaphore>,
    conn_max: &mut usize,
    cfg: &Config,
) {
    // Mounts before the config switch: a request routed by the new config always finds its
    // mount (a removed one is closed first; requests the old config still routes to it get
    // a 404).
    ctx.mounts.apply(cfg, secret);
    ctx.set_cfg(Arc::new(cfg.clone()));
    ctx.audit.set_config(cfg.audit);
    ctx.lockout.set_limits(&cfg.limits);
    ctx.logins.set_limits(&cfg.limits);
    ctx.listener_lockout.set_limits(&cfg.limits);
    ctx.listener_logins.set_limits(&cfg.limits);
    ctx.push_per_ip.set_max(cfg.limits.max_push_per_ip);
    ctx.sessions.set_max(cfg.limits.max_listeners);
    ctx.sessions.records().set_config(cfg.sessions);
    *ctx.admin_password
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        logins::Secret::load(cfg.server.admin_password_env.as_deref(), secret).map(Arc::new);
    resize_connections(connections, conn_max, cfg.limits.max_connections);
    warn_on_fd_limit(cfg.limits.max_connections);
}

pub(crate) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(x) = src {
        s.push_str(": ");
        s.push_str(&x.to_string());
        src = x.source();
    }
    s
}

/// Grows or shrinks the connection limit. Shrinking takes free permits away as connections
/// end (open ones are never closed for it).
fn resize_connections(connections: &Arc<Semaphore>, current: &mut usize, new: usize) {
    use std::cmp::Ordering;
    match new.cmp(current) {
        Ordering::Greater => connections.add_permits(new - *current),
        Ordering::Less => {
            let take = u32::try_from(*current - new).unwrap_or(u32::MAX);
            let sem = Arc::clone(connections);
            tokio::spawn(async move {
                if let Ok(p) = sem.acquire_many_owned(take).await {
                    p.forget();
                }
            });
        }
        Ordering::Equal => {}
    }
    *current = new;
}

fn warn_on_fd_limit(max_connections: usize) {
    if let Some(limit) = systemd::open_files_limit() {
        let need = (max_connections as u64).saturating_add(systemd::FD_MARGIN);
        if limit < need {
            tracing::warn!(
                limit,
                need,
                "the open-file limit is below limits.max_connections plus a margin: connections beyond it will fail (raise it, e.g. LimitNOFILE= in the systemd unit)"
            );
        }
    }
}

/// Opens the socket for `listen`: one passed by systemd if it matches, else a new one.
/// Also says whether the socket came from systemd.
fn open_socket(
    listen: &ListenConfig,
    inherited: &mut Vec<systemd::Inherited>,
) -> Result<(Socket, bool), ServerError> {
    let address = listen.address.to_string();
    let bind_err = |source| ServerError::Bind {
        address: address.clone(),
        source,
    };
    Ok(match systemd::take_matching(inherited, &listen.address) {
        Some(systemd::Inherited::Tcp(l, _)) => {
            tracing::info!(%address, "using the socket passed by systemd");
            (
                Socket::Tcp(
                    l.set_nonblocking(true)
                        .and_then(|()| TcpListener::from_std(l))
                        .map_err(bind_err)?,
                ),
                true,
            )
        }
        Some(systemd::Inherited::Unix(l, path)) => {
            tracing::info!(%address, "using the socket passed by systemd");
            let l = l
                .set_nonblocking(true)
                .and_then(|()| UnixListener::from_std(l))
                .map_err(bind_err)?;
            (Socket::Unix(l, path, false), true)
        }
        // IPv6 sockets are v6-only, so `0.0.0.0:p` and `[::]:p` can coexist.
        None => match &listen.address {
            ListenAddress::Tcp(addr) => (
                Socket::Tcp(
                    sockopt::bind_tcp(*addr)
                        .and_then(TcpListener::from_std)
                        .map_err(bind_err)?,
                ),
                false,
            ),
            ListenAddress::Unix(path) => (
                Socket::Unix(bind_unix(path, &address)?, path.clone(), true),
                false,
            ),
        },
    })
}

fn local_address(socket: &Socket, configured: &ListenAddress) -> ListenAddress {
    match socket {
        Socket::Tcp(l) => l
            .local_addr()
            .map_or_else(|_| configured.clone(), ListenAddress::Tcp),
        Socket::Unix(_, path, _) => ListenAddress::Unix(path.clone()),
    }
}

/// Binds a Unix socket, replacing a stale socket file but never another kind of file.
fn bind_unix(path: &Path, address: &str) -> Result<UnixListener, ServerError> {
    let bind_err = |source| ServerError::Bind {
        address: address.to_owned(),
        source,
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            // Stale (left by a process that died) or live? Only a stale one is replaced.
            match sockopt::unix_socket_is_stale(path) {
                Ok(true) => std::fs::remove_file(path).map_err(bind_err)?,
                Ok(false) => {
                    return Err(ServerError::SocketInUse {
                        address: address.to_owned(),
                    });
                }
                Err(e) => return Err(bind_err(e)),
            }
        }
        Ok(_) => {
            return Err(ServerError::NotASocket {
                address: address.to_owned(),
            });
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(bind_err(e)),
    }
    UnixListener::bind(path).map_err(bind_err)
}

enum Accepted {
    Tcp(tokio::net::TcpStream, SocketAddr),
    Unix(tokio::net::UnixStream),
}

async fn accept(socket: &Socket) -> io::Result<Accepted> {
    match socket {
        Socket::Tcp(l) => l.accept().await.map(|(s, a)| Accepted::Tcp(s, a)),
        Socket::Unix(l, ..) => l.accept().await.map(|(s, _)| Accepted::Unix(s)),
    }
}

/// Counts an open connection for `/metrics`.
struct Open(Arc<std::sync::atomic::AtomicUsize>);

impl Open {
    fn new(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(Arc::clone(count))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Connections beyond `limits.max_connections` that `[[listen]]` blocks without the
/// `listeners` role may use.
const RESERVED_CONNECTIONS: usize = 32;

/// A port for the public.
fn is_public(listen: &ListenConfig) -> bool {
    listen.roles.contains(&cmx_core::config::Role::Listeners)
}

/// The longest wait for `limits.max_new_connections` without looking again.
const PACE_WAIT: Duration = Duration::from_millis(100);

/// A full file table or the like is reported this often at most.
const ACCEPT_WARN_EVERY: Duration = Duration::from_secs(10);

/// How long a reload waits for retired listeners to close their sockets before binding.
const RETIRE_WAIT: Duration = Duration::from_secs(2);

/// What an open connection occupies.
struct Place {
    _permit: tokio::sync::OwnedSemaphorePermit,
    _open: Open,
    /// Under the limits of its address; `None`: not counted, or not known yet who it is.
    slot: Option<gate::Slot>,
}

/// Serves one connection; an audio listener is started and goes on to its shard.
async fn serve<S>(
    stream: S,
    greeted: conn::Greeted,
    listen: Arc<ListenConfig>,
    trust: Arc<proxy::Trust>,
    ctx: Arc<Ctx>,
    shards: &shards::Shards,
    mut place: Place,
) where
    S: tokio::io::AsyncRead + wire::Wire + sockopt::Tune + shards::Park,
{
    if let Some(l) = conn::answer(stream, greeted, listen, trust, ctx, &mut place.slot).await {
        // Boxed: sources and SSE clients hold this task's future for hours.
        if let Some(p) = Box::pin(listen::begin(l)).await {
            shards.hand_off(p, Box::new(place));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    socket: Socket,
    mut state: watch::Receiver<ListenState>,
    ctx: Arc<Ctx>,
    connections: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
    mut retire: watch::Receiver<bool>,
    closed: watch::Sender<bool>,
    alive: Arc<std::sync::atomic::AtomicUsize>,
    shards: Arc<shards::Shards>,
) {
    /// Counts this loop as accepting until it stops (or panics).
    struct Alive(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for Alive {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
    alive.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let alive = Alive(alive);
    let mut conns = JoinSet::new();
    let mut retired = false;
    let mut last_warning: Option<tokio::time::Instant> = None;
    loop {
        // `limits.max_new_connections`: the others wait in the kernel's queue. Not on the ports of
        // sources and admins.
        let wait = ctx
            .gate
            .wait()
            .filter(|_| is_public(&state.borrow().listen));
        let accepted = tokio::select! {
            _ = stop.changed() => break,
            _ = retire.changed() => {
                retired = true;
                break;
            }
            // Not longer than a moment, so that a reload counts soon.
            () = tokio::time::sleep(wait.unwrap_or_default().min(PACE_WAIT)), if wait.is_some() => continue,
            res = accept(&socket), if wait.is_none() => res,
        };
        while conns.try_join_next().is_some() {}
        // The listener's settings as of now (a reload may have changed them).
        let st = state.borrow_and_update().clone();
        let accepted = match accepted {
            Ok(a) => a,
            Err(e) => {
                // Typically EMFILE/ENFILE: back off briefly instead of spinning.
                if last_warning.is_none_or(|t| t.elapsed() >= ACCEPT_WARN_EVERY) {
                    last_warning = Some(tokio::time::Instant::now());
                    tracing::warn!(address = %st.listen.address, error = %e, "accept failed");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let peer = match &accepted {
            Accepted::Tcp(_, addr) => Peer::Tcp(*addr),
            Accepted::Unix(_) => Peer::Unix,
        };
        let public = is_public(&st.listen);
        let mut slot = None;
        if let Peer::Tcp(addr) = peer {
            // With a PROXY protocol header this is about the client it names: conn::answer.
            let allowed = st.trust.header.is_some()
                || st.listen.allow_cidrs.is_empty()
                || st.listen.allow_cidrs.iter().any(|c| c.contains(addr.ip()));
            if !allowed {
                tracing::debug!(%peer, "connection refused by allow_cidrs");
                ctx.gate.refused(Refused::NotAllowed, Some(addr.ip()));
                continue; // dropping the stream closes it
            }
            if st.trust.require && !st.trust.trusts(addr.ip()) {
                tracing::debug!(%peer, "connection refused: not a trusted proxy");
                ctx.gate.refused(Refused::NotAllowed, Some(addr.ip()));
                continue;
            }
            // A proxy's clients are counted, not the proxy, once it has said who they are.
            let proxy = st.trust.header.is_some() || st.trust.trusts(addr.ip());
            let entered = if !proxy {
                ctx.gate.enter(addr.ip(), public)
            } else if ctx.gate.denies(addr.ip()) {
                Err(Refused::Denied)
            } else {
                Ok(None)
            };
            match entered {
                Ok(s) => slot = s,
                // No answer: it would cost a TLS handshake each.
                Err(why) => {
                    tracing::debug!(%peer, reason = why.as_str(), "connection refused");
                    ctx.gate.refused(why, Some(addr.ip()));
                    continue;
                }
            }
        }
        // Sources, admins and probes keep a few places when the public listeners are flooded.
        let permit = Arc::clone(&connections).try_acquire_owned().or_else(|e| {
            if public {
                Err(e)
            } else {
                Arc::clone(&ctx.reserved).try_acquire_owned()
            }
        });
        let Ok(permit) = permit else {
            tracing::debug!(%peer, "connection limit reached");
            ctx.gate.refused(Refused::Full, peer.address());
            continue;
        };
        if public {
            ctx.gate.entered();
        }
        ctx.metrics
            .connections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut place = Place {
            _permit: permit,
            _open: Open::new(&ctx.open_connections),
            slot,
        };
        let ctx = Arc::clone(&ctx);
        let shards = Arc::clone(&shards);
        // Everything but an audio listener is served right here; a listener is
        // started here and goes on to its shard, and plays until it ends or the server stops, also when this block is removed.
        conns.spawn(async move {
            let ListenState { listen, trust } = st;
            match accepted {
                Accepted::Tcp(mut s, _) => {
                    let Some(mut greeted) =
                        conn::greet(&mut s, peer, &listen, &trust, &ctx, &mut place.slot).await
                    else {
                        return;
                    };
                    if listen.tls == cmx_core::config::Tls::Off {
                        serve(s, greeted, listen, trust, ctx, &shards, place).await;
                        return;
                    }
                    // Boxed: plain connections don't pay for its size.
                    let either = listen.tls == cmx_core::config::Tls::Auto;
                    match Box::pin(conn::secure(s, &mut greeted, either, &ctx)).await {
                        Some(conn::Secured::Tls(s)) => {
                            Box::pin(serve(s, greeted, listen, trust, ctx, &shards, place)).await;
                        }
                        Some(conn::Secured::Plain(s)) => {
                            serve(s, greeted, listen, trust, ctx, &shards, place).await;
                        }
                        None => {}
                    }
                }
                Accepted::Unix(mut s) => {
                    if let Some(greeted) =
                        conn::greet(&mut s, peer, &listen, &trust, &ctx, &mut place.slot).await
                    {
                        serve(s, greeted, listen, trust, ctx, &shards, place).await;
                    }
                }
            }
        });
    }
    drop(alive);
    // Stop accepting: close the socket (and remove a Unix socket file we created).
    let path = match &socket {
        Socket::Unix(_, path, true) => Some(path.clone()),
        _ => None,
    };
    drop(socket);
    if let Some(p) = path {
        let _ = std::fs::remove_file(p);
    }
    closed.send_replace(true);
    if retired {
        // Removed by a reload: open connections play on until they end, or until shutdown.
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                done = conns.join_next() => if done.is_none() { return },
            }
        }
    }
    conns.shutdown().await;
}
