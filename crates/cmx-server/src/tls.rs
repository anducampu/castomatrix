//! TLS (spec "Network listeners, HTTP and HTTPS"): which cryptography,
//! what every connection shares, and the certificates.

pub(crate) mod acme;
pub mod cert;
pub(crate) mod challenge;
pub(crate) mod dns;
mod store;
pub(crate) mod stream;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockWriteGuard};
use std::time::Duration;

use cmx_core::config::{AcmeChallenge, MinTls, TlsConfig};
use rustls::ServerConfig;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::server::{ClientHello, NoServerSessionStorage, ProducesTickets, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::Semaphore;

use cert::{Certificates, Reread};
use challenge::Challenges;

/// Handshakes computed before the other tasks of the thread, sources above all, get their turn. Each
/// takes about 0.1 ms (ECDSA).
const HANDSHAKES_AT_ONCE: usize = 4;

/// How often the certificate files are looked at.
pub(crate) const CHECK_FILES_EVERY: Duration = Duration::from_secs(30);

/// The cryptography behind every TLS connection, passed to each `rustls` configuration
/// explicitly, so that nothing depends on a process-wide default.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// Gives each client the certificate for the name it asks for.
#[derive(Debug, Default)]
struct Chooser {
    list: RwLock<Arc<Certificates>>,
    challenges: Arc<Challenges>,
}

impl Chooser {
    fn current(&self) -> Arc<Certificates> {
        Arc::clone(&self.list.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn lock(&self) -> RwLockWriteGuard<'_, Arc<Certificates>> {
        self.list.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ResolvesServerCert for Chooser {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // A certificate authority's check, for which this is the only protocol.
        if hello
            .alpn()
            .is_some_and(|mut p| p.all(|p| p == challenge::ALPN))
        {
            return self.challenges.certificate(hello.server_name()?);
        }
        self.current().pick(hello.server_name()).map(|c| c.pair())
    }
}

/// Certificates requested from a certificate authority, for `/metrics`.
#[derive(Debug, Default)]
pub(crate) struct Orders {
    pub(crate) issued: AtomicU64,
    pub(crate) failed: AtomicU64,
}

/// What the TLS connections of a server share. Changes count for new connections.
#[derive(Debug)]
pub(crate) struct Tls {
    certificates: Arc<Chooser>,
    /// Encrypts what a returning client needs to skip most of a handshake, so that nothing is kept
    /// here per client. Its keys change every six hours and are never stored.
    tickets: Arc<dyn ProducesTickets>,
    /// `None` until a config with TLS is applied.
    config: RwLock<Option<Arc<ServerConfig>>>,
    /// What is wrong with files of a certificate in use, by the certificate's file.
    faults: Mutex<HashMap<PathBuf, String>>,
    failed: AtomicU64,
    /// Answers for the certificate authority's checks.
    pub(crate) challenges: Arc<Challenges>,
    pub(crate) acme: Orders,
    /// See [`stream::TlsStream::accept`].
    pub(crate) turns: Semaphore,
}

impl Tls {
    pub(crate) fn new() -> Result<Self, rustls::Error> {
        let challenges = Arc::<Challenges>::default();
        Ok(Self {
            certificates: Arc::new(Chooser {
                list: RwLock::default(),
                challenges: Arc::clone(&challenges),
            }),
            challenges,
            acme: Orders::default(),
            tickets: aws_lc_rs::Ticketer::new()?,
            config: RwLock::default(),
            faults: Mutex::default(),
            failed: AtomicU64::default(),
            turns: Semaphore::new(HANDSHAKES_AT_ONCE),
        })
    }

    /// The settings for a new connection.
    pub(crate) fn config(&self) -> Option<Arc<ServerConfig>> {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The certificates in use.
    pub(crate) fn certificates(&self) -> Arc<Certificates> {
        self.certificates.current()
    }

    /// Reads the files of `cfg` for [`Tls::apply`], off the runtime's threads: a file system can
    /// hang.
    pub(crate) async fn read(&self, cfg: &TlsConfig) -> Result<Reread, String> {
        let (current, cfg) = (self.certificates(), cfg.clone());
        tokio::task::spawn_blocking(move || current.reread(&cfg))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| crate::error_chain(&e))
    }

    /// Uses what was read, and the rest of `cfg`, for new connections.
    pub(crate) fn apply(&self, read: Reread, cfg: &TlsConfig) -> Result<(), rustls::Error> {
        let versions: &[_] = match cfg.min_tls {
            MinTls::V1_2 => rustls::ALL_VERSIONS,
            MinTls::V1_3 => &[&rustls::version::TLS13],
        };
        let chooser = Arc::clone(&self.certificates);
        let mut config = ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(versions)?
            .with_no_client_auth()
            .with_cert_resolver(chooser);
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        if cfg
            .acme
            .as_ref()
            .is_some_and(|a| a.challenge == AcmeChallenge::TlsAlpn01)
        {
            config.alpn_protocols.push(challenge::ALPN.to_vec());
        }
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.ticketer = Arc::clone(&self.tickets);
        self.report(&read);
        *self.certificates.lock() = Arc::new(read.certificates);
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(config));
        Ok(())
    }

    /// Looks whether the certificate files have changed, and uses the new ones.
    pub(crate) async fn check_files(&self, cfg: &TlsConfig) {
        let before = self.certificates();
        // Fails only for a pair that isn't in use yet: a reload is just bringing it.
        let Ok(read) = self.read(cfg).await else {
            return;
        };
        {
            let mut current = self.certificates.lock();
            // A reload in the meantime has read them later than this.
            if !Arc::ptr_eq(&current, &before) {
                return;
            }
            if !read.fresh.is_empty() {
                *current = Arc::new(Certificates::new(
                    read.certificates.iter().cloned().collect(),
                ));
            }
        }
        self.report(&read);
    }

    /// Logs what is new, and each fault once, not every time the files are looked at.
    fn report(&self, read: &Reread) {
        for c in &read.fresh {
            c.log();
        }
        let mut known = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        let now: HashMap<PathBuf, String> = read
            .faults
            .iter()
            .map(|(cert, e)| (cert.clone(), crate::error_chain(e)))
            .collect();
        for (cert, why) in &now {
            if known.get(cert) != Some(why) {
                self.failed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(cert = %cert.display(), error = %why, "changed certificate files can't be used; the old certificate stays");
            }
        }
        *known = now;
    }

    /// Why the files of this certificate are not in use, if there is something wrong with them.
    pub(crate) fn fault(&self, cert: &std::path::Path) -> Option<String> {
        let faults = self.faults.lock().unwrap_or_else(PoisonError::into_inner);
        faults.get(cert).cloned()
    }

    /// Times that changed files could not be used, for `/metrics`.
    pub(crate) fn failed(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }
}
