//! Proving by `TXT` records that names are ours (ACME DNS-01, RFC 8555, 8.4): set by the provider of
//! the zone, waited for until the zone's name servers have them, and taken away again.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{DnsConfig, DnsProvider, KeyAlgorithm};
use cmx_dns::{Algorithm, Data, Key, Name, NameError, RecordType, SignatureError, Update};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::store;
use crate::http_client::Authorities;

mod ask;
mod cloudflare;
mod update;

use ask::Resolver;
use cloudflare::Cloudflare;
use update::NameServer;

/// How long others may remember a record, in seconds: the least that Cloudflare takes.
const LIFETIME: u32 = 60;
/// How long the name servers of a zone have to learn of a record.
const SPREAD: Duration = Duration::from_secs(120);
const ASK_EVERY: Duration = Duration::from_secs(2);
/// Name servers that didn't answer this often are left out.
const SILENT: u32 = 3;
/// How long to wait if none can be asked, as when port 53 is blocked.
const BLIND_WAIT: Duration = Duration::from_secs(60);
/// For taking all records away.
const CLEAN_UP: Duration = Duration::from_secs(60);

/// Why a record can't be set or isn't seen. Never has the secret in it.
#[derive(Debug, Error)]
pub(crate) enum DnsError {
    #[error("DNS: {} is not set", cmx_core::config::shown_var(.0))]
    NoSecret(String),
    #[error("DNS: the key's secret is not valid base64")]
    BadSecret,
    #[error("DNS: the name {0:?} can't be used: {1}")]
    Name(String, NameError),
    #[error("DNS: no resolver")]
    NoResolver,
    #[error("DNS: {server} can't be reached: {source}")]
    Unreachable {
        server: SocketAddr,
        source: std::io::Error,
    },
    #[error("DNS: {0} doesn't answer")]
    Silent(SocketAddr),
    #[error("DNS: {0} answered something that makes no sense")]
    Nonsense(SocketAddr),
    #[error("DNS: {server} answered: {}", cmx_dns::code_name(*.code))]
    Refused { server: SocketAddr, code: u16 },
    #[error("DNS: {server}: {why}")]
    Signature {
        server: SocketAddr,
        why: SignatureError,
    },
    #[error("DNS: the aliases (CNAME) of {0} lead nowhere")]
    Loop(Name),
    #[error("DNS: no zone found for {0}")]
    NoZone(Name),
    #[error("DNS: {0}")]
    Provider(String),
    /// It answered, and did nothing.
    #[error("DNS: {0}")]
    Rejected(String),
    #[error("DNS: there already")]
    ThereAlready,
    #[error("DNS: after {} seconds these name servers don't have the record {name}: {servers}", SPREAD.as_secs())]
    NotSpread { name: String, servers: String },
}

/// What comes from outside the config.
#[derive(Clone)]
pub(crate) struct Outside {
    pub(crate) env: crate::Env,
    /// The port of name servers, and where Cloudflare's API is. Others in tests.
    pub(crate) port: u16,
    pub(crate) cloudflare: String,
}

impl Outside {
    pub(crate) fn new(env: crate::Env) -> Self {
        Self {
            env,
            port: 53,
            cloudflare: cloudflare::API.to_owned(),
        }
    }
}

enum Provider {
    Cloudflare(Cloudflare),
    NameServer(NameServer),
}

/// A record that was set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Placed {
    zone: String,
    name: String,
    text: String,
}

/// The records of one order.
pub(super) struct Records {
    provider: Provider,
    resolver: Resolver,
    /// Lists them, so that a crash leaves none behind for good.
    file: PathBuf,
    placed: Vec<Placed>,
}

impl Records {
    /// Takes away what an earlier order couldn't.
    pub(super) async fn new(
        cfg: &DnsConfig,
        outside: &Outside,
        file: PathBuf,
    ) -> Result<Self, DnsError> {
        let var = cfg.secret_env().unwrap_or_default();
        let secret = (outside.env)(var).map(|s| s.trim().to_owned());
        let secret = secret.filter(|s| !s.is_empty() && !s.contains(char::is_control));
        let secret = secret.ok_or_else(|| DnsError::NoSecret(var.to_owned()))?;
        let provider = match cfg.provider {
            DnsProvider::Cloudflare => Provider::Cloudflare(Cloudflare {
                api: outside.cloudflare.clone(),
                authorization: format!("Bearer {secret}"),
                zone_id: cfg.zone_id.clone(),
                authorities: Authorities::default(),
            }),
            DnsProvider::Rfc2136 => {
                let algorithm = match cfg.key_algorithm.unwrap_or_default() {
                    KeyAlgorithm::Sha256 => Algorithm::Sha256,
                    KeyAlgorithm::Sha384 => Algorithm::Sha384,
                    KeyAlgorithm::Sha512 => Algorithm::Sha512,
                };
                let secret = cmx_icy::auth::decode_base64(secret.as_bytes())
                    .filter(|s| !s.is_empty())
                    .ok_or(DnsError::BadSecret)?;
                let key = name(cfg.key_name.as_deref().unwrap_or_default())?;
                // Checked with the config.
                let (host, port) = cfg.server_address().unwrap_or_default();
                let key = Key::new(key, algorithm, &secret);
                Provider::NameServer(NameServer { host, port, key })
            }
        };
        let mut records = Self {
            provider,
            resolver: Resolver::new(cfg.resolver, outside.port).await,
            placed: noted(file.clone()).await,
            file,
        };
        records.remove_all().await;
        Ok(records)
    }

    /// Sets the record that proves that `host` is ours.
    pub(super) async fn place(&mut self, host: &str, text: &str) -> Result<(), DnsError> {
        let asked = name(&format!("_acme-challenge.{host}"))?;
        let at = self.resolver.follow(&asked).await?;
        let zone = self.resolver.zone_of(&at).await?;
        self.placed.push(Placed {
            zone: zone.to_string(),
            name: at.to_string(),
            text: text.to_owned(),
        });
        // First: a crash after this leaves a record that is known.
        self.save().await;
        let done = match &self.provider {
            Provider::Cloudflare(c) => c.add(&zone, &at, text).await,
            Provider::NameServer(n) => {
                let ttl = LIFETIME;
                n.change(&zone, &at, Update::Add { text, ttl }).await
            }
        };
        if let Err(DnsError::Refused { .. } | DnsError::Rejected(_)) = done {
            // Nothing to take away.
            self.placed.pop();
            self.save().await;
        }
        done?;
        tracing::debug!(name = %asked, at = %at, zone = %zone, "DNS record set");
        Ok(())
    }

    async fn save(&self) {
        let (file, placed) = (self.file.clone(), self.placed.clone());
        let write = move || {
            if placed.is_empty() {
                match std::fs::remove_file(&file) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                    _ => Ok(()),
                }
            } else {
                store::replace(&file, &serde_json::to_vec(&placed).unwrap_or_default())
            }
        };
        let done = tokio::task::spawn_blocking(write).await;
        if let Ok(Err(e)) = done {
            tracing::warn!(file = %self.file.display(), error = %e, "can't note which DNS records are ours");
        }
    }

    /// Takes them away. What can't be is reported once, and not tried again.
    pub(super) async fn remove_all(&mut self) {
        if self.placed.is_empty() {
            return;
        }
        let end = Instant::now() + CLEAN_UP;
        for p in std::mem::take(&mut self.placed) {
            let done = tokio::time::timeout_at(end, self.remove(&p)).await;
            let why = match done {
                Ok(Ok(())) => continue,
                Ok(Err(e)) => e.to_string(),
                Err(_) => "no time left".to_owned(),
            };
            tracing::warn!(name = %p.name, error = %why, "a DNS record of ours may be left over; it does no harm, and can be removed by hand (TXT)");
        }
        self.save().await;
    }

    async fn remove(&self, p: &Placed) -> Result<(), DnsError> {
        let (zone, at) = (name(&p.zone)?, name(&p.name)?);
        match &self.provider {
            Provider::Cloudflare(c) => c.remove(&zone, &at, &p.text).await,
            Provider::NameServer(n) => {
                let update = Update::Remove { text: &p.text };
                n.change(&zone, &at, update).await
            }
        }
    }

    /// Waits until every name server of the zones has the records: the authority asks any of them,
    /// and counts failed checks.
    pub(super) async fn spread(&self) -> Result<(), DnsError> {
        if self.placed.is_empty() {
            // The authority remembers all names from the last time.
            return Ok(());
        }
        let mut servers = BTreeMap::new();
        let mut open = Vec::new();
        for p in &self.placed {
            if !servers.contains_key(&p.zone) {
                let found = self.resolver.servers_of(&name(&p.zone)?).await?;
                servers.insert(p.zone.clone(), found);
            }
            let (at, text) = (Arc::new(name(&p.name)?), Arc::<str>::from(&*p.text));
            for &server in &servers[&p.zone] {
                open.push(Check {
                    server,
                    name: Arc::clone(&at),
                    text: Arc::clone(&text),
                    silent: 0,
                });
            }
        }
        let (end, all) = (Instant::now() + SPREAD, open.len());
        let mut silent = 0;
        loop {
            let mut asked: JoinSet<_> = open.drain(..).map(Check::look).collect();
            while let Some(result) = asked.join_next().await {
                match result {
                    Ok((Seen::Yes, _)) => {}
                    Ok((Seen::No, check)) => open.push(check),
                    Ok((Seen::Unknown, check)) if check.silent < SILENT => open.push(check),
                    Ok((Seen::Unknown, _)) | Err(_) => silent += 1,
                }
            }
            if open.is_empty() {
                break;
            }
            if Instant::now() >= end {
                let list: Vec<_> = open.iter().map(|c| c.server.to_string()).collect();
                return Err(DnsError::NotSpread {
                    name: open[0].name.to_string(),
                    servers: list.join(", "),
                });
            }
            tokio::time::sleep(ASK_EVERY).await;
        }
        if silent == all {
            tracing::warn!(
                wait_s = BLIND_WAIT.as_secs(),
                "none of the zone's name servers can be asked whether they have the DNS records; waiting instead"
            );
            tokio::time::sleep(BLIND_WAIT).await;
        }
        Ok(())
    }
}

/// The records of an earlier order that are still there.
async fn noted(file: PathBuf) -> Vec<Placed> {
    let read = tokio::task::spawn_blocking(move || std::fs::read(file)).await;
    let text = read.ok().and_then(Result::ok).unwrap_or_default();
    serde_json::from_slice(&text).unwrap_or_default()
}

/// Whether one name server has one record.
struct Check {
    server: SocketAddr,
    name: Arc<Name>,
    text: Arc<str>,
    silent: u32,
}

enum Seen {
    Yes,
    No,
    /// No answer, or it doesn't want to say.
    Unknown,
}

impl Check {
    async fn look(mut self) -> (Seen, Self) {
        let seen = match ask::ask(self.server, &self.name, RecordType::Txt, false).await {
            Ok(m) if matches!(m.code, 0 | 3) => {
                let ours = |r: &cmx_dns::Record| {
                    r.name == *self.name
                        && matches!(&r.data, Data::Txt(t) if **t == *self.text.as_bytes())
                };
                if m.answers.iter().any(ours) {
                    Seen::Yes
                } else {
                    Seen::No
                }
            }
            _ => {
                self.silent += 1;
                Seen::Unknown
            }
        };
        (seen, self)
    }
}

fn name(text: &str) -> Result<Name, DnsError> {
    Name::parse(text).map_err(|e| DnsError::Name(text.to_owned(), e))
}
