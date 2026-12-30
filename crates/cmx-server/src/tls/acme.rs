//! Certificates from a certificate authority, without anyone's help (ACME, RFC 8555): asked for,
//! kept on disk and renewed in time. What is written there is loaded like any certificate file, so
//! renewing drops nobody, and while it fails the old certificate stays in use.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use cmx_audit::{Event, Kind, Record, Who};
use cmx_core::config::{AcmeChallenge, AcmeConfig, TlsConfig};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, CertificateIdentifier, ChallengeType,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rustls::pki_types::CertificateDer;
use thiserror::Error;
use tokio::time::Instant;

use super::cert::{CertError, Certificate, user};
use super::challenge::{Answering, proof};
use super::dns::{DnsError, Outside, Records};
use super::{Tls, store};
use crate::conn::Ctx;

/// For everything one order takes, the authority's checks included.
const ORDER_TIME: Duration = Duration::from_secs(300);
/// The same with DNS records, which take time to be seen.
const DNS_ORDER_TIME: Duration = Duration::from_secs(600);
/// For the authority's checks, and again for the certificate.
const POLL_TIME: Duration = Duration::from_secs(90);
/// How long until the authority is asked again when to renew: what it says, within these limits.
const ASK_AGAIN: (Duration, Duration) = (Duration::from_secs(3600), Duration::from_secs(24 * 3600));
/// The first wait after a failure, in checks (5 minutes); it doubles up to [`MAX_RETRY`]. Let's
/// Encrypt allows five failed checks per hour and name.
const FIRST_RETRY: u32 = 10;
const MAX_RETRY: Duration = Duration::from_secs(24 * 3600);
/// Between two certificates, in checks (an hour), whatever a wrong clock or authority says.
const BETWEEN: u32 = 120;
/// The longest reason that is logged; some of it comes from the authority.
const MAX_REASON: usize = 600;

#[derive(Debug, Error)]
enum AcmeError {
    #[error("the certificate authority")]
    Authority(#[from] instant_acme::Error),
    #[error("{0}")]
    Refused(String),
    #[error("not finished after {} seconds", .0.as_secs())]
    Timeout(Duration),
    #[error(transparent)]
    Dns(#[from] DnsError),
    #[error("cannot use {} as user {user}", .path.display())]
    Storage {
        path: PathBuf,
        user: String,
        #[source]
        source: std::io::Error,
    },
    #[error("the certificate received can't be used")]
    Certificate(#[from] CertError),
    #[error("making a key or a request failed")]
    Making(#[from] rcgen::Error),
}

/// Keeps the certificate of `[tls.acme]` valid. Looks every `every` whether there is something to
/// do; a reload is noticed the same way.
pub(crate) async fn run(ctx: Arc<Ctx>, every: Duration, outside: Outside) {
    let mut keeper: Option<Keeper> = None;
    loop {
        let cfg = ctx.cfg();
        match &cfg.tls.acme {
            Some(acme) if cfg.uses_tls() => {
                // Other settings: what went wrong with the old ones doesn't count.
                let mut k = keeper
                    .take()
                    .filter(|k| k.acme == *acme)
                    .unwrap_or_else(|| Keeper::new(acme.clone(), every, outside.clone()));
                if k.look(&ctx.tls, &cfg.tls).await {
                    let mut record =
                        Record::new(Event::CertificateRenewed).by(Who::new(Kind::Server));
                    record.names.clone_from(&acme.domains);
                    ctx.audit.record(record);
                }
                keeper = Some(k);
            }
            _ => keeper = None,
        }
        tokio::time::sleep(every).await;
    }
}

struct Keeper {
    acme: AcmeConfig,
    every: Duration,
    failures: u32,
    /// Nothing is requested before.
    not_before: Option<Instant>,
    renewal: Option<Renewal>,
    outside: Outside,
}

/// When the certificate in use is renewed.
struct Renewal {
    certificate: CertificateDer<'static>,
    at: SystemTime,
    /// What the authority suggested; `at` is a random time in it.
    window: Option<(SystemTime, SystemTime)>,
    ask_again: Instant,
}

impl Keeper {
    fn new(acme: AcmeConfig, every: Duration, outside: Outside) -> Self {
        Self {
            acme,
            every,
            failures: 0,
            not_before: None,
            renewal: None,
            outside,
        }
    }

    /// True if there is a new certificate.
    async fn look(&mut self, tls: &Tls, cfg: &TlsConfig) -> bool {
        if self.not_before.is_some_and(|t| Instant::now() < t) {
            return false;
        }
        let file = self.acme.certificate_file();
        let all = tls.certificates();
        let current = all.iter().find(|c| c.files().cert == file);
        let replaces = match current {
            Some(c) if self.acme.domains.iter().all(|d| c.names().contains(d)) => {
                if !self.is_due(c).await {
                    return false;
                }
                CertificateIdentifier::try_from(c.first()).ok()
            }
            _ => None,
        };
        // The second try is a plain order: the authority may not accept what it replaces.
        let replaces = replaces.filter(|_| self.failures == 0);
        let names = self.acme.domains.join(", ");
        tracing::info!(%names, directory = %self.acme.directory, "requesting a certificate");
        let limit = match self.acme.challenge {
            AcmeChallenge::Dns01 => DNS_ORDER_TIME,
            _ => ORDER_TIME,
        };
        let mut records = None;
        let order = issue(tls, &self.acme, &self.outside, replaces, &mut records);
        let result = tokio::time::timeout(limit, order).await;
        // Whatever came of it.
        if let Some(records) = &mut records {
            records.remove_all().await;
        }
        match result.unwrap_or(Err(AcmeError::Timeout(limit))) {
            Ok(()) => {
                tls.acme.issued.fetch_add(1, Ordering::Relaxed);
                tracing::info!(%names, "certificate received");
                self.failures = 0;
                self.not_before = Some(Instant::now() + self.every * BETWEEN);
                tls.check_files(cfg).await;
                true
            }
            Err(e) => {
                tls.acme.failed.fetch_add(1, Ordering::Relaxed);
                let wait = retry_after(self.every, self.failures);
                self.failures = self.failures.saturating_add(1);
                self.not_before = Some(Instant::now() + wait);
                tracing::warn!(%names, error = %reason(&e), retry_in_s = wait.as_secs(), "could not get a certificate; the one in use, if any, stays");
                false
            }
        }
    }

    /// Whether `c` is to be renewed now.
    async fn is_due(&mut self, c: &Certificate) -> bool {
        let (from, to) = c.validity();
        let life = to.duration_since(from).unwrap_or_default();
        let renewal = match &mut self.renewal {
            Some(r) if r.certificate == *c.first() => r,
            other => other.insert(Renewal {
                certificate: c.first().clone(),
                // Without advice from the authority: after two thirds of its life.
                at: from + life * 2 / 3 + (life / 30).mul_f64(random()),
                window: None,
                ask_again: Instant::now(),
            }),
        };
        if Instant::now() >= renewal.ask_again {
            let asked = tokio::time::timeout(POLL_TIME, advice(&self.acme, c)).await;
            let again = match asked.unwrap_or(Err(AcmeError::Timeout(POLL_TIME))) {
                Ok((window, again)) => {
                    if renewal.window != Some(window) {
                        renewal.window = Some(window);
                        renewal.at = within(window, to - life / 10);
                    }
                    again
                }
                Err(e) => {
                    tracing::debug!(error = %reason(&e), "the certificate authority doesn't say when to renew");
                    ASK_AGAIN.0 * 6
                }
            };
            renewal.ask_again = Instant::now() + again.clamp(ASK_AGAIN.0, ASK_AGAIN.1);
        }
        SystemTime::now() >= renewal.at
    }
}

/// A random time in `window`, so that not everyone comes at once; `last` at the latest.
fn within((start, end): (SystemTime, SystemTime), last: SystemTime) -> SystemTime {
    let length = end.duration_since(start).unwrap_or_default();
    (start + length.mul_f64(random())).min(last)
}

/// From 0 to 1.
fn random() -> f64 {
    let mut bytes = [0; 4];
    // Without randomness TLS doesn't work either; the time is then just not spread.
    let _ = super::crypto_provider().secure_random.fill(&mut bytes);
    f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX)
}

fn retry_after(every: Duration, failures: u32) -> Duration {
    let wait = every * FIRST_RETRY;
    wait.saturating_mul(1 << failures.min(20)).min(MAX_RETRY)
}

/// The whole reason on one line, without control characters.
fn reason(e: &AcmeError) -> String {
    let text = crate::error_chain(e);
    let clean = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().map(clean).take(MAX_REASON).collect()
}

/// Runs `f` off the runtime's threads: a file system can hang.
async fn on_disk<T: Send + 'static>(
    path: PathBuf,
    f: impl FnOnce(&std::path::Path) -> std::io::Result<T> + Send + 'static,
) -> Result<T, AcmeError> {
    let shown = path.clone();
    tokio::task::spawn_blocking(move || f(&path))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)))
        .map_err(|source| AcmeError::Storage {
            path: shown,
            user: user(),
            source,
        })
}

/// The account there is, if any.
async fn stored_account(acme: &AcmeConfig) -> Result<Option<Account>, AcmeError> {
    let text = on_disk(acme.account_file(), |p| match std::fs::read(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    })
    .await?;
    let Some(text) = text else { return Ok(None) };
    let Ok(credentials) = serde_json::from_slice::<AccountCredentials>(&text) else {
        tracing::warn!(file = %acme.account_file().display(), "not an ACME account; a new one is made");
        return Ok(None);
    };
    Ok(Some(client(acme)?.from_credentials(credentials).await?))
}

fn client(acme: &AcmeConfig) -> Result<instant_acme::AccountBuilder, AcmeError> {
    Ok(match &acme.ca_file {
        Some(roots) => Account::builder_with_root(roots)?,
        None => Account::builder()?,
    })
}

async fn account(acme: &AcmeConfig) -> Result<Account, AcmeError> {
    if let Some(account) = stored_account(acme).await? {
        return Ok(account);
    }
    let contact = acme.contact.as_ref().map(|c| format!("mailto:{c}"));
    let contact: Vec<&str> = contact.as_deref().into_iter().collect();
    let new = NewAccount {
        contact: &contact,
        terms_of_service_agreed: acme.accept_terms,
        only_return_existing: false,
    };
    let (account, credentials) = client(acme)?
        .create(&new, acme.directory.clone(), None)
        .await?;
    let text = serde_json::to_vec(&credentials).map_err(instant_acme::Error::from)?;
    on_disk(acme.account_file(), move |p| store::replace(p, &text)).await?;
    Ok(account)
}

type Window = (SystemTime, SystemTime);

/// When the authority wants `c` renewed (RFC 9773), and when to ask again.
async fn advice(acme: &AcmeConfig, c: &Certificate) -> Result<(Window, Duration), AcmeError> {
    let none = || AcmeError::Refused("no account or no certificate identifier".into());
    let id = CertificateIdentifier::try_from(c.first()).map_err(|_| none())?;
    let account = stored_account(acme).await?.ok_or_else(none)?;
    let (info, again) = account.renewal_info(&id).await?;
    let window = info.suggested_window;
    Ok(((window.start.into(), window.end.into()), again))
}

/// Orders a certificate and writes it, with its key, to its file.
async fn issue(
    tls: &Tls,
    acme: &AcmeConfig,
    outside: &Outside,
    replaces: Option<CertificateIdentifier<'_>>,
    records: &mut Option<Records>,
) -> Result<(), AcmeError> {
    // First: a certificate that can't be kept would only use up the authority's limits.
    on_disk(acme.folder(), store::prepare).await?;
    // Before the authority is asked, too: mistakes in the settings show at once.
    let records = match &acme.dns {
        Some(dns) => {
            let file = acme.folder().join("dns-records.json");
            Some(records.insert(Records::new(dns, outside, file).await?))
        }
        None => None,
    };
    let account = account(acme).await?;
    let names: Vec<_> = acme.domains.iter().cloned().map(Identifier::Dns).collect();
    let plain = NewOrder::new(&names);
    let mut placed = match replaces {
        Some(old) => {
            account
                .new_order(&NewOrder::new(&names).replaces(old))
                .await
        }
        None => account.new_order(&plain).await,
    };
    // Replaced already, by a certificate that we stopped before saving.
    if placed.as_ref().is_err_and(|e| is(e, ":alreadyReplaced")) {
        placed = account.new_order(&plain).await;
    }
    let mut order = match placed {
        Ok(order) => order,
        Err(e) => {
            if is(&e, ":accountDoesNotExist") {
                tracing::warn!(
                    "the certificate authority doesn't know our account any more; a new one is made next time"
                );
                on_disk(acme.account_file(), |p| std::fs::remove_file(p)).await?;
            }
            return Err(e.into());
        }
    };
    let answering = Answering(Arc::clone(&tls.challenges));
    if let Some(records) = records {
        // All at once: the name servers need the same time for one as for many.
        set_records(&mut order, records).await?;
        records.spread().await?;
    }
    answer(&mut order, acme.challenge, &answering).await?;
    let patience = RetryPolicy::new().timeout(POLL_TIME);
    if order.poll_ready(&patience).await? != OrderStatus::Ready {
        return Err(AcmeError::Refused(refusal(&mut order).await));
    }
    drop(answering);

    let key = rcgen::KeyPair::generate()?;
    let mut request = rcgen::CertificateParams::new(acme.domains.clone())?;
    request.distinguished_name = rcgen::DistinguishedName::new();
    let request = request.serialize_request(&key)?;
    order.finalize_csr(request.der()).await?;
    let chain = order.poll_certificate(&patience).await?;

    let pem = format!("{}\n{}", chain.trim_end(), key.serialize_pem());
    let made = Certificate::from_pem(&acme.files(), pem.as_bytes(), pem.as_bytes(), 0)?;
    if let Some(d) = acme.domains.iter().find(|d| !made.names().contains(d)) {
        return Err(AcmeError::Refused(format!(
            "the certificate is not for {d}"
        )));
    }
    on_disk(acme.certificate_file(), move |p| {
        store::replace(p, pem.as_bytes())
    })
    .await
}

/// Whether the authority gave this reason.
fn is(e: &instant_acme::Error, reason: &str) -> bool {
    matches!(e, instant_acme::Error::Api(p)
        if p.r#type.as_deref().is_some_and(|t| t.ends_with(reason)))
}

/// Sets a DNS record for each name that is still to be proved.
async fn set_records(order: &mut Order, records: &mut Records) -> Result<(), AcmeError> {
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization?;
        if authorization.status != AuthorizationStatus::Pending {
            continue;
        }
        // The same for a name and its wildcard; each gets a record of its own.
        let name = authorization.identifier().to_string();
        let Some(challenge) = authorization.challenge(ChallengeType::Dns01) else {
            // Reported by `answer`.
            continue;
        };
        let text = challenge.key_authorization().dns_value();
        let host = name.strip_prefix("*.").unwrap_or(&name);
        records.place(host, &text).await?;
    }
    Ok(())
}

/// Prepares the answer for each name and tells the authority to look.
async fn answer(
    order: &mut Order,
    kind: AcmeChallenge,
    answering: &Answering,
) -> Result<(), AcmeError> {
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization?;
        match authorization.status {
            AuthorizationStatus::Pending => {}
            // From an order not long ago.
            AuthorizationStatus::Valid => continue,
            other => {
                let name = authorization.identifier();
                return Err(AcmeError::Refused(format!("{name}: {other:?}")));
            }
        }
        let name = authorization.identifier().to_string();
        let wanted = match kind {
            AcmeChallenge::Http01 => ChallengeType::Http01,
            AcmeChallenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
            AcmeChallenge::Dns01 => ChallengeType::Dns01,
        };
        let Some(mut challenge) = authorization.challenge(wanted) else {
            let text = format!("{name}: this authority doesn't offer the configured challenge");
            return Err(AcmeError::Refused(text));
        };
        let key = challenge.key_authorization();
        match kind {
            AcmeChallenge::Http01 => answering.text(&challenge.token, key.as_str()),
            AcmeChallenge::TlsAlpn01 => {
                let digest = key.digest();
                let digest = <&[u8; 32]>::try_from(digest.as_ref())
                    .map_err(|_| AcmeError::Refused("not a SHA-256 digest".into()))?;
                answering.certificate(&name, proof(&name, digest)?);
            }
            // It is there already.
            AcmeChallenge::Dns01 => {}
        }
        challenge.set_ready().await?;
    }
    Ok(())
}

/// Why the authority didn't accept our answers, by name.
async fn refusal(order: &mut Order) -> String {
    let mut out = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authorization)) = authorizations.next().await {
        let Ok(state) = authorization.refresh().await else {
            continue;
        };
        for problem in state.challenges.iter().filter_map(|c| c.error.as_ref()) {
            let detail = problem.detail.as_deref().unwrap_or("no reason given");
            out.push(format!("{}: {detail}", state.identifier()));
        }
    }
    if out.is_empty() {
        out.push("the certificate authority refused the order".into());
    }
    out.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(24 * 3600);

    #[test]
    fn waits_double_up_to_a_day() {
        let every = super::super::CHECK_FILES_EVERY;
        let minutes = |n| retry_after(every, n).as_secs() / 60;
        assert_eq!([minutes(0), minutes(1), minutes(4)], [5, 10, 80]);
        assert_eq!(retry_after(every, 9), DAY);
        assert_eq!(retry_after(every, u32::MAX), DAY);
    }

    #[test]
    fn renewal_is_in_the_window_and_before_the_end() {
        let start = SystemTime::now();
        for _ in 0..100 {
            let at = within((start, start + DAY), start + 9 * DAY);
            assert!(at >= start && at <= start + DAY);
        }
        // A window after the end, or upside down.
        let last = start + DAY;
        assert_eq!(within((start + 5 * DAY, start + 6 * DAY), last), last);
        assert_eq!(within((start, start - DAY), last), start);
    }

    #[test]
    fn a_reason_is_one_clean_line() {
        let e = AcmeError::Refused(format!("a\n\x1b[31mb{}", "x".repeat(5000)));
        let r = reason(&e);
        assert!(r.starts_with("a  [31mb") && r.len() == MAX_REASON, "{r}");
    }
}
