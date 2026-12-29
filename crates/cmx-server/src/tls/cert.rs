//! Certificates from PEM files: loading, checking, and choosing one for a client.

use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use cmx_core::config::{CertificateFiles, Config, TlsConfig};
use rustls::SignatureAlgorithm;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use thiserror::Error;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Far more than any chain needs; a wrong path (a log, a device) isn't read to its end.
const MAX_FILE: u64 = 1024 * 1024;
/// From when on `check-config` and the log warn about a certificate that is about to expire.
const EXPIRES_SOON: Duration = Duration::from_secs(7 * 24 * 3600);

/// Why a certificate can't be used. Never quotes what is in a file: it may be the key.
#[derive(Debug, Error)]
pub enum CertError {
    /// The file can't be read.
    #[error("cannot read {} as user {user}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Who tried.
        user: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The file's contents are of no use.
    #[error("{}: {why}", .path.display())]
    Bad {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        why: String,
    },
    /// Certificate and key are not a pair.
    #[error("{} and {}: {why}", .cert.display(), .key.display())]
    Mismatch {
        /// The certificate file.
        cert: PathBuf,
        /// The key file.
        key: PathBuf,
        /// What to do about it.
        why: &'static str,
    },
}

/// Something about a usable certificate that needs attention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertWarning {
    /// Clients refuse it.
    Expired { cert: PathBuf },
    /// Clients will refuse it soon.
    ExpiresSoon { cert: PathBuf, days: u64 },
    /// Clients refuse it until then (or this machine's clock is wrong).
    NotYetValid { cert: PathBuf },
    /// Signing with it is slow.
    Rsa { cert: PathBuf },
    /// Every user of the machine can read the key.
    KeyReadableByAll { key: PathBuf },
}

impl fmt::Display for CertWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired { cert } => write!(
                f,
                "certificate {} has expired: clients refuse it",
                cert.display()
            ),
            Self::ExpiresSoon { cert, days: 0 } => write!(
                f,
                "certificate {} expires in less than a day",
                cert.display()
            ),
            Self::ExpiresSoon { cert, days } => {
                write!(f, "certificate {} expires in {days} day(s)", cert.display())
            }
            Self::NotYetValid { cert } => write!(
                f,
                "certificate {} is not valid yet: clients refuse it (is the clock right?)",
                cert.display()
            ),
            Self::Rsa { cert } => write!(
                f,
                "certificate {} has an RSA key: every new connection costs many times more CPU than with an ECDSA one",
                cert.display()
            ),
            Self::KeyReadableByAll { key } => write!(
                f,
                "every user of this machine can read the private key {} (chmod o-r)",
                key.display()
            ),
        }
    }
}

/// One certificate with its key, checked.
pub struct Certificate {
    files: CertificateFiles,
    names: Vec<String>,
    /// Seconds since 1970.
    not_before: i64,
    not_after: i64,
    key_readable_by_all: bool,
    pair: Arc<CertifiedKey>,
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("files", &self.files)
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

impl Certificate {
    /// Reads and checks one pair of files.
    pub fn load(files: &CertificateFiles) -> Result<Self, CertError> {
        let (cert_pem, _) = read(&files.cert)?;
        let (key_pem, key_mode) = read(&files.key)?;
        Self::from_pem(files, &cert_pem, &key_pem, key_mode)
    }

    pub(super) fn from_pem(
        files: &CertificateFiles,
        cert_pem: &[u8],
        key_pem: &[u8],
        key_mode: u32,
    ) -> Result<Self, CertError> {
        let bad = |path: &Path, why: &str| CertError::Bad {
            path: path.to_owned(),
            why: why.to_owned(),
        };
        let chain = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| bad(&files.cert, pem_problem(&e)))?;
        let Some(first) = chain.first() else {
            return Err(bad(&files.cert, "there is no certificate in this file"));
        };
        let (names, not_before, not_after) =
            describe(first).map_err(|why| bad(&files.cert, why))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
            let encrypted = |l: &[u8]| l.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY");
            let why = match e {
                pem::Error::NoItemsFound if key_pem.split(|b| *b == b'\n').any(encrypted) => {
                    "the private key is protected by a passphrase; store it without one"
                }
                pem::Error::NoItemsFound => "there is no private key in this file",
                e => pem_problem(&e),
            };
            bad(&files.key, why)
        })?;
        let key = super::crypto_provider()
            .key_provider
            .load_private_key(key)
            .map_err(|_| bad(&files.key, "this kind of private key can't be used"))?;
        // Moves the chain in; the order matters below.
        let pair = CertifiedKey::new(chain, key);
        if pair.keys_match().is_err() {
            let elsewhere = pair.cert.iter().skip(1).any(|c| {
                CertifiedKey::new(vec![c.clone()], Arc::clone(&pair.key))
                    .keys_match()
                    .is_ok()
            });
            return Err(CertError::Mismatch {
                cert: files.cert.clone(),
                key: files.key.clone(),
                why: if elsewhere {
                    "the server's own certificate must be the first in the file, before the intermediate ones"
                } else {
                    "the private key doesn't belong to this certificate"
                },
            });
        }
        Ok(Self {
            files: files.clone(),
            names,
            not_before,
            not_after,
            key_readable_by_all: key_mode & 0o004 != 0,
            pair: Arc::new(pair),
        })
    }

    /// The files it came from.
    pub fn files(&self) -> &CertificateFiles {
        &self.files
    }

    /// The host names (lower case, wildcards as `*.example.com`) and IP addresses it is for.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Writes to the log that it is used from now on, and what needs attention.
    pub(crate) fn log(&self) {
        tracing::info!(cert = %self.files.cert.display(), names = %self.names.join(", "), "certificate loaded");
        for w in self.warnings(SystemTime::now()) {
            tracing::warn!("{w}");
        }
    }

    /// What `rustls` needs of it.
    pub(super) fn pair(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.pair)
    }

    /// The certificate itself, without its chain.
    pub(super) fn first(&self) -> &CertificateDer<'static> {
        // There is one: `from_pem` checks it.
        &self.pair.cert[0]
    }

    /// From when until when it is valid.
    pub(super) fn validity(&self) -> (SystemTime, SystemTime) {
        let at = |s: i64| SystemTime::UNIX_EPOCH + Duration::from_secs(s.max(0).unsigned_abs());
        (at(self.not_before), at(self.not_after))
    }

    /// When it expires, in seconds since 1970.
    pub fn not_after(&self) -> i64 {
        self.not_after
    }

    /// What needs attention at `now`.
    pub fn warnings(&self, now: SystemTime) -> Vec<CertWarning> {
        let now = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let cert = || self.files.cert.clone();
        let mut out = Vec::new();
        // A negative time left: expired.
        match u64::try_from(self.not_after.saturating_sub(now)) {
            Err(_) => out.push(CertWarning::Expired { cert: cert() }),
            Ok(left) if left < EXPIRES_SOON.as_secs() => out.push(CertWarning::ExpiresSoon {
                cert: cert(),
                days: left / (24 * 3600),
            }),
            Ok(_) => {}
        }
        if now < self.not_before {
            out.push(CertWarning::NotYetValid { cert: cert() });
        }
        if self.pair.key.algorithm() == SignatureAlgorithm::RSA {
            out.push(CertWarning::Rsa { cert: cert() });
        }
        if self.key_readable_by_all {
            out.push(CertWarning::KeyReadableByAll {
                key: self.files.key.clone(),
            });
        }
        out
    }
}

/// What [`Certificates::reread`] found.
#[derive(Debug)]
pub(crate) struct Reread {
    pub(crate) certificates: Certificates,
    /// The ones that are not the same as before.
    pub(crate) fresh: Vec<Arc<Certificate>>,
    /// Files that can't be used now, by their certificate file; the pair in use stays.
    pub(crate) faults: Vec<(PathBuf, CertError)>,
}

/// Every certificate of the config, and which one a client gets.
#[derive(Debug, Default)]
pub struct Certificates {
    list: Vec<Arc<Certificate>>,
    /// Host name to index in `list`; wildcards under what follows their `*.`.
    exact: HashMap<String, usize>,
    wildcard: HashMap<String, usize>,
}

impl Certificates {
    /// Loads what `cfg` needs: nothing if no listener has `tls`. The first certificate that can't
    /// be used is the error.
    pub fn for_config(cfg: &Config) -> Result<Self, CertError> {
        if cfg.uses_tls() {
            Self::default().reread(&cfg.tls).map(|r| r.certificates)
        } else {
            Ok(Self::default())
        }
    }

    /// Reads the files of `cfg` again. A pair that is in use here stays if its files can't be used
    /// now; any other makes this fail.
    pub(crate) fn reread(&self, cfg: &TlsConfig) -> Result<Reread, CertError> {
        let mut list = Vec::with_capacity(cfg.certificates.len());
        let (mut fresh, mut faults) = (Vec::new(), Vec::new());
        for files in &cfg.certificates {
            let old = self.list.iter().find(|c| c.files == *files);
            let now = match (Certificate::load(files), old) {
                // The key belongs to the certificate, so it is the same one too.
                (Ok(new), Some(old)) if new.pair.cert == old.pair.cert => Arc::clone(old),
                (Ok(new), _) => {
                    let new = Arc::new(new);
                    fresh.push(Arc::clone(&new));
                    new
                }
                (Err(e), Some(old)) => {
                    faults.push((files.cert.clone(), e));
                    Arc::clone(old)
                }
                (Err(e), None) => return Err(e),
            };
            list.push(now);
        }
        // Not there before the first one is issued, and never a reason not to start: a new one can
        // be had.
        if let Some(files) = cfg.acme.as_ref().map(|a| a.files()) {
            let old = self.list.iter().find(|c| c.files == files);
            match (Certificate::load(&files), old) {
                (Ok(new), Some(old)) if new.pair.cert == old.pair.cert => {
                    list.push(Arc::clone(old));
                }
                (Ok(new), _) => {
                    let new = Arc::new(new);
                    fresh.push(Arc::clone(&new));
                    list.push(new);
                }
                (Err(CertError::Read { source, .. }), None)
                    if source.kind() == std::io::ErrorKind::NotFound => {}
                (Err(e), old) => {
                    faults.push((files.cert.clone(), e));
                    list.extend(old.cloned());
                }
            }
        }
        Ok(Reread {
            certificates: Self::new(list),
            fresh,
            faults,
        })
    }

    /// In the order of the config: the first one with a name gets its clients.
    pub fn new(list: Vec<Arc<Certificate>>) -> Self {
        let mut exact = HashMap::new();
        let mut wildcard = HashMap::new();
        for (i, c) in list.iter().enumerate() {
            for name in &c.names {
                match name.strip_prefix("*.") {
                    Some(rest) => wildcard.entry(rest.to_owned()).or_insert(i),
                    None => exact.entry(name.clone()).or_insert(i),
                };
            }
        }
        Self {
            list,
            exact,
            wildcard,
        }
    }

    /// The certificates, in the order of the config.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Certificate>> {
        self.list.iter()
    }

    /// True if a certificate is for `name`, a host name or an IP address.
    pub fn covers(&self, name: &str) -> bool {
        self.named(name).is_some()
    }

    /// The certificate for a client that asked for `name`: one with exactly that name, else one
    /// with a wildcard for it (which stands for one label), else the first.
    pub fn pick(&self, name: Option<&str>) -> Option<&Arc<Certificate>> {
        self.list.get(name.and_then(|n| self.named(n)).unwrap_or(0))
    }

    /// The place in the list of the certificate for `name`.
    fn named(&self, name: &str) -> Option<usize> {
        let name = name.to_ascii_lowercase();
        let wildcard = || self.wildcard.get(name.split_once('.')?.1);
        self.exact.get(&name).or_else(wildcard).copied()
    }
}

/// The contents and the permissions of a file.
fn read(path: &Path) -> Result<(Vec<u8>, u32), CertError> {
    let failed = |source| CertError::Read {
        path: path.to_owned(),
        user: user(),
        source,
    };
    let bad = |why: &str| CertError::Bad {
        path: path.to_owned(),
        why: why.to_owned(),
    };
    // Before opening it: opening a FIFO would wait for its writer.
    if !std::fs::metadata(path).map_err(failed)?.is_file() {
        return Err(bad("not a file"));
    }
    let file = std::fs::File::open(path).map_err(failed)?;
    let mode = file.metadata().map_err(failed)?.permissions().mode();
    let mut data = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(failed)?;
    if data.is_empty() {
        return Err(bad("the file is empty"));
    }
    if data.len() as u64 > MAX_FILE {
        return Err(bad("too large for a PEM file"));
    }
    Ok((data, mode))
}

/// Who this process runs as, for messages: systemd sets `USER` also for a `DynamicUser=`, which is
/// in no file.
pub(super) fn user() -> String {
    let uid = std::fs::metadata("/proc/self").map_or(0, |m| m.uid());
    match std::env::var("USER") {
        Ok(name) if uid != 0 && !name.is_empty() => format!("{name} (uid {uid})"),
        _ => format!("uid {uid}"),
    }
}

/// Without the detail `rustls` gives, which quotes the file.
fn pem_problem(e: &pem::Error) -> &'static str {
    match e {
        pem::Error::MissingSectionEnd { .. } => {
            "the file ends in the middle of a PEM section (still being written?)"
        }
        _ => "not a valid PEM file",
    }
}

/// Names and validity (seconds since 1970) of a certificate.
fn describe(der: &CertificateDer<'_>) -> Result<(Vec<String>, i64, i64), &'static str> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|_| "the first certificate can't be read")?;
    let names: Vec<String> = cert
        .subject_alternative_name()
        .map_err(|_| "the names in the certificate can't be read")?
        .map(|san| san.value.general_names.iter().filter_map(name).collect())
        .unwrap_or_default();
    if names.is_empty() {
        // The common name doesn't count: clients have stopped looking at it.
        return Err("the certificate has no host name or IP address (subjectAltName)");
    }
    let valid = cert.validity();
    Ok((
        names,
        valid.not_before.timestamp(),
        valid.not_after.timestamp(),
    ))
}

fn name(n: &GeneralName<'_>) -> Option<String> {
    match n {
        GeneralName::DNSName(n) => Some(n.to_ascii_lowercase()),
        GeneralName::IPAddress(b) => <[u8; 4]>::try_from(*b)
            .map(|b| std::net::IpAddr::from(b).to_string())
            .or_else(|_| <[u8; 16]>::try_from(*b).map(|b| std::net::IpAddr::from(b).to_string()))
            .ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    use super::*;

    const DAY: i64 = 24 * 3600;

    fn files() -> CertificateFiles {
        CertificateFiles {
            cert: "/tls/cert.pem".into(),
            key: "/tls/key.pem".into(),
        }
    }

    fn params(names: &[&str]) -> CertificateParams {
        CertificateParams::new(names.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap()
    }

    fn pem_of(names: &[&str]) -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let cert = params(names).self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn load(cert: &str, key: &str) -> Result<Certificate, CertError> {
        Certificate::from_pem(&files(), cert.as_bytes(), key.as_bytes(), 0o600)
    }

    fn why(cert: &str, key: &str) -> String {
        load(cert, key).unwrap_err().to_string()
    }

    fn at(secs: i64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs.try_into().unwrap())
    }

    #[test]
    fn names_come_from_the_certificate() {
        let (cert, key) = pem_of(&[
            "Radio.Example.com",
            "*.example.org",
            "192.0.2.7",
            "2001:db8::1",
        ]);
        let c = load(&cert, &key).unwrap();
        assert_eq!(
            c.names(),
            [
                "radio.example.com",
                "*.example.org",
                "192.0.2.7",
                "2001:db8::1"
            ]
        );
        let (cert, key) = pem_of(&[]);
        assert!(why(&cert, &key).contains("no host name"));
    }

    #[test]
    fn the_name_picks_exact_then_wildcard_then_the_first() {
        let all = [
            &["first.example.com"][..],
            &["*.example.com", "example.com"],
            &["radio.example.com", "first.example.com"],
        ];
        let certs = Certificates::new(
            all.iter()
                .map(|names| {
                    let (cert, key) = pem_of(names);
                    Arc::new(load(&cert, &key).unwrap())
                })
                .collect(),
        );
        let index = |name: Option<&str>| {
            let picked = certs.pick(name).unwrap();
            certs.iter().position(|c| Arc::ptr_eq(c, picked)).unwrap()
        };
        for (name, want) in [
            ("radio.example.com", 2),
            ("RADIO.example.com", 2),
            ("other.example.com", 1),
            ("example.com", 1),
            // In two certificates: the first block that has it.
            ("first.example.com", 0),
            // A wildcard is one label.
            ("a.b.example.com", 0),
            ("unknown.test", 0),
            ("com", 0),
            ("", 0),
        ] {
            assert_eq!(index(Some(name)), want, "{name}");
        }
        assert_eq!(index(None), 0);
        assert!(Certificates::default().pick(Some("a.test")).is_none());
    }

    #[test]
    fn a_chain_must_start_with_the_servers_certificate() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = params(&["ca.example.com"]);
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let key = KeyPair::generate().unwrap();
        let leaf = params(&["radio.example.com"])
            .signed_by(&key, &Issuer::new(ca, ca_key))
            .unwrap()
            .pem();
        let key = key.serialize_pem();
        let c = load(&format!("{leaf}{ca_pem}"), &key).unwrap();
        assert_eq!(c.pair.cert.len(), 2);
        assert_eq!(c.names(), ["radio.example.com"]);
        let wrong = why(&format!("{ca_pem}{leaf}"), &key);
        assert!(wrong.contains("must be the first"), "{wrong}");
    }

    #[test]
    fn unusable_files_are_refused_and_never_quoted() {
        let (cert, key) = pem_of(&["a.example.com"]);
        let (_, other) = pem_of(&["a.example.com"]);
        let body = key.lines().nth(1).unwrap();
        let half = |s: &str| s[..s.len() / 2].to_owned();
        let not_pem = "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n";
        let not_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let not_key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let locked = key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        let broken = key.replacen(body, &format!("!{body}"), 1);
        for (c, k, want) in [
            (cert.as_str(), other.as_str(), "doesn't belong"),
            (&half(&cert), &key, "still being written"),
            (&cert, &half(&key), "still being written"),
            (&key, &key, "no certificate in this file"),
            (&cert, &cert, "no private key in this file"),
            ("hello\n", &key, "no certificate in this file"),
            (not_pem, &key, "not a valid PEM file"),
            (not_der, &key, "can't be read"),
            (&cert, not_key, "can't be used"),
            (&cert, &locked, "passphrase"),
            (&cert, &broken, "not a valid PEM file"),
        ] {
            let error = load(c, k).unwrap_err();
            let shown = format!("{error} {error:?}");
            assert!(shown.contains(want), "{want:?} in {shown}");
            assert!(shown.contains("/tls/"), "names the file: {shown}");
            assert!(!shown.contains(&body[..12]), "{shown}");
        }
        // Certificate and key in one file is fine; debug output has no key either.
        let both = format!("{key}{cert}");
        let shown = format!("{:?}", load(&both, &both).unwrap());
        assert!(
            shown.contains("a.example.com") && !shown.contains("pair"),
            "{shown}"
        );
    }

    #[test]
    fn warns_about_dates_rsa_and_open_keys() {
        let key = KeyPair::generate().unwrap();
        let mut p = params(&["a.example.com"]);
        p.not_before = rcgen::date_time_ymd(2030, 1, 1);
        p.not_after = rcgen::date_time_ymd(2030, 3, 1);
        let cert = p.self_signed(&key).unwrap().pem();
        let c = load(&cert, &key.serialize_pem()).unwrap();
        let path = || PathBuf::from("/tls/cert.pem");
        let end = c.not_after();
        for (now, want) in [
            (end - 30 * DAY, vec![]),
            (end - 7 * DAY, vec![]),
            (
                end - 7 * DAY + 1,
                vec![CertWarning::ExpiresSoon {
                    cert: path(),
                    days: 6,
                }],
            ),
            (
                end - 60,
                vec![CertWarning::ExpiresSoon {
                    cert: path(),
                    days: 0,
                }],
            ),
            (end + 1, vec![CertWarning::Expired { cert: path() }]),
            (
                c.not_before - 1,
                vec![CertWarning::NotYetValid { cert: path() }],
            ),
        ] {
            assert_eq!(c.warnings(at(now)), want, "{now}");
        }

        let rsa = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let cert = params(&["a.example.com"]).self_signed(&rsa).unwrap().pem();
        let pem = rsa.serialize_pem();
        let c = Certificate::from_pem(&files(), cert.as_bytes(), pem.as_bytes(), 0o644).unwrap();
        let found = c.warnings(at(2_000_000_000));
        assert!(
            found.contains(&CertWarning::Rsa { cert: path() }),
            "{found:?}"
        );
        let open = CertWarning::KeyReadableByAll {
            key: "/tls/key.pem".into(),
        };
        assert!(found.contains(&open), "{found:?}");
    }

    #[test]
    fn files_that_cannot_be_read_are_named() {
        let dir = std::env::temp_dir().join(format!("cmx-cert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = pem_of(&["a.example.com"]);
        let files = CertificateFiles {
            cert: dir.join("cert.pem"),
            key: dir.join("key.pem"),
        };
        std::fs::write(&files.cert, &cert).unwrap();
        let missing = Certificate::load(&files).unwrap_err();
        assert!(matches!(missing, CertError::Read { .. }), "{missing}");
        let text = missing.to_string();
        assert!(text.contains("key.pem") && text.contains("uid "), "{text}");
        std::fs::write(&files.key, "").unwrap();
        let empty = Certificate::load(&files).unwrap_err().to_string();
        assert!(empty.contains("empty"), "{empty}");
        std::fs::write(&files.key, vec![b'x'; 1024 * 1024 + 1]).unwrap();
        let large = Certificate::load(&files).unwrap_err().to_string();
        assert!(large.contains("too large"), "{large}");
        std::fs::write(&files.key, &key).unwrap();
        assert_eq!(
            Certificate::load(&files).unwrap().names(),
            ["a.example.com"]
        );
        let folder = CertificateFiles {
            cert: dir.clone(),
            key: files.key,
        };
        let e = Certificate::load(&folder).unwrap_err().to_string();
        assert!(e.contains("not a file"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
