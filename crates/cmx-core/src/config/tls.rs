//! `[tls]`: certificates for the listeners with `tls`. Only what the
//! file says; the certificates themselves are read by `cmx-server`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::units::Duration;

/// The oldest TLS version a client may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MinTls {
    /// TLS 1.2 and 1.3.
    #[default]
    #[serde(rename = "1.2")]
    V1_2,
    /// TLS 1.3 only.
    #[serde(rename = "1.3")]
    V1_3,
}

/// `[tls]`: what every TLS listener shares.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// The oldest TLS version a client may use.
    #[serde(default)]
    pub min_tls: MinTls,
    /// The port clients reach HTTPS on, for redirects, if it is not the listener's own: behind a
    /// router or a proxy that does the TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
    /// Host names whose browsers are told to use HTTPS only from then on, on every port, and for how
    /// long (`Strict-Transport-Security`). `"0s"` takes it back.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hsts: BTreeMap<String, Duration>,
    /// A certificate that is requested and renewed automatically. It comes after the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme: Option<AcmeConfig>,
    /// The certificates; the first one answers clients that ask for none of the names.
    #[serde(default, rename = "certificate", skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<CertificateFiles>,
}

/// One `[[tls.certificate]]` block. The host names come from the certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateFiles {
    /// PEM file with the server's certificate first, then the intermediate ones.
    pub cert: PathBuf,
    /// PEM file with its private key.
    pub key: PathBuf,
}

/// `[tls.acme]`: one certificate, for all `domains`, from an ACME certificate authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// The host names it is for. They must lead to this server from the internet.
    pub domains: Vec<String>,
    /// An e-mail address for the authority, given when the account is made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// How the authority checks that the names are ours.
    #[serde(default)]
    pub challenge: AcmeChallenge,
    /// The authority's directory URL.
    #[serde(default = "lets_encrypt")]
    pub directory: String,
    /// Agrees to the authority's terms of service. Has to be `true`.
    #[serde(default)]
    pub accept_terms: bool,
    /// Where the account and the certificate are kept, in a folder for each authority.
    #[serde(default = "acme_storage")]
    pub storage: PathBuf,
    /// PEM file with the root certificate of a private authority's own HTTPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

/// How a certificate authority checks a host name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AcmeChallenge {
    /// By a request to port 80.
    #[default]
    #[serde(rename = "http-01")]
    Http01,
    /// By a TLS handshake on port 443.
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
}

fn lets_encrypt() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_owned()
}

fn acme_storage() -> PathBuf {
    "/var/lib/castomatrix/acme".into()
}

/// The most names Let's Encrypt puts in one certificate.
const MAX_DOMAINS: usize = 100;

impl AcmeConfig {
    /// The folder for this authority: a test certificate never stands in for a real one.
    pub fn folder(&self) -> PathBuf {
        let url = self.directory.trim_start_matches("https://");
        let safe = |c: char| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '-'
            }
        };
        self.storage.join(url.chars().map(safe).collect::<String>())
    }

    /// The account's credentials.
    pub fn account_file(&self) -> PathBuf {
        self.folder().join("account.json")
    }

    /// The certificate, its chain and its key, in one file so that they are replaced together.
    pub fn certificate_file(&self) -> PathBuf {
        self.folder().join("certificate.pem")
    }

    /// [`AcmeConfig::certificate_file`] as a pair of files.
    pub fn files(&self) -> CertificateFiles {
        CertificateFiles {
            cert: self.certificate_file(),
            key: self.certificate_file(),
        }
    }

    fn problem(&self) -> Option<String> {
        let first = self.domains.iter().enumerate();
        let mut repeated = first.filter(|(i, d)| self.domains[..*i].contains(d));
        Some(if self.domains.is_empty() {
            "domains must name at least one host".to_owned()
        } else if self.domains.len() > MAX_DOMAINS {
            format!("domains can have at most {MAX_DOMAINS} names")
        } else if let Some((_, d)) = repeated.next() {
            format!("{d} is listed twice in domains")
        } else if !self.accept_terms {
            "set accept_terms = true to agree to the terms of service of the certificate authority"
                .to_owned()
        } else if !self.directory.starts_with("https://")
            || self.directory.len() > 200
            || !self.directory.bytes().all(|b| b.is_ascii_graphic())
        {
            "directory must be an https:// URL".to_owned()
        } else if self.contact.as_ref().is_some_and(|c| {
            !c.contains('@') || !c.bytes().all(|b| b.is_ascii_graphic() && b != b',')
        }) {
            "contact must be one e-mail address".to_owned()
        } else if !self.storage.is_absolute() {
            "storage must be an absolute path".to_owned()
        } else {
            return None;
        })
    }
}

impl TlsConfig {
    pub(super) fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// What is wrong with the values themselves, whatever is in the files.
    pub(super) fn problem(&self) -> Option<String> {
        if self.public_port == Some(0) {
            return Some("tls.public_port must not be 0".to_owned());
        }
        if let Some(why) = self.acme.as_ref().and_then(AcmeConfig::problem) {
            return Some(format!("tls.acme: {why}"));
        }
        for (i, c) in self.certificates.iter().enumerate() {
            for (field, path) in [("cert", &c.cert), ("key", &c.key)] {
                if let Some(why) = not_a_path(path) {
                    // Never quoted: it may be the key itself.
                    return Some(format!("tls.certificate[{i}]: {field} {why}"));
                }
            }
            if self.certificates[..i].iter().any(|o| o.cert == c.cert) {
                return Some(format!(
                    "tls.certificate[{i}]: {} is listed twice",
                    c.cert.display()
                ));
            }
        }
        None
    }
}

fn not_a_path(path: &Path) -> Option<&'static str> {
    let text = path.to_string_lossy();
    if text.is_empty() {
        Some("must name a file")
    } else if text.contains("-----") || text.contains(char::is_control) {
        Some("must be the path of a PEM file, not its contents")
    } else {
        None
    }
}
