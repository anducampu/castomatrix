//! `[tls]`: certificates for the listeners with `tls`. Only what the
//! file says; the certificates themselves are read by `cmx-server`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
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
    /// The host names it is for. They must lead to this server from the internet, except with
    /// `challenge = "dns-01"`, which also allows wildcards (`*.example.com`).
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
    /// For `challenge = "dns-01"`: who changes the zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
}

/// `[tls.acme.dns]`: how `TXT` records are set for the authority's checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    pub provider: DnsProvider,
    /// `cloudflare`: the environment variable with an API token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// `cloudflare`: the zone, so that the token doesn't need the permission to look for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    /// `rfc2136`: the zone's primary name server, `host` or `host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// `rfc2136`: the name of the key there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    /// `rfc2136`: the environment variable with the key's secret, in base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_secret_env: Option<String>,
    /// `rfc2136`: how the key signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<KeyAlgorithm>,
    /// The resolver that is asked where the zones are, instead of the system's: for a network whose
    /// own DNS shows these names differently from the internet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver: Option<SocketAddr>,
}

/// Who changes the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProvider {
    /// By its API.
    Cloudflare,
    /// Any name server that takes signed updates: BIND, Knot, PowerDNS, …
    Rfc2136,
}

/// How a key for `rfc2136` signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    #[default]
    #[serde(rename = "hmac-sha256")]
    Sha256,
    #[serde(rename = "hmac-sha384")]
    Sha384,
    #[serde(rename = "hmac-sha512")]
    Sha512,
}

impl DnsConfig {
    /// The variable with the secret.
    pub fn secret_env(&self) -> Option<&str> {
        match self.provider {
            DnsProvider::Cloudflare => self.token_env.as_deref(),
            DnsProvider::Rfc2136 => self.key_secret_env.as_deref(),
        }
    }

    fn problem(&self) -> Option<String> {
        let (needed, others): (&[_], &[_]) = match self.provider {
            DnsProvider::Cloudflare => (
                &[("token_env", self.token_env.is_some())],
                &[
                    ("server", self.server.is_some()),
                    ("key_name", self.key_name.is_some()),
                    ("key_secret_env", self.key_secret_env.is_some()),
                    ("key_algorithm", self.key_algorithm.is_some()),
                ],
            ),
            DnsProvider::Rfc2136 => (
                &[
                    ("server", self.server.is_some()),
                    ("key_name", self.key_name.is_some()),
                    ("key_secret_env", self.key_secret_env.is_some()),
                ],
                &[
                    ("token_env", self.token_env.is_some()),
                    ("zone_id", self.zone_id.is_some()),
                ],
            ),
        };
        if let Some((name, _)) = needed.iter().find(|(_, there)| !there) {
            return Some(format!("dns.{name} is needed for this provider"));
        }
        if let Some((name, _)) = others.iter().find(|(_, there)| *there) {
            return Some(format!("dns.{name} is not for this provider"));
        }
        // Never quoted: it may be the secret itself.
        if self.secret_env().is_some_and(|v| !super::is_env_name(v)) {
            return Some("dns: the value of token_env or key_secret_env is not an environment variable name (letters, digits and _, not starting with a digit)".into());
        }
        let hex = |z: &String| z.len() == 32 && z.bytes().all(|b| b.is_ascii_hexdigit());
        if self.zone_id.as_ref().is_some_and(|z| !hex(z)) {
            return Some("dns.zone_id must be the 32 characters that Cloudflare shows".into());
        }
        let name = |n: &String| {
            let known = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
            (1..=253).contains(&n.len()) && n.bytes().all(known)
        };
        if self.key_name.as_ref().is_some_and(|n| !name(n)) {
            return Some("dns.key_name must be a name, such as \"castomatrix\"".into());
        }
        if self.server.is_some() && self.server_address().is_none() {
            return Some(
                "dns.server must be a host name or an address, with :port if it isn't 53".into(),
            );
        }
        None
    }

    /// `server` as host and port.
    pub fn server_address(&self) -> Option<(String, u16)> {
        const PORT: u16 = 53;
        let text = self.server.as_deref()?;
        if let Ok(a) = text.parse::<SocketAddr>() {
            return (a.port() != 0).then(|| (a.ip().to_string(), a.port()));
        }
        if let Ok(ip) = text.parse::<std::net::IpAddr>() {
            return Some((ip.to_string(), PORT));
        }
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok().filter(|p| *p != 0)?),
            None => (text, PORT),
        };
        let host = super::net::normalize_hostname(host).filter(|h| !h.starts_with("*."))?;
        Some((host, port))
    }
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
    /// By a `TXT` record of the name: nothing has to reach this server.
    #[serde(rename = "dns-01")]
    Dns01,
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
        let wildcard = self.domains.iter().find(|d| d.starts_with("*."));
        // Let's Encrypt refuses a name that a wildcard beside it has already.
        let double = self.domains.iter().find(|d| {
            d.split_once('.').is_some_and(|(first, rest)| {
                first != "*" && self.domains.contains(&format!("*.{rest}"))
            })
        });
        let by_dns = self.challenge == AcmeChallenge::Dns01;
        Some(if self.domains.is_empty() {
            "domains must name at least one host".to_owned()
        } else if self.domains.len() > MAX_DOMAINS {
            format!("domains can have at most {MAX_DOMAINS} names")
        } else if let Some((_, d)) = repeated.next() {
            format!("{d} is listed twice in domains")
        } else if let Some(d) = wildcard.filter(|_| !by_dns) {
            format!("{d}: wildcards need challenge = \"dns-01\"")
        } else if let Some(d) = double {
            format!("{d} is in the wildcard beside it already; leave it out")
        } else if by_dns && self.dns.is_none() {
            "challenge = \"dns-01\" needs a [tls.acme.dns] block".to_owned()
        } else if !by_dns && self.dns.is_some() {
            "[tls.acme.dns] is for challenge = \"dns-01\"; add that, or remove the block".to_owned()
        } else if let Some(why) = self.dns.as_ref().and_then(DnsConfig::problem) {
            why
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

#[cfg(test)]
mod tests {
    use super::super::{Config, Warning};
    use super::*;

    const DNS: &str = "[[listen]]\naddress = \"127.0.0.1:0\"\ntls = \"on\"\n[tls.acme]\n\
                       domains = [\"a.test\", \"*.a.test\"]\nchallenge = \"dns-01\"\naccept_terms = true\n[tls.acme.dns]\n";

    #[test]
    fn dns_settings_are_read_and_written() {
        let text = format!(
            "{DNS}provider = \"rfc2136\"\nserver = \"NS1.a.test:5353\"\nkey_name = \"cmx\"\n\
             key_secret_env = \"KEY\"\nkey_algorithm = \"hmac-sha512\"\nresolver = \"127.0.0.1:53\"\n"
        );
        let cfg = Config::parse(&text).unwrap();
        let acme = cfg.tls.acme.clone().unwrap();
        let dns = acme.dns.unwrap();
        assert_eq!(dns.server_address(), Some(("ns1.a.test".into(), 5353)));
        assert_eq!(dns.key_algorithm, Some(KeyAlgorithm::Sha512));
        assert_eq!(dns.secret_env(), Some("KEY"));
        let again = Config::parse(&cfg.to_effective_toml().unwrap()).unwrap();
        assert_eq!(again.tls, cfg.tls);
        // Nobody has to reach port 80; the secret is missed.
        let unset = Warning::DnsSecretUnset { var: "KEY".into() };
        let about = |env: &dyn Fn(&str) -> Option<String>| {
            let all = cfg.warnings(env).into_iter();
            all.filter(|w| {
                matches!(
                    w,
                    Warning::DnsSecretUnset { .. } | Warning::AcmeUnreachable { .. }
                )
            })
            .collect::<Vec<_>>()
        };
        assert_eq!(about(&|_| None), [unset]);
        assert_eq!(about(&|_| Some("c2VjcmV0".into())), []);
        // A hash can't sign anything.
        let e = cfg.secrets_file(|_| Some("$argon2id$v=19$".into()));
        let e = e.unwrap_err().to_string();
        assert!(e.contains("tls.acme.dns secret: KEY is a hash"), "{e}");
    }

    #[test]
    fn a_name_server_has_a_port() {
        let of = |s: &str| {
            let toml = format!("provider = \"rfc2136\"\nserver = \"{s}\"\n");
            toml::from_str::<DnsConfig>(&toml).unwrap().server_address()
        };
        for (text, host, port) in [
            ("192.0.2.53", "192.0.2.53", 53),
            ("192.0.2.53:5353", "192.0.2.53", 5353),
            ("2001:db8::53", "2001:db8::53", 53),
            ("[2001:db8::53]:5353", "2001:db8::53", 5353),
            ("ns1.example.com", "ns1.example.com", 53),
            ("ns1.example.com:54", "ns1.example.com", 54),
        ] {
            assert_eq!(of(text), Some((host.to_owned(), port)), "{text}");
        }
        for text in [
            "",
            ":53",
            "a b",
            "ns:x",
            "ns:0",
            "ns:70000",
            "*.example.com",
            "192.0.2.53:0",
        ] {
            assert_eq!(of(text), None, "{text}");
        }
    }
}
