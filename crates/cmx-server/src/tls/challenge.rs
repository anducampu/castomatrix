//! What the certificate authority looks for while it checks that a host name is ours: a text over
//! HTTP (HTTP-01, RFC 8555 §8.3) or a certificate made for the purpose (TLS-ALPN-01, RFC 8737).

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock, RwLockWriteGuard};

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;

/// The protocol name by which the authority asks for the certificate.
pub(crate) const ALPN: &[u8] = b"acme-tls/1";
const PATH: &str = "/.well-known/acme-challenge/";

/// The answers of the order in progress; none otherwise.
#[derive(Debug, Default)]
pub(crate) struct Challenges(RwLock<Answers>);

#[derive(Debug, Default)]
struct Answers {
    texts: HashMap<String, String>,
    certificates: HashMap<String, Arc<CertifiedKey>>,
}

impl Challenges {
    /// The text for a request to `path`.
    pub(crate) fn text(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix(PATH)?;
        let answers = self.0.read().unwrap_or_else(PoisonError::into_inner);
        answers.texts.get(token).cloned()
    }

    /// The certificate for a client that asks for `name` with [`ALPN`].
    pub(super) fn certificate(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let answers = self.0.read().unwrap_or_else(PoisonError::into_inner);
        answers
            .certificates
            .get(&name.to_ascii_lowercase())
            .cloned()
    }

    fn lock(&self) -> RwLockWriteGuard<'_, Answers> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Gives the answers of one order, and takes them back when dropped.
#[derive(Debug)]
pub(super) struct Answering(pub(super) Arc<Challenges>);

impl Answering {
    pub(super) fn text(&self, token: &str, text: &str) {
        let mut answers = self.0.lock();
        answers.texts.insert(token.to_owned(), text.to_owned());
    }

    pub(super) fn certificate(&self, name: &str, certificate: CertifiedKey) {
        let mut answers = self.0.lock();
        answers
            .certificates
            .insert(name.to_ascii_lowercase(), Arc::new(certificate));
    }
}

impl Drop for Answering {
    fn drop(&mut self) {
        *self.0.lock() = Answers::default();
    }
}

/// The certificate that proves `name` is ours: self-signed, with `digest` (SHA-256) in it.
pub(super) fn proof(name: &str, digest: &[u8; 32]) -> Result<CertifiedKey, rcgen::Error> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new([name.to_owned()])?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let certificate = params.self_signed(&key)?;
    let der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let key = super::crypto_provider()
        .key_provider
        .load_private_key(der)
        .map_err(|_| rcgen::Error::CouldNotParseKeyPair)?;
    Ok(CertifiedKey::new(vec![certificate.der().clone()], key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_last_as_long_as_the_order() {
        let c = Arc::new(Challenges::default());
        let order = Answering(Arc::clone(&c));
        order.text("tok", "tok.key");
        order.certificate("Radio.test", proof("radio.test", &[7; 32]).unwrap());
        let path = "/.well-known/acme-challenge/tok";
        assert_eq!(c.text(path).as_deref(), Some("tok.key"));
        for other in ["/tok", "tok", "/.well-known/acme-challenge/", "/live"] {
            assert_eq!(c.text(other), None, "{other}");
        }
        assert!(c.certificate("RADIO.test").is_some());
        assert!(c.certificate("other.test").is_none());
        drop(order);
        assert_eq!(c.text(path), None);
        assert!(c.certificate("radio.test").is_none());
    }
}
