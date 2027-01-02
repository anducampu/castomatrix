//! The signature of a request: who has the secret can tell that it came from this server, and when.

use std::fmt::Write;

use aws_lc_rs::hmac;

/// The header line for `body`, sent at `time` (Unix seconds).
pub(super) fn header(secret: &str, time: u64, body: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let signature = hmac::sign(&key, format!("{time}.{body}").as_bytes());
    let mut line = format!("Castomatrix-Signature: t={time},v1=");
    for b in signature.as_ref() {
        let _ = write!(line, "{b:02x}");
    }
    line + "\r\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_an_hmac_of_the_time_and_the_body() {
        // printf '1767366000.{"a":1}' | openssl dgst -sha256 -hmac 0123456789abcdef0123456789abcdef
        assert_eq!(
            header(
                "0123456789abcdef0123456789abcdef",
                1_767_366_000,
                "{\"a\":1}"
            ),
            "Castomatrix-Signature: t=1767366000,v1=ec75d7d9f2071e1b90e4c6cfa67d33a5ceb13e5618aeb5a2c634480261aed78b\r\n"
        );
    }
}
