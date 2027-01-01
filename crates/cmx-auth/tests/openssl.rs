//! Listener tokens and keys against a program that shares no code with ours: `openssl`.
//! Skipped where it is not installed, but for CI.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cmx_auth::listener::{Key, PrivateKey, Rules, check};
use cmx_core::config::listener_tokens::{Algorithm, PublicKey};

fn openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl").args(args).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "openssl {args:?}: {said}");
    out.stdout
}

/// An ECDSA signature as a token has it: two numbers of 32 bytes. OpenSSL writes them as DER.
fn fixed(der: &[u8]) -> Vec<u8> {
    let mut rest = &der[2..];
    let mut out = Vec::new();
    for _ in 0..2 {
        let (number, more) = rest[2..].split_at(usize::from(rest[1]));
        let start = number.len().saturating_sub(32);
        out.extend(vec![0; 32 - (number.len() - start)]);
        out.extend(&number[start..]);
        rest = more;
    }
    out
}

fn sign(dir: &Path, key: &str, algorithm: Algorithm, text: &str) -> Vec<u8> {
    let input = dir.join("input");
    std::fs::write(&input, text).unwrap();
    let input = input.to_str().unwrap();
    match algorithm {
        Algorithm::EdDsa => openssl(&["pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", input]),
        Algorithm::Es256 => fixed(&openssl(&["dgst", "-sha256", "-sign", key, input])),
    }
}

#[test]
fn openssl_signs_and_reads_what_we_do() {
    if Command::new("openssl").arg("version").output().is_err() {
        assert!(std::env::var_os("CI").is_none(), "openssl is needed in CI");
        eprintln!("skipped: no openssl");
        return;
    }
    let dir = std::env::temp_dir().join(format!("cmx-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("key.pem");
    let key = file.to_str().unwrap();
    for (algorithm, make) in [
        (Algorithm::EdDsa, &["genpkey", "-algorithm", "ed25519"][..]),
        (
            Algorithm::Es256,
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ],
        ),
    ] {
        // One pair from each side.
        for ours in [true, false] {
            let pem = if ours {
                PrivateKey::generate(algorithm).unwrap().to_pem()
            } else {
                String::from_utf8(openssl(make)).unwrap()
            };
            std::fs::write(&file, &pem).unwrap();
            let public = String::from_utf8(openssl(&["pkey", "-in", key, "-pubout"])).unwrap();
            let public: PublicKey = public.parse().unwrap();
            assert_eq!(public.algorithm(), algorithm);
            assert_eq!(PrivateKey::from_pem(&pem).unwrap().public(), &public);

            let known = Arc::new(Key::new("k1", public, None).unwrap());
            // ECDSA signatures have another length now and then.
            for n in 0..10 {
                let text = format!(
                    "{}.{}",
                    URL_SAFE_NO_PAD.encode(format!(
                        r#"{{"typ":"JWT","alg":"{}","kid":"k1"}}"#,
                        algorithm.as_str()
                    )),
                    URL_SAFE_NO_PAD.encode(format!(
                        r#"{{"aud":"a","exp":{},"sub":"u{n}","mounts":["/a"]}}"#,
                        1_000 + n
                    )),
                );
                let signature = sign(&dir, key, algorithm, &text);
                let token = format!("{text}.{}", URL_SAFE_NO_PAD.encode(signature));
                let rules = Rules {
                    audience: "a",
                    max_ttl: 900,
                    now: 900,
                };
                let grant = check(token.as_bytes(), |_| Some(Arc::clone(&known)), rules).unwrap();
                assert_eq!(grant.subject(), Some(&*format!("u{n}")));
            }
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
