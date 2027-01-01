//! Signed listener tokens. As they come: nothing that was not signed is ever taken. And with a real
//! signature under any header and payload: what is taken keeps to the rules.

use std::sync::{Arc, LazyLock};

use cmx_auth::listener::{Grant, Key, LEEWAY, PrivateKey, Refused, Rules, check};
use cmx_core::config::listener_tokens::Algorithm;

const NOW: u64 = 1_800_000_000;
const MAX_TTL: u64 = 900;

static PAIR: LazyLock<(PrivateKey, Arc<Key>)> = LazyLock::new(|| {
    let pair = PrivateKey::generate(Algorithm::EdDsa).expect("a key");
    let key = Key::new("k1", pair.public().clone(), None).expect("a key");
    (pair, Arc::new(key))
});

fn checked(token: &[u8]) -> Result<Grant, Refused> {
    let rules = Rules {
        audience: "a",
        max_ttl: MAX_TTL,
        now: NOW,
    };
    check(token, |id| (id == "k1").then(|| Arc::clone(&PAIR.1)), rules)
}

pub fn run(data: &[u8]) {
    // The key is new in every run, so nobody has its signatures.
    if let Ok(grant) = checked(data) {
        panic!("taken without a signature: {grant:?}");
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Mounts and key as a config has them.
    let _ = text.parse::<cmx_core::config::listener_tokens::PublicKey>();
    if let Ok(pattern) = text.parse::<cmx_core::config::listener_tokens::MountPattern>() {
        assert_eq!(pattern.to_string(), text);
        assert!(pattern.covers(&pattern));
    }
    let Ok(claims) = serde_json::from_str::<&serde_json::value::RawValue>(text) else {
        return;
    };
    let token = PAIR.0.sign("k1", &claims).expect("a signature");
    match checked(token.as_bytes()) {
        Ok(grant) => {
            assert!(grant.expires() + LEEWAY > NOW);
            assert!(grant.expires() <= NOW + MAX_TTL + LEEWAY);
            let shown = [grant.subject(), grant.id()];
            for id in shown.into_iter().flatten() {
                assert!(!id.is_empty() && !id.chars().any(char::is_control));
            }
            assert!(!text.contains("\"tier\":1"));
        }
        // Too long for a token, or a claim is wrong: never the signature.
        Err(why) => assert!(!why.is_guess() || token.len() > cmx_auth::listener::MAX_TOKEN),
    }
}
