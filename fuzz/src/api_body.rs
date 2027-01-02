//! What the API takes as JSON, up to the token or listen key that is made from it.

use cmx_api::answers::{
    ListenKeyChange, ListenerMove, MAX_EXPIRES_IN, NewListenKey, NewToken, Reload, TokenChange,
};
use cmx_auth::{ListenKey, Role, Token, fuzzing as auth};
use cmx_core::config::MAX_STREAMS;

const NOW: u64 = 1_800_000_000;

fn check_expires(expires: Option<u64>) {
    assert!(expires.is_none_or(|at| at > NOW && at <= NOW + MAX_EXPIRES_IN));
}

/// What is made has to be there after a restart.
fn check_key(k: &ListenKey) {
    check_expires(k.expires);
    assert!(!k.mounts.is_empty());
    assert!(k.max_streams.is_none_or(|n| (1..=MAX_STREAMS).contains(&n)));
    assert!(!k.name.chars().any(char::is_control));
    let record = auth::listen_key_record(k).expect("not written");
    let back = auth::listen_key(&k.id, &record).expect("not read");
    assert_eq!(back.mounts, k.mounts);
    assert_eq!((back.expires, back.max_streams), (k.expires, k.max_streams));
}

fn token(data: &[u8]) {
    let Ok(new) = serde_json::from_slice::<NewToken>(data) else {
        return;
    };
    let Ok(new) = new.at(NOW) else {
        return;
    };
    let Ok((t, secret)) = Token::create(new, NOW) else {
        return;
    };
    check_expires(t.expires);
    assert!(!t.name.chars().any(char::is_control));
    let everywhere = matches!(t.role, Role::Admin | Role::Viewer);
    assert_eq!(t.mounts.is_empty(), everywhere, "{t:?}");
    assert!(!format!("{t:?}").contains(secret.reveal()), "printed");
    let record = auth::token_record(&t).expect("not written");
    let back = auth::token(&t.id, &record).expect("not read");
    assert_eq!((back.role, &back.mounts), (t.role, &t.mounts));
    assert_eq!((back.expires, back.priority()), (t.expires, t.priority()));
}

fn listen_key(data: &[u8]) {
    if let Ok(new) = serde_json::from_slice::<NewListenKey>(data)
        && let Ok(new) = new.at(NOW)
        && let Ok((k, _)) = ListenKey::create(new, NOW)
    {
        check_key(&k);
    }
    let Ok(change) = serde_json::from_slice::<ListenKeyChange>(data) else {
        return;
    };
    let Ok(change) = change.at(NOW) else {
        return;
    };
    let old = cmx_auth::NewListenKey {
        name: "phone".into(),
        sub: Some("u1".into()),
        mounts: vec!["/a".into()],
        expires: None,
        max_streams: Some(2),
    };
    let (old, _) = ListenKey::create(old, NOW).expect("a key");
    let asked = change.clone();
    if let Ok(k) = auth::listen_key_changed(&old, change, NOW) {
        check_key(&k);
        assert_eq!((&k.id, &k.sub), (&old.id, &old.sub));
        // What isn't there stays.
        assert_eq!(k.expires, asked.expires.unwrap_or(None));
        assert_eq!(k.max_streams, asked.max_streams.unwrap_or(Some(2)));
        assert!(asked.mounts.is_some() || k.mounts == old.mounts);
    }
}

pub fn run(data: &[u8]) {
    token(data);
    listen_key(data);
    let _ = serde_json::from_slice::<TokenChange>(data);
    let _ = serde_json::from_slice::<ListenerMove>(data);
    let _ = serde_json::from_slice::<Reload>(data);
}
