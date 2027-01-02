//! What is in the state file and in the statistics, which a failing disk or somebody's editing can damage.
//! The input is the name of an entry, a line break, and the entry.

use cmx_auth::fuzzing as auth;
use cmx_auth::{Role, Token};
use cmx_core::config::listener_tokens::MountPattern;

const ID: &str = "7KQ2M9XA";

/// Nothing that was read allows more than what the server would make.
fn check_token(t: &Token) {
    let needs = matches!(t.role, Role::Source | Role::Metadata | Role::Keys);
    assert_eq!(!t.mounts.is_empty(), needs, "{t:?}");
    assert!(cmx_auth::PRIORITIES.contains(&t.priority()));
}

fn tokens(record: &[u8]) {
    if let Ok(t) = auth::token(ID, record) {
        check_token(&t);
        let written = auth::token_record(&t).expect("not written");
        let again = auth::token(ID, &written).expect("not read again");
        assert_eq!(written, auth::token_record(&again).expect("not written"));
    }
    if let Ok(new) = auth::token_1_to_2(record)
        && let Ok(t) = auth::token(ID, &new)
    {
        check_token(&t);
        assert_eq!(t.priority(), 50);
    }
}

fn listen_keys(record: &[u8]) {
    if let Ok(k) = auth::listen_key(ID, record) {
        let written = auth::listen_key_record(&k).expect("not written");
        let again = auth::listen_key(ID, &written).expect("not read again");
        assert_eq!(
            written,
            auth::listen_key_record(&again).expect("not written")
        );
        let covers = |m: &MountPattern| m.contains("/a");
        assert_eq!(k.opens("/a"), k.mounts.iter().any(covers));
    }
    if let Ok(new) = auth::listen_key_1_to_2(record) {
        let k = auth::listen_key(ID, &new).expect("upgraded, but not read");
        assert_eq!(k.max_streams, None);
    }
}

pub fn run(data: &[u8]) {
    // An entry has no line break, the name of a revocation has some.
    let at = data.iter().rposition(|b| *b == b'\n');
    let (name, record) = at.map_or((&b""[..], data), |i| (&data[..i], &data[i + 1..]));
    tokens(record);
    listen_keys(record);
    let Ok(name) = std::str::from_utf8(name) else {
        return;
    };
    if let Ok(r) = auth::revocation(name, record) {
        let (key, written) = auth::revocation_record(&r);
        assert_eq!(key, name);
        let written = written.expect("not written");
        auth::revocation(name, &written).expect("not read again");
        assert!(r.whom().is_valid());
        assert!(r.until() > 0);
    }
    // The server adds them up in milliseconds, and looks for them by name.
    if let Ok(h) = auth::hour(name, record) {
        let (key, written) = auth::hour_record(&h);
        assert_eq!(key, name);
        assert_eq!(
            auth::hour(name, &written.expect("not written")).expect("not read again"),
            h
        );
        assert!(h.start.checked_mul(1000).is_some(), "{}", h.start);
        let mut twice = h.totals;
        twice.add(&h.totals);
    }
    if let Ok(s) = auth::song(name, record) {
        let (key, written) = auth::song_record(&s);
        assert_eq!(key, name);
        assert_eq!(
            auth::song(name, &written.expect("not written")).expect("not read again"),
            s
        );
    }
}
