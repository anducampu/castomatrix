//! The request head, and what is read from it: credentials, query, path.

use cmx_icy::request::{BodyFraming, HeadLimits, parse_head};
use cmx_icy::{auth, query};

pub fn run(data: &[u8]) {
    let limits = HeadLimits::default();
    let whole = parse_head(data, &limits);
    let Ok(Some((head, used))) = whole else {
        if let Ok(None) = whole {
            assert!(data.len() <= limits.max_bytes, "waits for ever more");
        }
        return;
    };
    assert!(used <= data.len() && used <= limits.max_bytes);
    assert!(head.path.starts_with('/') && !head.path.contains(['?', '#']));
    assert!(head.headers.len() <= limits.max_headers);

    // The same head, whatever follows it, and not a byte earlier.
    let alone = parse_head(&data[..used], &limits).expect("complete");
    assert_eq!(
        alone.map(|(h, n)| (format!("{h:?}"), n)),
        Some((format!("{head:?}"), used))
    );
    assert!(!matches!(
        parse_head(&data[..used - 1], &limits),
        Ok(Some(_))
    ));

    // Two ways to see where the body ends would let a request be smuggled past a proxy.
    let has = |name| head.header(name).is_some();
    assert!(!(has("content-length") && has("transfer-encoding")));
    if head.body == BodyFraming::Chunked {
        assert!(has("transfer-encoding"));
    }

    if let Some(c) = head.header("authorization").and_then(auth::parse_basic) {
        assert!(!c.user.contains(&b':'));
    }
    let _ = cmx_core::path::check_path(&head.path);
    if let Some(q) = &head.query {
        let pairs = query::parse(q);
        for (_, v) in &pairs {
            query::text(v, None);
            query::text(v, Some("latin1"));
        }
        // Logged: the same pairs, but for the secrets.
        let logged = query::parse(&query::redacted(q));
        assert_eq!(logged.len(), pairs.len());
        for ((k, v), (logged_k, logged_v)) in pairs.iter().zip(&logged) {
            assert_eq!(k, logged_k);
            if query::SENSITIVE_KEYS
                .iter()
                .any(|s| s.eq_ignore_ascii_case(k))
            {
                assert!(v.is_empty() || logged_v == b"<redacted>", "secret logged");
            } else {
                assert_eq!(v, logged_v);
            }
        }
    }
}
