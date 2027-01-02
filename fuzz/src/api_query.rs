//! The query strings of the API's lists, and the places in them that clients send back.

use cmx_api::{MAX_PAGE, query};

const NOW: u64 = 1_800_000_000_000;
/// The end of the year 9999, the last that a time can be in.
const LAST: u64 = 253_402_300_799_999;

fn check_limit(limit: usize) {
    assert!((1..=MAX_PAGE).contains(&limit));
}

/// What a list gives as `next` is taken, and is the same place.
fn again<T: PartialEq + std::fmt::Debug>(at: &T, next: &str, read: impl Fn(&str) -> Option<T>) {
    assert_eq!(read(next).as_ref(), Some(at), "{next}");
}

pub fn run(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let text = Some(text);
    if let Ok(q) = query::audit(text) {
        check_limit(q.limit);
        if let Some(at) = q.cursor {
            let read = |next: &str| query::audit(Some(&format!("cursor={next}"))).ok()?.cursor;
            again(&at, &at.to_string(), read);
        }
    }
    if let Ok(q) = query::sessions(text) {
        check_limit(q.span.limit);
        assert!(q.only.is_none(), "only the token says that");
    }
    if let Ok(q) = query::hours(text, NOW) {
        // A leap second goes past the end.
        assert!(q.since <= LAST + 1000 && q.until <= LAST + 1000);
    }
    if let Ok(q) = query::songs(text) {
        check_limit(q.limit);
        assert!(q.only.is_none(), "only the token says that");
        if let Some(at) = q.after {
            // Mounts have no characters that a query would need to escape, but for these.
            let next = query::song_cursor(&at)
                .replace('%', "%25")
                .replace('+', "%2B");
            let next = next.replace('&', "%26");
            let read = |next: &str| query::songs(Some(&format!("cursor={next}"))).ok()?.after;
            again(&at, &next, read);
        }
    }
    if let Ok(q) = query::listen_keys(text) {
        check_limit(q.limit);
        if let Some(at) = q.after {
            let read = |next: &str| {
                let q = query::listen_keys(Some(&format!("after={next}")));
                q.ok()?.after
            };
            again(&at, &at.to_string(), read);
        }
    }
    if let Ok(q) = query::listeners(text) {
        check_limit(q.limit);
        assert!(q.after.is_none_or(|id| query::is_session_id(&id)));
    }
}
