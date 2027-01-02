//! The audit log's files, which a crash or a failing disk can damage, and the times and cursors that
//! clients send.

use cmx_audit::{Cursor, Page, Pick, Query, scan, time};

/// Everything in pages, and at once. `query`: the one with this limit.
pub(crate) fn pages<Q: Pick>(data: &[u8], query: impl Fn(usize) -> Q) {
    let mut numbers = crate::Numbers::of(data);
    let limit = 1 + numbers.below(5);
    let wanted = query(limit);
    let (mut paged, mut unreadable, mut end) = (Vec::new(), 0, data.len());
    loop {
        let mut page = Page::default();
        let next = scan(&data[..end], &wanted, &mut page);
        assert!(page.lines.len() <= limit);
        paged.append(&mut page.lines);
        unreadable += page.unreadable;
        if next == 0 {
            break;
        }
        assert!(next < end, "no progress");
        end = next;
    }
    let mut whole = Page::default();
    assert_eq!(scan(data, &query(usize::MAX), &mut whole), 0);
    assert_eq!((&whole.lines, whole.unreadable), (&paged, unreadable));
    // They go into an answer as they are.
    let answer = format!("[{}]", whole.lines.join(","));
    assert!(!answer.contains('\n'));
    let parsed: Vec<&serde_json::value::RawValue> =
        serde_json::from_str(&answer).expect("not JSON");
    assert_eq!(parsed.len(), whole.lines.len());
}

pub fn run(data: &[u8]) {
    pages(data, |limit| Query {
        limit,
        ..Query::default()
    });
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(ms) = time::parse(text) {
        assert_eq!(time::parse(&time::format(ms)), Some(ms));
    }
    if let Ok(cursor) = text.parse::<Cursor>() {
        assert_eq!(cursor.to_string().parse(), Ok(cursor));
        assert!(!text.contains('/'));
    }
}
