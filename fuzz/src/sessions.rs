//! The files with session records, which a crash or a failing disk can damage.

use std::collections::HashMap;

use cmx_audit::{Page, SessionQuery, Span, scan};
use serde_json::value::RawValue;

pub fn run(data: &[u8]) {
    let with = |limit| SessionQuery {
        span: Span {
            limit,
            ..Span::default()
        },
        ..SessionQuery::default()
    };
    crate::audit::pages(data, with);
    // Who may see one mount gets nothing of another.
    let one = |mount: &str| {
        let mut page = Page::default();
        let query = SessionQuery {
            only: Some(vec![mount.to_owned()]),
            ..with(usize::MAX)
        };
        scan(data, &query, &mut page);
        page.lines
    };
    for line in one("/a") {
        // Not as a `Value`, which has no room for a number like 1e999.
        let line: HashMap<String, Box<RawValue>> = serde_json::from_str(&line).expect("not JSON");
        let mount: String = serde_json::from_str(line["mount"].get()).expect("no text");
        assert_eq!(mount, "/a");
    }
}
