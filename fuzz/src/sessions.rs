//! The files with session records, which a crash or a failing disk can damage.

use cmx_audit::{Page, SessionQuery, Span, scan};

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
        let line: serde_json::Value = serde_json::from_str(&line).expect("not JSON");
        assert_eq!(line["mount"], "/a");
    }
}
