//! The response head of a server a relay pulls from.

use cmx_icy::request::HeadLimits;
use cmx_icy::response::parse_head;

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
    assert!(head.headers.len() <= limits.max_headers);
    assert_ne!(head.metaint(), Ok(Some(0)));
    let _ = format!("{head:?}");
    // The same head, whatever follows it, and not a byte earlier.
    assert_eq!(parse_head(&data[..used], &limits), Ok(Some((head, used))));
    assert!(!matches!(
        parse_head(&data[..used - 1], &limits),
        Ok(Some(_))
    ));
}
