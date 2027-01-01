//! Answers of a station's own backend about its listeners.

use std::collections::HashMap;

use serde_json::value::RawValue;

/// Only one that says so lets somebody in.
pub fn run(data: &[u8]) {
    let allows = cmx_server::fuzzing::callback_allows(200, data);
    if allows {
        // Raw: a number in a field that nobody reads can be too big for any type.
        let answer: HashMap<String, &RawValue> = serde_json::from_slice(data).expect("JSON");
        assert_eq!(answer["allow"].get(), "true");
        for limit in ["max_streams", "tier", "session_ttl"] {
            let limit = answer.get(limit).map_or("null", |v| v.get());
            assert_eq!(limit, "null", "a limit was passed over");
        }
    }
    for status in [204, 302, 401, 500] {
        assert!(!cmx_server::fuzzing::callback_allows(status, data));
    }
}
