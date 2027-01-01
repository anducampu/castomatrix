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
        // A limit that nobody can keep makes the answer useless.
        let given = |name: &str| answer.get(name).map(|v| v.get()).filter(|v| *v != "null");
        let text =
            |name: &str| given(name).map(|v| serde_json::from_str::<String>(v).expect("text"));
        let (sub, tier) = (text("sub"), text("tier"));
        assert!(tier.is_none_or(|t| !t.is_empty()));
        if let Some(most) = given("max_streams") {
            let most: u32 = most.parse().expect("a whole number");
            assert!((1..=1000).contains(&most) && sub.is_some());
        }
    }
    for status in [204, 302, 401, 500] {
        assert!(!cmx_server::fuzzing::callback_allows(status, data));
    }
}
