//! Lines fit `docs/schema/audit-v1.json`, and the schema knows every field and event.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use cmx_audit::{Change, Event, Kind, Record, TokenRef, Who};
use serde_json::Value;

#[test]
fn a_record_with_everything_fits_the_schema() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../docs/schema/audit-v1.json")).unwrap();
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler.add_resource("audit.json", schema.clone()).unwrap();
    let compiled = compiler.compile("audit.json", &mut schemas).unwrap();

    let all = |event| Record {
        at: 1_799_092_682_120,
        since: Some(0),
        event,
        mount: Some("/live".into()),
        by: Some(Who::token("7KQ2M9XA", "Ana")),
        address: Some("203.0.113.7".into()),
        token: Some(TokenRef::new("7KQ2M9XA", "Ana")),
        listen_key: Some(TokenRef::new("3VX8R1TC", "Kitchen radio")),
        sub: Some("u1".into()),
        jti: Some("t1".into()),
        source: Some(Who::new(Kind::Password)),
        reason: Some("x"),
        detail: Some("x".into()),
        used_for: Some("view"),
        count: Some(1),
        lockouts: Some(1),
        role: Some("admin"),
        priority: Some(50),
        mounts: vec!["/live".into()],
        expires: Some(1),
        duration_ms: Some(1),
        bytes: Some(1),
        codec: Some("mp3".into()),
        url: Some("http://x/".into()),
        to: Some("/other".into()),
        listener: Some("x".into()),
        connections: Some(1),
        changes: vec![Change {
            setting: "x".into(),
            detail: "x".into(),
            applied: true,
            drops: false,
        }],
        names: vec!["x".into()],
        version: Some("1"),
    };
    let known: BTreeSet<&str> = schema["properties"]["event"]["examples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    assert_eq!(known, Event::ALL.iter().map(|e| e.as_str()).collect());
    for event in Event::ALL {
        for record in [all(*event), Record::new(*event)] {
            let line = serde_json::to_value(&record).unwrap();
            if let Err(e) = schemas.validate(&line, compiled) {
                panic!("{line}: {e}");
            }
        }
    }
    let line = serde_json::to_value(all(Event::Reloaded)).unwrap();
    let fields = |v: &Value| {
        v.as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(fields(&line), fields(&schema["properties"]));
}
