//! Lines fit `docs/schema/audit-v1.json`, and the schema knows every field and event.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use cmx_audit::{Change, Event, Kind, Login, Record, Session, SessionLine, TokenRef, Who};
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

#[test]
fn a_session_record_fits_its_schema() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../docs/schema/session-v1.json")).unwrap();
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler
        .add_resource("session.json", schema.clone())
        .unwrap();
    let compiled = compiler.compile("session.json", &mut schemas).unwrap();

    let some = |text: &str| Some(text.to_owned());
    let all = Session {
        at: 1_799_092_682_120,
        id: "0123456789abcdef0123456789abcdef".into(),
        session: "session-1".into(),
        mount: "/live".into(),
        duration_ms: 1,
        bytes: 1,
        sub: some("u1"),
        login: Some(Login::Backend),
        listen_key: some("3VX8R1TC"),
        player: some("VLC/3.0.20"),
        address: some("203.0.113.7"),
        address_hash: some("0123456789abcdef"),
        https: true,
        preview: false,
        reason: "closed",
    };
    let least = Session {
        sub: None,
        login: None,
        listen_key: None,
        player: None,
        address: None,
        address_hash: None,
        ..all.clone()
    };
    let lines = [
        SessionLine::Ended(Box::new(all)),
        SessionLine::Ended(Box::new(least)),
        SessionLine::Counted {
            at: 1_799_092_682_120,
            since: 0,
            mount: "/live".into(),
            address: None,
            address_hash: some("0123456789abcdef"),
            count: 1,
        },
        SessionLine::Lost { at: 0, count: 1 },
    ];
    let mut fields = BTreeSet::new();
    let mut events = BTreeSet::new();
    for line in &lines {
        let line = serde_json::to_value(line).unwrap();
        if let Err(e) = schemas.validate(&line, compiled) {
            panic!("{line}: {e}");
        }
        fields.extend(line.as_object().unwrap().keys().cloned());
        events.insert(line["event"].clone().to_string());
    }
    let known: BTreeSet<_> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(fields, known);
    let named = schema["properties"]["event"]["examples"]
        .as_array()
        .unwrap();
    assert_eq!(events, named.iter().map(ToString::to_string).collect());
}
