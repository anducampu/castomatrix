//! Format v1 output and the spec example validate against `docs/schema/metadata-v1.json`,
//! and the schema rejects what the format promises never to send.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use boon::{Compiler, SchemaIndex, Schemas};
use cmx_meta::json::EventV1;
use cmx_meta::{Metadata, Origin};
use serde_json::{Value, json};

const SCHEMA: &str = include_str!("../../../docs/schema/metadata-v1.json");
const AT: &str = "2026-11-18T10:15:02Z";

fn schemas() -> (Schemas, SchemaIndex, SchemaIndex) {
    let mut schemas = Schemas::new();
    let mut c = Compiler::new();
    c.enable_format_assertions();
    c.add_resource("metadata-v1.json", serde_json::from_str(SCHEMA).unwrap())
        .unwrap();
    let event = c.compile("metadata-v1.json", &mut schemas).unwrap();
    let history = c
        .compile("metadata-v1.json#/$defs/history", &mut schemas)
        .unwrap();
    (schemas, event, history)
}

fn valid(v: &Value) -> Result<(), String> {
    let (s, event, _) = schemas();
    s.validate(v, event).map_err(|e| format!("{e}"))
}

fn samples() -> Vec<Metadata> {
    vec![
        Metadata {
            seq: 42,
            title: Some("Song".into()),
            artist: Some("Artist".into()),
            album: Some("Album".into()),
            artwork_url: Some("https://cdn.example.com/cover.jpg".into()),
            duration_ms: Some(215_000),
            tags: [("DJ".to_owned(), "Ana".to_owned())].into(),
            ..Metadata::default()
        },
        Metadata {
            seq: 1,
            ..Metadata::from_song("Ștefan - Crăciun fericit")
        },
        Metadata {
            seq: 2,
            ..Metadata::from_song("")
        },
        Metadata {
            seq: 3,
            stream_title: Some("Live".into()),
            title: Some(String::new()),
            tags: [("K".to_owned(), String::new())].into(),
            origin: Origin::Inband,
            ..Metadata::default()
        },
    ]
}

#[test]
fn the_spec_example_is_valid() {
    let example = json!({"v": 1, "mount": "/live", "seq": 42, "media_time_ms": 8123400,
        "at": "2026-11-18T10:15:02Z", "stream_title": "Artist - Song",
        "title": "Song", "artist": "Artist", "album": "Album",
        "artwork_url": "https://cdn.example.com/cover.jpg", "duration_ms": 215000,
        "tags": {"DJ": "Ana"}, "origin": "api"});
    valid(&example).unwrap();
}

#[test]
fn our_output_is_valid_and_uses_only_known_fields() {
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let known = schema["properties"].as_object().unwrap();
    for m in samples() {
        for media in [None, Some(0), Some(8_123_400)] {
            let out: Value =
                serde_json::from_str(&EventV1::new("/live", &m, AT, media).to_json()).unwrap();
            valid(&out).unwrap_or_else(|e| panic!("{out}: {e}"));
            for key in out.as_object().unwrap().keys() {
                assert!(known.contains_key(key), "{key} missing from the schema");
            }
        }
    }
}

#[test]
fn history_documents_are_valid() {
    let (s, _, history) = schemas();
    let ms = samples();
    let events: Vec<Value> = ms
        .iter()
        .map(|m| serde_json::from_str(&EventV1::new("/live", m, AT, None).to_json()).unwrap())
        .collect();
    s.validate(
        &json!({"v": 1, "mount": "/live", "events": events}),
        history,
    )
    .unwrap();
    s.validate(&json!({"v": 1, "mount": "/live", "events": []}), history)
        .unwrap();
    let too_many = vec![events[0].clone(); 51];
    assert!(
        s.validate(
            &json!({"v": 1, "mount": "/live", "events": too_many}),
            history
        )
        .is_err()
    );
}

#[test]
fn the_schema_rejects_what_v1_never_sends() {
    let base = json!({"v": 1, "mount": "/live", "seq": 1, "at": AT, "origin": "api"});
    valid(&base).unwrap();
    let with = |k: &str, v: Value| {
        let mut o = base.clone();
        o[k] = v;
        o
    };
    for (k, v) in [
        ("v", json!(2)),
        ("mount", json!("live")),
        ("seq", json!(0)),
        ("seq", json!("1")),
        ("at", json!("yesterday")),
        ("at", json!("2026-11-18T10:15:02+02:00")),
        ("title", json!("")),
        ("title", Value::Null),
        ("duration_ms", json!(-1)),
        ("tags", json!({})),
        ("tags", json!({"DJ": ""})),
        ("tags", json!({"DJ": 1})),
        ("origin", json!("ftp")),
    ] {
        assert!(valid(&with(k, v.clone())).is_err(), "{k} = {v} accepted");
    }
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("seq");
    assert!(valid(&missing).is_err());
    // New fields may be added within v1: clients must ignore them, so the schema allows them.
    valid(&with("future_field", json!(true))).unwrap();
}

const POST_SCHEMA: &str = include_str!("../../../docs/schema/metadata-post-v1.json");

#[test]
fn the_post_schema_and_the_parser_agree() {
    let mut schemas = Schemas::new();
    let mut c = Compiler::new();
    c.add_resource(
        "metadata-post-v1.json",
        serde_json::from_str(POST_SCHEMA).unwrap(),
    )
    .unwrap();
    let idx = c.compile("metadata-post-v1.json", &mut schemas).unwrap();
    let long = "x".repeat(513);
    let many_tags: serde_json::Map<String, Value> =
        (0..33).map(|i| (format!("T{i}"), json!("v"))).collect();
    let cases = [
        json!({"title": "Song", "artist": "Artist", "album": "Album",
               "artwork_url": "https://cdn.example.com/cover.jpg", "duration_ms": 215000,
               "tags": {"DJ": "Ana", "ISRC": "…"}, "delay_ms": 0}),
        json!({"stream_title": "Live"}),
        json!({"artist": "A"}),
        json!({"title": "x", "artwork_url": "/covers/1.jpg"}),
        json!({"title": "x", "artwork_url": ""}),
        json!({"title": "x", "artist": null}),
        json!({"title": "x", "delay_ms": 60000}),
        json!({}),
        json!({"album": "A"}),
        json!({"title": "x", "extra": 1}),
        json!({"title": 1}),
        json!({"title": long}),
        json!({"title": "x", "duration_ms": -1}),
        json!({"title": "x", "delay_ms": 60001}),
        json!({"title": "x", "artwork_url": "http://a.example/x"}),
        json!({"title": "x", "artwork_url": "//a.example/x"}),
        json!({"title": "x", "artwork_url": "https://u@a.example/x"}),
        json!({"title": "x", "artwork_url": "javascript:alert(1)"}),
        json!({"title": "x", "tags": {"a=b": "v"}}),
        json!({"title": "x", "tags": {"DJ": 1}}),
        json!({"title": "x", "tags": {"DJ": null}}),
        json!({"title": "x", "tags": many_tags}),
        json!(["x"]),
    ];
    for case in cases {
        let by_schema = schemas.validate(&case, idx).is_ok();
        let by_parser = cmx_meta::json::PostV1::parse(case.to_string().as_bytes()).is_ok();
        assert_eq!(by_schema, by_parser, "{case}");
    }
}

#[test]
fn the_patch_schema_and_the_parser_agree() {
    let schema = include_str!("../../../docs/schema/metadata-patch-v1.json");
    let mut schemas = Schemas::new();
    let mut c = Compiler::new();
    c.add_resource("patch.json", serde_json::from_str(schema).unwrap())
        .unwrap();
    let idx = c.compile("patch.json", &mut schemas).unwrap();
    let many_tags: serde_json::Map<String, Value> =
        (0..33).map(|i| (format!("T{i}"), json!("v"))).collect();
    for (case, good) in [
        (json!({}), true),
        (json!({"title": "x", "artist": null, "album": ""}), true),
        (json!({"stream_title": null, "duration_ms": null}), true),
        (json!({"artwork_url": null, "tags": null}), true),
        (json!({"artwork_url": "/a.jpg", "duration_ms": 5}), true),
        (json!({"tags": {"DJ": null, "ISRC": "X"}}), true),
        (json!({"delay_ms": 5}), false),
        (json!({"title": 1}), false),
        (json!({"title": "x".repeat(513)}), false),
        (json!({"duration_ms": -1}), false),
        (json!({"artwork_url": "http://a.example/x"}), false),
        (json!({"tags": {"a=b": null}}), false),
        (json!({"tags": {"DJ": 1}}), false),
        (json!({"tags": many_tags}), false),
        (json!(["x"]), false),
    ] {
        let by_schema = schemas.validate(&case, idx).is_ok();
        let by_parser = cmx_meta::json::PatchV1::parse(case.to_string().as_bytes()).is_ok();
        assert_eq!((by_schema, by_parser), (good, good), "{case}");
    }
}

#[test]
fn sync_documents_are_valid() {
    let mut schemas = Schemas::new();
    let mut c = Compiler::new();
    c.add_resource("metadata-v1.json", serde_json::from_str(SCHEMA).unwrap())
        .unwrap();
    let idx = c
        .compile("metadata-v1.json#/$defs/sync", &mut schemas)
        .unwrap();
    assert!(
        schemas
            .validate(
                &json!({"session": "tab-0000001", "start_time_ms": 8123400}),
                idx
            )
            .is_ok()
    );
    for bad in [
        json!({"session": "short", "start_time_ms": 1}),
        json!({"session": "tab-0000001"}),
        json!({"session": "tab-0000001", "start_time_ms": -1}),
    ] {
        assert!(schemas.validate(&bad, idx).is_err(), "{bad}");
    }
}
