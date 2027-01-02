//! The description says what the code does: the same endpoints, methods and roles, and schemas
//! that fit.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use cmx_api::answers::{
    ListenKeyChange, ListenerMove, NewListenKey, NewToken, Reload, Revoke, TokenChange,
};
use cmx_api::{Endpoint, OPENAPI};
use serde_json::{Value, json};

fn doc() -> Value {
    serde_json::from_str(OPENAPI).unwrap()
}

#[test]
fn it_has_the_endpoints_methods_and_roles_of_the_code() {
    let mut code = BTreeMap::new();
    for (endpoint, path) in Endpoint::ALL {
        for (method, need) in endpoint.methods() {
            let method = method.as_str().to_lowercase();
            code.insert((path.to_owned(), method), need.role().to_owned());
        }
    }
    let mut described = BTreeMap::new();
    let mut ids = BTreeSet::new();
    let doc = doc();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            if method == "parameters" {
                continue;
            }
            let role = operation["x-role"].as_str().unwrap().to_owned();
            assert_eq!(role == "none", operation["security"] == json!([]), "{path}");
            assert!(ids.insert(operation["operationId"].as_str().unwrap()));
            described.insert((path.clone(), method.clone()), role);
        }
    }
    assert_eq!(code, described);
}

/// Every `$ref` leads somewhere, every schema can be used, and nothing is left over.
#[test]
fn its_references_and_schemas_are_sound() {
    fn collect(v: &Value, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(o) => {
                if let Some(Value::String(r)) = o.get("$ref") {
                    out.insert(r.clone());
                }
                o.values().for_each(|v| collect(v, out));
            }
            Value::Array(a) => a.iter().for_each(|v| collect(v, out)),
            _ => {}
        }
    }
    let doc = doc();
    let mut used = BTreeSet::new();
    collect(&doc, &mut used);
    for r in &used {
        assert!(doc.pointer(r.strip_prefix('#').unwrap()).is_some(), "{r}");
    }
    for kind in ["schemas", "responses", "parameters"] {
        for name in doc["components"][kind].as_object().unwrap().keys() {
            let r = format!("#/components/{kind}/{name}");
            assert!(used.contains(&r), "{r} is not used");
        }
    }
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.add_resource("api.json", doc.clone()).unwrap();
    for name in doc["components"]["schemas"].as_object().unwrap().keys() {
        let at = format!("api.json#/components/schemas/{name}");
        compiler.compile(&at, &mut schemas).unwrap();
    }
}

/// What the server takes and what the description allows are the same.
#[test]
fn requests_fit_their_schemas() {
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.add_resource("api.json", doc()).unwrap();
    let mut check = |name: &str, body: Value, taken: bool, expected: bool| {
        let at = format!("api.json#/components/schemas/{name}");
        let schema = compiler.compile(&at, &mut schemas).unwrap();
        let fits = schemas.validate(&body, schema).is_ok();
        assert_eq!((taken, fits), (expected, expected), "{name} {body}");
    };
    for (body, expected) in [
        (json!({}), true),
        (json!({ "dry_run": true }), true),
        (json!({ "allow_drops": true, "dry_run": false }), true),
        (json!({ "dry_run": 1 }), false),
        (json!({ "dryrun": true }), false),
    ] {
        let taken = serde_json::from_value::<Reload>(body.clone()).is_ok();
        check("Reload", body, taken, expected);
    }
    for (body, expected) in [
        (json!({ "name": "x", "role": "viewer" }), true),
        (
            json!({ "name": "x", "role": "source", "mounts": ["/a"], "priority": 9, "expires_in": 60 }),
            true,
        ),
        (json!({ "name": "x" }), false),
        (json!({ "name": "x", "role": "root" }), false),
        (json!({ "name": "x", "role": "admin", "ip": "1" }), false),
    ] {
        let taken = serde_json::from_value::<NewToken>(body.clone()).is_ok();
        check("NewToken", body, taken, expected);
    }
    for (body, expected) in [
        (json!({ "mount": "/a" }), true),
        (json!({}), false),
        (json!({ "mount": "/a", "ids": [] }), false),
    ] {
        let taken = serde_json::from_value::<ListenerMove>(body.clone()).is_ok();
        check("ListenerMove", body, taken, expected);
    }
    for (body, expected) in [
        (json!({ "priority": 50 }), true),
        (json!({}), false),
        (json!({ "priority": 50, "name": "y" }), false),
    ] {
        let taken = serde_json::from_value::<TokenChange>(body.clone()).is_ok();
        check("TokenChange", body, taken, expected);
    }
    for (body, expected) in [
        (json!({ "name": "x", "mounts": ["/a/*"] }), true),
        (
            json!({ "name": "x", "sub": "u1", "mounts": ["/a"], "expires_in": 60 }),
            true,
        ),
        (
            json!({ "name": "x", "sub": null, "mounts": ["/a"], "expires_in": null }),
            true,
        ),
        (
            json!({ "name": "x", "mounts": ["/a"], "max_streams": 2 }),
            true,
        ),
        (
            json!({ "name": "x", "mounts": ["/a"], "max_streams": null }),
            true,
        ),
        (
            json!({ "name": "x", "mounts": ["/a"], "max_streams": "2" }),
            false,
        ),
        (json!({ "name": "x" }), false),
        (json!({ "name": "x", "mounts": ["/a"], "key": "y" }), false),
    ] {
        let taken = serde_json::from_value::<NewListenKey>(body.clone()).is_ok();
        check("NewListenKey", body, taken, expected);
    }
    for (body, expected) in [
        (json!({}), true),
        (json!({ "name": "x", "mounts": ["/a"] }), true),
        (json!({ "expires_in": null }), true),
        (json!({ "max_streams": null }), true),
        (json!({ "max_streams": 1 }), true),
        (json!({ "max_streams": -1 }), false),
        (json!({ "name": null }), false),
        (json!({ "mounts": null }), false),
        (json!({ "expires_in": -1 }), false),
        (json!({ "sub": "u2" }), false),
    ] {
        let taken = serde_json::from_value::<ListenKeyChange>(body.clone()).is_ok();
        check("ListenKeyChange", body, taken, expected);
    }
    // That there is exactly one is for the server to say: here only what its type takes.
    for (body, expected) in [
        (json!({ "sub": "u1" }), true),
        (json!({ "sub": "u1", "listen_keys": true }), true),
        (json!({ "jti": "t1" }), true),
        (json!({ "listen_key": "3VX8R1TC" }), true),
        (json!({ "sub": 1 }), false),
        (json!({ "user": "u1" }), false),
    ] {
        let taken = serde_json::from_value::<Revoke>(body.clone()).is_ok();
        check("Revoke", body, taken, expected);
    }
    let change: ListenKeyChange = serde_json::from_value(json!({ "expires_in": null })).unwrap();
    assert_eq!(
        change.expires_in,
        Some(None),
        "not the same as no such field"
    );
}

/// The lines of these files are described twice: for those who read the files and for those who use the API.
#[test]
fn each_log_has_one_format() {
    for (file, name) in [
        (
            include_str!("../../../docs/schema/audit-v1.json"),
            "AuditEvent",
        ),
        (
            include_str!("../../../docs/schema/session-v1.json"),
            "Session",
        ),
    ] {
        let mut file: Value = serde_json::from_str(file).unwrap();
        for key in ["$schema", "$id", "title"] {
            file.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(file, doc()["components"]["schemas"][name]);
    }
}
