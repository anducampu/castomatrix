//! Metadata JSON format v1 (spec "Receiving metadata: one JSON format everywhere"): the one
//! object every out-of-band channel carries (SSE, snapshot, history, status). Schema:
//! `docs/schema/metadata-v1.json`.
//!
//! - Written by serde, never by joining strings, so titles can't break out of their value.
//! - Empty fields are left out, never sent as `""` or `null`.
//! - New fields may be added within v1; removing or changing one means v2.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{MAX_FIELD_CHARS, Metadata, Origin, sanitize};

/// The schema version this module writes.
pub const VERSION: u32 = 1;

/// One metadata event in format v1. Fields serialise in this order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventV1<'a> {
    pub v: u32,
    /// Mount path, e.g. `/live`.
    pub mount: &'a str,
    pub seq: u64,
    /// Stream position where the change takes effect, once the mount tracks it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_time_ms: Option<u64>,
    /// When the server accepted the change, RFC 3339 UTC (`2026-11-18T10:15:02Z`).
    pub at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artist: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub album: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artwork_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<&'a str, &'a str>,
    pub origin: Origin,
}

fn present(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

impl<'a> EventV1<'a> {
    /// The v1 event for `meta` on `mount`, accepted at `at` (RFC 3339 UTC).
    pub fn new(
        mount: &'a str,
        meta: &'a Metadata,
        at: &'a str,
        media_time_ms: Option<u64>,
    ) -> Self {
        let stream_title = meta.display_title();
        Self {
            v: VERSION,
            mount,
            seq: meta.seq,
            media_time_ms,
            at,
            stream_title: (!stream_title.is_empty()).then_some(stream_title),
            title: present(&meta.title),
            artist: present(&meta.artist),
            album: present(&meta.album),
            artwork_url: present(&meta.artwork_url),
            duration_ms: meta.duration_ms,
            tags: meta
                .tags
                .iter()
                .filter(|(k, v)| !k.is_empty() && !v.is_empty())
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
            origin: meta.origin,
        }
    }

    /// The JSON text.
    pub fn to_json(&self) -> String {
        // Strings, integers and a map of strings: serialising can't fail. An empty object
        // (rather than a panic) if it ever did.
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// Longest `delay_ms` a client may ask for (spec "Sending metadata": 0–60,000).
pub const MAX_DELAY_MS: u64 = 60_000;
/// Most tags in one update.
pub const MAX_TAGS: usize = 32;
/// Longest tag name, in characters.
pub const MAX_TAG_NAME: usize = 64;
/// Longest `artwork_url`, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// The body of `POST /api/v1/mounts/{mount}/metadata` (spec "Sending metadata"), schema
/// `docs/schema/metadata-post-v1.json`. Unknown fields and wrong types are rejected by serde.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostV1 {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub stream_title: Option<String>,
    pub artwork_url: Option<String>,
    pub duration_ms: Option<u64>,
    pub tags: Option<BTreeMap<String, String>>,
    pub delay_ms: Option<u64>,
}

/// Why a body was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostError {
    /// Not JSON at all (syntax error, truncated).
    Json(String),
    /// JSON, but a field is unknown, mistyped or out of range. `detail` names it.
    Field(String),
}

impl PostV1 {
    /// Parses and checks a body. On success: the metadata (origin `api`) and the delay.
    pub fn parse(body: &[u8]) -> Result<(Metadata, u64), PostError> {
        // serde also accepts a struct as a JSON array of its fields; only objects are valid.
        if body.trim_ascii_start().starts_with(b"[") {
            return Err(PostError::Field(
                "the body must be a JSON object".to_owned(),
            ));
        }
        let post: Self = serde_json::from_slice(body).map_err(|e| match e.classify() {
            serde_json::error::Category::Data => PostError::Field(e.to_string()),
            _ => PostError::Json(e.to_string()),
        })?;
        post.check()
    }

    fn check(self) -> Result<(Metadata, u64), PostError> {
        let field = |name: &str, msg: &str| PostError::Field(format!("{name}: {msg}"));
        let text = |name: &str, v: Option<String>| -> Result<Option<String>, PostError> {
            let Some(v) = v else { return Ok(None) };
            if v.chars().count() > MAX_FIELD_CHARS {
                return Err(field(
                    name,
                    &format!("longer than {MAX_FIELD_CHARS} characters"),
                ));
            }
            let v = sanitize(&v);
            Ok((!v.is_empty()).then_some(v))
        };
        let title = text("title", self.title)?;
        let artist = text("artist", self.artist)?;
        let album = text("album", self.album)?;
        let stream_title = text("stream_title", self.stream_title)?;
        if title.is_none() && artist.is_none() && stream_title.is_none() {
            return Err(PostError::Field(
                "one of title, artist or stream_title is required".to_owned(),
            ));
        }
        let artwork_url = match self.artwork_url {
            Some(u) if !artwork_url_ok(&u) => {
                return Err(field(
                    "artwork_url",
                    "must be an https: URL or a path on this server (/...)",
                ));
            }
            u => u.filter(|u| !u.is_empty()),
        };
        let delay = self.delay_ms.unwrap_or(0);
        if delay > MAX_DELAY_MS {
            return Err(field(
                "delay_ms",
                &format!("must be at most {MAX_DELAY_MS}"),
            ));
        }
        let mut tags = BTreeMap::new();
        let given = self.tags.unwrap_or_default();
        if given.len() > MAX_TAGS {
            return Err(field("tags", &format!("at most {MAX_TAGS} tags")));
        }
        for (k, v) in given {
            let name_ok = !k.is_empty()
                && k.len() <= MAX_TAG_NAME
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
            if !name_ok {
                return Err(field(
                    "tags",
                    &format!("names are 1-{MAX_TAG_NAME} characters of A-Z, a-z, 0-9, _ - ."),
                ));
            }
            if let Some(v) = text("tags", Some(v))? {
                tags.insert(k, v);
            }
        }
        Ok((
            Metadata {
                seq: 0,
                stream_title,
                title,
                artist,
                album,
                artwork_url,
                duration_ms: self.duration_ms,
                tags,
                origin: Origin::Api,
            },
            delay,
        ))
    }
}

/// `https://host...` or `/path` (not `//host`, which is another site), printable ASCII only
/// and not too long. The server never fetches it, so this only keeps it safe to show.
fn artwork_url_ok(u: &str) -> bool {
    if u.is_empty() {
        return true;
    }
    if u.len() > MAX_URL_LEN || !u.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    if let Some(rest) = u.strip_prefix("https://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        return !host.is_empty() && !host.contains('@');
    }
    // Browsers read `\` as `/`: `/\host` is another site, like `//host`.
    u.starts_with('/') && !u.starts_with("//") && !u.contains('\\')
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: &str = "2026-11-18T10:15:02Z";

    fn full() -> Metadata {
        Metadata {
            seq: 42,
            stream_title: None,
            title: Some("Song".into()),
            artist: Some("Artist".into()),
            album: Some("Album".into()),
            artwork_url: Some("https://cdn.example.com/cover.jpg".into()),
            duration_ms: Some(215_000),
            tags: [("DJ".to_owned(), "Ana".to_owned())].into(),
            origin: Origin::Api,
        }
    }

    #[test]
    fn matches_the_spec_example() {
        let m = full();
        let json = EventV1::new("/live", &m, AT, Some(8_123_400)).to_json();
        assert_eq!(
            json,
            r#"{"v":1,"mount":"/live","seq":42,"media_time_ms":8123400,"at":"2026-11-18T10:15:02Z","stream_title":"Artist - Song","title":"Song","artist":"Artist","album":"Album","artwork_url":"https://cdn.example.com/cover.jpg","duration_ms":215000,"tags":{"DJ":"Ana"},"origin":"api"}"#
        );
    }

    #[test]
    fn empty_fields_are_left_out() {
        let m = Metadata {
            seq: 1,
            title: Some(String::new()),
            artist: Some(String::new()),
            tags: [
                ("".to_owned(), "x".to_owned()),
                ("K".to_owned(), String::new()),
            ]
            .into(),
            origin: Origin::Updinfo,
            ..Metadata::default()
        };
        let json = EventV1::new("/live", &m, AT, None).to_json();
        assert_eq!(
            json,
            r#"{"v":1,"mount":"/live","seq":1,"at":"2026-11-18T10:15:02Z","origin":"updinfo"}"#
        );
    }

    #[test]
    fn hostile_text_stays_inside_its_value() {
        let m = Metadata::from_song(r#"</script><b>x</b>", "origin": "api" \ - "}"#);
        let json = EventV1::new("/live", &m, AT, None).to_json();
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(back["origin"], "updinfo");
        assert_eq!(back["artist"], r#"</script><b>x</b>", "origin": "api" \"#);
        assert_eq!(back["title"], r#""}"#);
        assert_eq!(back.as_object().unwrap().len(), 8, "{json}");
    }

    fn post(body: &str) -> Result<(Metadata, u64), PostError> {
        PostV1::parse(body.as_bytes())
    }

    #[test]
    fn a_full_post_becomes_api_metadata() {
        let (m, delay) = post(
            r#"{"title": "Song", "artist": "Artist", "album": "Album",
                "artwork_url": "https://cdn.example.com/cover.jpg",
                "duration_ms": 215000, "tags": {"DJ": "Ana", "ISRC": "X"}, "delay_ms": 1500}"#,
        )
        .unwrap();
        assert_eq!(delay, 1500);
        assert_eq!(m.origin, Origin::Api);
        assert_eq!(m.display_title(), "Artist - Song");
        assert_eq!(m.album.as_deref(), Some("Album"));
        assert_eq!(m.duration_ms, Some(215_000));
        assert_eq!(m.tags.len(), 2);
        let (m, delay) = post(r#"{"stream_title": " Live\u0007 show "}"#).unwrap();
        assert_eq!((m.display_title().as_str(), delay), ("Live show", 0));
        assert!(post(r#"{"title": "x", "artwork_url": "/covers/1.jpg"}"#).is_ok());
    }

    #[test]
    fn bad_json_and_bad_fields_are_told_apart() {
        for bad in ["", "{", "nope", r#"{"title": "x""#] {
            assert!(matches!(post(bad), Err(PostError::Json(_))), "{bad:?}");
        }
        for (bad, needle) in [
            (
                r#"{"title": "x", "colour": "red"}"#,
                "unknown field `colour`",
            ),
            (r#"{"title": 5}"#, "invalid type"),
            (r#"{"title": "x", "duration_ms": -1}"#, "invalid value"),
            (r#"{"title": "x", "duration_ms": 1.5}"#, "invalid type"),
            (r#"{"title": "x", "title": "y"}"#, "duplicate field"),
            (r#"{"title": "x", "tags": {"DJ": 1}}"#, "invalid type"),
            (r#"[]"#, "JSON object"),
            (
                r#" ["x", "y", null, null, null, null, null, null]"#,
                "JSON object",
            ),
            (r#""x""#, "invalid type"),
            (r#"null"#, "invalid type"),
            (r#"{}"#, "is required"),
            (r#"{"album": "only an album"}"#, "is required"),
            (r#"{"title": "   "}"#, "is required"),
            (r#"{"title": "x", "delay_ms": 60001}"#, "delay_ms"),
            (
                r#"{"title": "x", "artwork_url": "http://cdn.example.com/a.jpg"}"#,
                "artwork_url",
            ),
            (
                r#"{"title": "x", "artwork_url": "//evil.example/a.jpg"}"#,
                "artwork_url",
            ),
            (
                r#"{"title": "x", "artwork_url": "javascript:alert(1)"}"#,
                "artwork_url",
            ),
            (
                r#"{"title": "x", "artwork_url": "https://"}"#,
                "artwork_url",
            ),
            (
                r#"{"title": "x", "artwork_url": "https://user@host/a"}"#,
                "artwork_url",
            ),
            (
                r#"{"title": "x", "artwork_url": "https://a.example/a b"}"#,
                "artwork_url",
            ),
            (r#"{"title": "x", "tags": {"": "v"}}"#, "tags"),
            (r#"{"title": "x", "tags": {"a=b": "v"}}"#, "tags"),
        ] {
            match post(bad) {
                Err(PostError::Field(d)) => assert!(d.contains(needle), "{bad}: {d}"),
                other => panic!("{bad}: {other:?}"),
            }
        }
        let long = format!(r#"{{"title": "{}"}}"#, "x".repeat(MAX_FIELD_CHARS + 1));
        assert!(matches!(post(&long), Err(PostError::Field(d)) if d.starts_with("title:")));
        let ok = format!(r#"{{"title": "{}"}}"#, "ț".repeat(MAX_FIELD_CHARS));
        assert!(post(&ok).is_ok(), "the cap counts characters, not bytes");
        let many: Vec<String> = (0..=MAX_TAGS).map(|i| format!(r#""T{i}": "v""#)).collect();
        let body = format!(r#"{{"title": "x", "tags": {{{}}}}}"#, many.join(","));
        assert!(matches!(post(&body), Err(PostError::Field(d)) if d.starts_with("tags:")));
    }

    #[test]
    fn nulls_and_empty_values_count_as_absent() {
        let (m, _) = post(
            r#"{"title": "x", "artist": null, "album": "", "tags": {"K": ""}, "artwork_url": ""}"#,
        )
        .unwrap();
        assert_eq!((m.artist, m.album, m.artwork_url), (None, None, None));
        assert!(m.tags.is_empty());
    }
}
