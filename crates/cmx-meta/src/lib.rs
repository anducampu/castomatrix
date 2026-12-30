//! Canonical metadata model for Castomatrix (spec: "Metadata").
//!
//! Every metadata change on a mount becomes one [`Metadata`] event. Output crates
//! (ICY, Ogg, HLS ID3, push channel) render this one model in their own native format.

#![forbid(unsafe_code)]

pub mod inband;
pub mod json;
pub mod latin1;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Maximum length, in characters, of a single text field after sanitising.
pub const MAX_FIELD_CHARS: usize = 512;

/// One metadata change for a mount.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Monotonically increasing per mount; assigned by the mount, not by the client.
    pub seq: u64,
    /// The ICY `Artist - Title` text when a source sets it directly (spec "Sending metadata":
    /// `stream_title`); otherwise it is built from `artist` and `title`.
    pub stream_title: Option<String>,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    /// URL of the cover art (preferred over embedding images in the stream).
    pub artwork_url: Option<String>,
    /// Track length, if the source knows it.
    pub duration_ms: Option<u64>,
    /// Free-form tags, e.g. `ISRC`, `DJ`, `SHOW`.
    pub tags: BTreeMap<String, String>,
    /// Where the change came from.
    pub origin: Origin,
}

/// Where a metadata change came from (format v1 `origin`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// `POST /api/v1/mounts/{mount}/metadata`.
    #[default]
    Api,
    /// Icecast-compatible `/admin/metadata?mode=updinfo`.
    Updinfo,
    /// Comments inside the source stream (`OpusTags`, `VorbisComment`, ID3).
    Inband,
    /// The server itself: an empty event when the source session ends, as its title
    /// described that session's programme.
    Server,
}

impl Origin {
    /// The format v1 name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Updinfo => "updinfo",
            Self::Inband => "inband",
            Self::Server => "server",
        }
    }
}

impl Metadata {
    /// Builds metadata from a legacy single "song" string as sent by
    /// `/admin/metadata?mode=updinfo&song=Artist - Title`.
    ///
    /// The string is split on the first `" - "`; without one, the whole string is the title.
    pub fn from_song(song: &str) -> Self {
        let song = sanitize(song);
        let base = Self {
            origin: Origin::Updinfo,
            ..Self::default()
        };
        match song.split_once(" - ") {
            Some((artist, title)) if !artist.is_empty() && !title.is_empty() => Self {
                artist: Some(artist.to_owned()),
                title: Some(title.to_owned()),
                ..base
            },
            _ => Self {
                title: (!song.is_empty()).then_some(song),
                ..base
            },
        }
    }

    /// True if it says nothing, as after a title was cleared.
    pub fn is_empty(&self) -> bool {
        let nothing = Self {
            seq: self.seq,
            origin: self.origin,
            ..Self::default()
        };
        *self == nothing
    }

    /// What tells one title from the next: the display title and the album.
    pub fn names(&self) -> (String, Option<String>) {
        (self.display_title(), self.album.clone())
    }

    /// The `Artist - Title` display string used by ICY `StreamTitle`: `stream_title` if set,
    /// else built from `artist` and `title`.
    pub fn display_title(&self) -> String {
        if let Some(s) = self.stream_title.as_deref().filter(|s| !s.is_empty()) {
            return s.to_owned();
        }
        let artist = self.artist.as_deref().filter(|s| !s.is_empty());
        let title = self.title.as_deref().filter(|s| !s.is_empty());
        match (artist, title) {
            (Some(a), Some(t)) => format!("{a} - {t}"),
            (None, Some(t)) => t.to_owned(),
            (Some(a), None) => a.to_owned(),
            (None, None) => String::new(),
        }
    }
}

/// Characters never let through in text from outside: control characters, line and paragraph
/// separators, the byte-order mark and zero-width space, and the directional embeddings,
/// overrides and isolates that can make text (or the log line or page around it) read as
/// something else. Marks that right-to-left and joining scripts need stay.
pub fn is_unwanted(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}' | '\u{FEFF}' | '\u{200B}')
        || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Removes [unwanted](is_unwanted) characters, collapses surrounding whitespace and caps the
/// length.
pub fn sanitize(input: &str) -> String {
    let cleaned: String = input.chars().filter(|c| !is_unwanted(*c)).collect();
    cleaned
        .trim()
        .chars()
        .take(MAX_FIELD_CHARS)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_tricks_and_invisible_text_are_removed() {
        assert_eq!(sanitize("a\u{202E}gpj.exe\u{202C}\u{2028}b"), "agpj.exeb");
        assert_eq!(sanitize("\u{200B}\u{FEFF}\u{2066}"), "");
        // Needed by real titles.
        assert_eq!(sanitize("می\u{200C}خواهم"), "می\u{200C}خواهم");
        assert_eq!(sanitize("שלום\u{200F}!"), "שלום\u{200F}!");
        assert_eq!(sanitize("👩\u{200D}🎤"), "👩\u{200D}🎤");
    }

    #[test]
    fn splits_artist_and_title() {
        let m = Metadata::from_song("Daft Punk - Around the World");
        assert_eq!(m.artist.as_deref(), Some("Daft Punk"));
        assert_eq!(m.title.as_deref(), Some("Around the World"));
        assert_eq!(m.display_title(), "Daft Punk - Around the World");
    }

    #[test]
    fn title_only_without_separator() {
        let m = Metadata::from_song("Station ID");
        assert_eq!(m.artist, None);
        assert_eq!(m.title.as_deref(), Some("Station ID"));
    }

    #[test]
    fn strips_control_characters_and_caps_length() {
        assert_eq!(sanitize("  a\u{0}b\r\nc  "), "abc");
        assert_eq!(sanitize(&"x".repeat(2000)).chars().count(), MAX_FIELD_CHARS);
    }

    #[test]
    fn leading_whitespace_does_not_use_the_length_budget() {
        let input = format!("{}{}", " ".repeat(100), "y".repeat(MAX_FIELD_CHARS));
        assert_eq!(sanitize(&input), "y".repeat(MAX_FIELD_CHARS));
    }

    #[test]
    fn stream_title_overrides_the_display_title() {
        let m = Metadata {
            stream_title: Some("Live from the studio".into()),
            artist: Some("A".into()),
            title: Some("T".into()),
            ..Metadata::default()
        };
        assert_eq!(m.display_title(), "Live from the studio");
        assert_eq!(Metadata::from_song("A - T").origin, Origin::Updinfo);
    }

    #[test]
    fn empty_song_has_no_title() {
        assert_eq!(Metadata::from_song("   ").title, None);
    }
}
