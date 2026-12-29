//! ICY in-band metadata blocks.
//!
//! When a listener sends `Icy-MetaData: 1`, the server announces `icy-metaint: N` and inserts a
//! metadata block after every N audio bytes. A block is one length byte `L` followed by
//! `L * 16` bytes of text (`StreamTitle='…';StreamUrl='…';`), zero-padded. `L = 0` means
//! "no change". The largest possible block therefore carries 255 * 16 = 4080 bytes.
//!
//! Observed (Icecast 2.4.4, `tests/fixtures/observed/icecast-2.4.4`): apostrophes inside the
//! title are sent unescaped (`StreamTitle='Guns N' Roses';`), so players read the value up to
//! the closing `';`. Only that two-character sequence needs neutralising inside a value.
//! The text is always followed by at least one NUL byte: a 32-byte title is sent as 3 blocks
//! (48 bytes), not 2, so C clients can treat the payload as a NUL-terminated string.

use bytes::{BufMut, Bytes, BytesMut};
use cmx_meta::Metadata;

/// Maximum payload of one ICY metadata block (text plus NUL padding).
pub const MAX_PAYLOAD: usize = 255 * 16;

/// Maximum text length: one byte of the payload is always kept for the NUL terminator.
pub const MAX_TEXT: usize = MAX_PAYLOAD - 1;

const TITLE_FRAMING: usize = "StreamTitle='';".len();
const URL_FRAMING: usize = "StreamUrl='';".len();

/// The block sent when metadata has not changed since the last block.
pub fn empty_block() -> Bytes {
    Bytes::from_static(&[0])
}

/// Encodes a metadata event as one ICY metadata block (length byte + padded text).
///
/// The `StreamTitle='…';` framing always survives: an oversized title is truncated inside the
/// quotes on a UTF-8 character boundary. `StreamUrl` (from `artwork_url`) is only included when
/// it fits completely; a truncated URL would be useless.
pub fn encode_block(meta: &Metadata) -> Bytes {
    encode_block_as(meta, Charset::Utf8)
}

/// Text encoding of ICY metadata blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Charset {
    /// UTF-8, the default.
    #[default]
    Utf8,
    /// Latin-1 for legacy radios (`icy_latin1`): text transliterated with
    /// [`cmx_meta::latin1::to_latin1`], one byte per character.
    Latin1,
}

/// [`encode_block`] in `charset`.
pub fn encode_block_as(meta: &Metadata, charset: Charset) -> Bytes {
    let (title, url) = match charset {
        Charset::Utf8 => (
            escape(&meta.display_title()),
            meta.artwork_url.as_deref().map(escape),
        ),
        // Transliterate first: U+2019 (the UTF-8 escape) would turn back into `'`. Latin-1
        // escapes with U+00B4 (acute accent), which it has.
        Charset::Latin1 => {
            let esc = |v: &str| cmx_meta::latin1::to_latin1(v).replace("';", "\u{B4};");
            (
                esc(&meta.display_title()),
                meta.artwork_url.as_deref().map(esc),
            )
        }
    };
    let text = render(&title, url.as_deref());
    let bytes = match charset {
        Charset::Utf8 => text.into_bytes(),
        Charset::Latin1 => cmx_meta::latin1::latin1_bytes(&text),
    };

    // `render` caps the text at MAX_TEXT, so this always fits in 255 blocks. The clamp and the
    // `min` below only guard against a future change breaking that, without panicking.
    let len_byte = u8::try_from((bytes.len() + 1).div_ceil(16)).unwrap_or(u8::MAX);
    let payload = usize::from(len_byte) * 16;
    debug_assert!(bytes.len() < payload, "ICY text must leave room for a NUL");
    let mut out = BytesMut::with_capacity(1 + payload);
    out.put_u8(len_byte);
    out.put_slice(&bytes[..bytes.len().min(payload - 1)]);
    out.resize(1 + payload, 0);
    out.freeze()
}

/// Builds the block text, keeping it within [`MAX_TEXT`].
fn render(title: &str, url: Option<&str>) -> String {
    let url = url.filter(|u| TITLE_FRAMING + title.len() + URL_FRAMING + u.len() <= MAX_TEXT);
    let title = truncate_utf8(title, MAX_TEXT - TITLE_FRAMING);
    let mut text = format!("StreamTitle='{title}';");
    if let Some(url) = url {
        text.push_str(&format!("StreamUrl='{url}';"));
    }
    text
}

/// Neutralises the `';` terminator inside a value by swapping its apostrophe for U+2019.
/// Plain apostrophes are kept as-is, matching observed Icecast output.
fn escape(value: &str) -> String {
    value.replace("';", "\u{2019};")
}

fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// What a metadata block from another server says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockText {
    /// `StreamTitle`, cleaned; empty: there is no title now. `None`: not in the block.
    pub title: Option<String>,
    /// `StreamUrl`, unless it is empty or too long.
    pub url: Option<String>,
}

/// Reads the text of a block (without its length byte, padding allowed).
///
/// UTF-8, or Latin-1 if it isn't valid UTF-8. Character references are decoded: when the encoder named
/// its charset, Icecast sends Latin-1, with `&#537;` for `ș` and whatever else that lacks (observed,
/// 2.4.4 and 2.5.0). It doesn't escape `&`, so a title that really has `&#537;` in it is changed.
pub fn parse_block(payload: &[u8]) -> BlockText {
    // A C string.
    let end = payload.iter().position(|&b| b == 0);
    let mut rest = &payload[..end.unwrap_or(payload.len())];
    let mut out = BlockText::default();
    while let Some((name, value, after)) = next_field(rest) {
        let text = || cmx_meta::sanitize(&decode_references(&crate::query::text(value, None)));
        if name.eq_ignore_ascii_case(b"StreamTitle") && out.title.is_none() {
            out.title = Some(text());
        } else if name.eq_ignore_ascii_case(b"StreamUrl") && out.url.is_none() {
            // A part of a URL is no use.
            out.url =
                Some(text()).filter(|u| !u.is_empty() && value.len() <= cmx_meta::MAX_FIELD_CHARS);
        }
        rest = after;
    }
    out
}

/// Splits `Name='value';` off the start of `text`: name, value, what follows.
///
/// Values aren't escaped, and a title can have `';` inside (observed: `StreamTitle='a';b'; c';`).
/// So a value ends at the first `';` with nothing or another field after it. A value cut
/// off by a server's own limit has no end; it is taken as it is.
fn next_field(text: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let text = text.trim_ascii_start();
    let name = field_name(text)?;
    let value = &text[name.len() + 2..];
    let end = (0..value.len()).find(|&i| {
        value[i..].starts_with(b"';") && {
            let after = value[i + 2..].trim_ascii_start();
            after.is_empty() || field_name(after).is_some()
        }
    });
    Some(match end {
        Some(i) => (name, &value[..i], &value[i + 2..]),
        None => (name, value.strip_suffix(b"'").unwrap_or(value), &[]),
    })
}

/// The name, if `text` starts with `Name='`.
fn field_name(text: &[u8]) -> Option<&[u8]> {
    let len = text
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .count();
    (len > 0 && text[len..].starts_with(b"='")).then(|| &text[..len])
}

/// Decodes `&#537;` and `&#x219;`. Anything else stays as it is.
fn decode_references(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("&#") {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let len = match reference(&rest[2..]) {
            Some((c, len)) => {
                out.push(c);
                2 + len
            }
            None => {
                out.push_str("&#");
                2
            }
        };
        rest = &rest[len..];
    }
    out.push_str(rest);
    out
}

/// The character of `537;` or `x219;` at the start of `text`, and the length of that.
fn reference(text: &str) -> Option<(char, usize)> {
    // The largest character is 1114111, or x10FFFF.
    let end = text.bytes().take(9).position(|b| b == b';')?;
    let digits = &text[..end];
    let (digits, radix) = match digits.strip_prefix(['x', 'X']) {
        Some(hex) => (hex, 16),
        None => (digits, 10),
    };
    if !digits.starts_with(|c: char| c.is_digit(radix)) {
        return None; // `from_str_radix` would take a sign.
    }
    let c = char::from_u32(u32::from_str_radix(digits, radix).ok()?)?;
    Some((c, end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn title(block: &[u8]) -> Option<String> {
        parse_block(block).title
    }

    /// Blocks as observed (`tests/fixtures/observed/icecast-*/relay-view.txt`).
    #[test]
    fn reads_observed_blocks() {
        for (block, expected) in [
            (&b"StreamTitle='A - One';\0\0\0"[..], "A - One"),
            (b"StreamTitle='';\0", ""),
            (
                b"StreamTitle='Guns N' Roses - Don't';",
                "Guns N' Roses - Don't",
            ),
            (b"StreamTitle='a';b'; c';", "a';b'; c"),
            (b"StreamTitle='\xc8\x99\xc4\x83 \xe2\x80\x99';", "șă ’"),
            (b"StreamTitle='&#537;&#259;';", "șă"),
            (b"StreamTitle='caf\xe9';", "café"),
            (b"StreamTitle='a&b<c>\"d&#537;\xe9';", "a&b<c>\"dșé"),
            (b"StreamTitle='a\nb';", "ab"),
        ] {
            assert_eq!(title(block).as_deref(), Some(expected));
        }
        let b =
            parse_block(b"StreamTitle='The Artist - Z';StreamUrl='http://example.invalid/x';\0");
        assert_eq!(b.title.as_deref(), Some("The Artist - Z"));
        assert_eq!(b.url.as_deref(), Some("http://example.invalid/x"));
    }

    #[test]
    fn other_fields_and_damaged_blocks() {
        let b = parse_block(b"StreamTitle='Ad';StreamUrl='';adw_ad='true';ms='30';");
        assert_eq!((b.title.as_deref(), b.url), (Some("Ad"), None));
        let b = parse_block(b"StreamUrl='u'; streamtitle='x''; ");
        assert_eq!(
            (b.title.as_deref(), b.url.as_deref()),
            (Some("x'"), Some("u"))
        );
        // Cut off, with and without the last quote.
        assert_eq!(title(b"StreamTitle='abc").as_deref(), Some("abc"));
        assert_eq!(title(b"StreamTitle='abc'").as_deref(), Some("abc"));
        for nothing in [
            &b""[..],
            b"\0\0",
            b"StreamTitle=",
            b"garbage",
            b"='x';",
            b"\0StreamTitle='x';",
        ] {
            assert_eq!(parse_block(nothing), BlockText::default());
        }
        let long = format!(
            "StreamTitle='{}';StreamUrl='{}';",
            "L".repeat(3000),
            "u".repeat(600)
        );
        let b = parse_block(long.as_bytes());
        assert_eq!(b.title.unwrap().len(), cmx_meta::MAX_FIELD_CHARS);
        assert_eq!(b.url, None, "not a part of it");
    }

    #[test]
    fn character_references() {
        for (text, expected) in [
            ("&#537;&#x219;&#X219;", "șșș"),
            (
                "AT&T & Co &#; &#x; &#-5; &#+5; &#zz; &#",
                "AT&T & Co &#; &#x; &#-5; &#+5; &#zz; &#",
            ),
            (
                "&#55296; &#1114112; &#99999999999;",
                "&#55296; &#1114112; &#99999999999;",
            ),
            ("&#1114111;", "\u{10FFFF}"),
            ("&#&#65;", "&#A"),
            ("&#5ș;", "&#5ș;"),
        ] {
            assert_eq!(decode_references(text), expected);
        }
        // Decoded before the text is cleaned.
        assert_eq!(
            title(b"StreamTitle='a&#0;&#10;&#8238;b';").as_deref(),
            Some("ab")
        );
    }

    #[test]
    fn our_own_blocks_read_back() {
        for t in ["A - B", "Don't", "x'", "ș & &amp;", "x'; StreamUrl='evil"] {
            let mut m = Metadata::from_song(t);
            m.artwork_url = Some("https://example.invalid/a.jpg?b='c'".into());
            let b = parse_block(&encode_block(&m)[1..]);
            assert_eq!(b.title, Some(t.replace("';", "\u{2019};")));
            assert_eq!(b.url, m.artwork_url);
        }
    }

    /// Returns the block text without its length byte and zero padding.
    fn text(block: &[u8]) -> String {
        let bytes: Vec<u8> = block[1..].iter().copied().take_while(|&b| b != 0).collect();
        String::from_utf8(bytes).expect("block text must be valid UTF-8")
    }

    #[test]
    fn latin1_blocks() {
        let m = Metadata::from_song("Ștefan - Crăciun fericit în Brașov");
        let b = encode_block_as(&m, Charset::Latin1);
        let raw: Vec<u8> = b[1..].iter().copied().take_while(|&b| b != 0).collect();
        assert_eq!(raw, b"StreamTitle='Stefan - Craciun fericit \xeen Brasov';");
        // Latin-1 letters stay one byte each.
        let b = encode_block_as(&Metadata::from_song("Café"), Charset::Latin1);
        assert_eq!(&b[1..20], b"StreamTitle='Caf\xe9';");
        // A title ending in a typographic apostrophe + `;` can't close the field early.
        let m = Metadata::from_song("Rock\u{2019}; Roll");
        let b = encode_block_as(&m, Charset::Latin1);
        let raw: Vec<u8> = b[1..].iter().copied().take_while(|&b| b != 0).collect();
        assert_eq!(raw, b"StreamTitle='Rock\xb4; Roll';");
        let m = Metadata::from_song("x'; StreamUrl='evil");
        let b = encode_block_as(&m, Charset::Latin1);
        let raw: Vec<u8> = b[1..].iter().copied().take_while(|&b| b != 0).collect();
        assert_eq!(
            raw.windows(2).filter(|w| w == b"';").count(),
            1,
            "only the closing one"
        );
        // The size cap holds in bytes.
        let long = Metadata::from_song(&"ă".repeat(5000));
        let b = encode_block_as(&long, Charset::Latin1);
        assert!(b.len() <= 1 + MAX_PAYLOAD && *b.last().unwrap() == 0);
        let raw: Vec<u8> = b[1..].iter().copied().take_while(|&b| b != 0).collect();
        assert!(
            raw.starts_with(b"StreamTitle='a") && raw.ends_with(b"';"),
            "framing survives"
        );
        assert!(raw.len() <= MAX_TEXT);
        // UTF-8 stays the default.
        assert_eq!(encode_block(&m), encode_block_as(&m, Charset::Utf8));
    }

    #[test]
    fn empty_block_is_single_zero_byte() {
        assert_eq!(&empty_block()[..], &[0]);
    }

    #[test]
    fn block_is_padded_to_multiple_of_16() {
        let block = encode_block(&Metadata::from_song("Artist - Title"));
        let payload = "StreamTitle='Artist - Title';";
        let blocks = (payload.len() + 1).div_ceil(16);
        assert_eq!(block[0] as usize, blocks);
        assert_eq!(block.len(), 1 + blocks * 16);
        assert_eq!(&block[1..1 + payload.len()], payload.as_bytes());
        assert!(block[1 + payload.len()..].iter().all(|&b| b == 0));
    }

    #[test]
    fn matches_observed_icecast_block() {
        // tests/fixtures/observed/icecast-2.4.4/icy-mp3-first-block.bin: metaint 16000, the
        // first block carries the current title.
        let fixture = include_bytes!(
            "../../../tests/fixtures/observed/icecast-2.4.4/icy-mp3-first-block.bin"
        );
        let observed = &fixture[16_000..16_000 + 1 + usize::from(fixture[16_000]) * 16];
        assert_eq!(
            &encode_block(&Metadata::from_song("Admin Set - Title"))[..],
            observed
        );
    }

    #[test]
    fn text_filling_whole_blocks_gets_an_extra_nul_block() {
        // "StreamTitle='Admin Set - Title';" is exactly 32 bytes; Icecast sends 3 blocks.
        let block = encode_block(&Metadata::from_song("Admin Set - Title"));
        assert_eq!(block[0], 3);
        assert_eq!(block.len(), 1 + 48);
    }

    #[test]
    fn apostrophes_pass_through_as_observed() {
        let block = encode_block(&Metadata::from_song("Guns N' Roses - Don't Cry"));
        assert_eq!(text(&block), "StreamTitle='Guns N' Roses - Don't Cry';");
    }

    #[test]
    fn terminator_inside_value_is_neutralised() {
        let block = encode_block(&Metadata::from_song("Evil';StreamUrl='http://x"));
        assert_eq!(
            text(&block),
            "StreamTitle='Evil\u{2019};StreamUrl='http://x';"
        );
        assert_eq!(text(&block).matches("';").count(), 1);
    }

    #[test]
    fn oversized_title_keeps_framing() {
        let meta = Metadata {
            title: Some("ă".repeat(3000)),
            ..Metadata::default()
        };
        let block = encode_block(&meta);
        assert!(block.len() <= 1 + MAX_PAYLOAD);
        assert_eq!(block.last(), Some(&0), "payload must stay NUL-terminated");
        let text = text(&block);
        assert!(text.starts_with("StreamTitle='ă"));
        assert!(
            text.ends_with("ă';"),
            "closing quote must survive truncation"
        );
    }

    #[test]
    fn url_included_when_it_fits_and_dropped_when_not() {
        let mut meta = Metadata::from_song("A - B");
        meta.artwork_url = Some("https://example.org/cover.jpg".into());
        assert_eq!(
            text(&encode_block(&meta)),
            "StreamTitle='A - B';StreamUrl='https://example.org/cover.jpg';"
        );

        meta.title = Some("x".repeat(MAX_PAYLOAD));
        let text = text(&encode_block(&meta));
        assert!(!text.contains("StreamUrl"));
        assert!(text.ends_with("x';"));
    }
}
