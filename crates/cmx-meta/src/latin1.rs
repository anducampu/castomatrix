//! Latin-1 transliteration for legacy ICY radios (spec "Metadata → Safety and limits": "ICY
//! output can transliterate to Latin-1 per mount for old radios").
//!
//! [`to_latin1`] returns text made only of U+0000–U+00FF, each of which is one Latin-1 byte.
//! Characters outside Latin-1 become the nearest Latin-1 text: typographic quotes and dashes
//! their ASCII forms, letters of Latin Extended-A and the Romanian comma letters their base
//! letter, a few symbols a spelled-out form; anything else `?`. Combining marks are dropped,
//! so decomposed letters keep their base. Mappings follow the Unicode character names.

/// Base letters for U+0100..=U+017F (Latin Extended-A), in code point order.
const EXTENDED_A: [&str; 128] = [
    "A", "a", "A", "a", "A", "a", "C", "c", "C", "c", "C", "c", "C", "c", "D", "d", // 0100
    "D", "d", "E", "e", "E", "e", "E", "e", "E", "e", "E", "e", "G", "g", "G", "g", // 0110
    "G", "g", "G", "g", "H", "h", "H", "h", "I", "i", "I", "i", "I", "i", "I", "i", // 0120
    "I", "i", "IJ", "ij", "J", "j", "K", "k", "k", "L", "l", "L", "l", "L", "l", "L", // 0130
    "l", "L", "l", "N", "n", "N", "n", "N", "n", "'n", "N", "n", "O", "o", "O", "o", // 0140
    "O", "o", "OE", "oe", "R", "r", "R", "r", "R", "r", "S", "s", "S", "s", "S", "s", // 0150
    "S", "s", "T", "t", "T", "t", "T", "t", "U", "u", "U", "u", "U", "u", "U", "u", // 0160
    "U", "u", "U", "u", "W", "w", "Y", "y", "Y", "Z", "z", "Z", "z", "Z", "z", "s", // 0170
];

/// The Latin-1 replacement for one character outside Latin-1 (`""`: dropped).
fn replacement(c: char) -> &'static str {
    match u32::from(c) {
        cp @ 0x0100..=0x017F => EXTENDED_A[(cp - 0x0100) as usize],
        0x0218 => "S", // S with comma below (Romanian)
        0x0219 => "s",
        0x021A => "T", // T with comma below (Romanian)
        0x021B => "t",
        0x0192 => "f",
        0x0300..=0x036F => "",                   // combining marks
        0x200B..=0x200D | 0x2060 | 0xFEFF => "", // zero-width characters
        0x2000..=0x200A | 0x202F | 0x205F | 0x3000 => " ",
        0x2010..=0x2015 | 0x2212 => "-",
        0x2018..=0x201B | 0x2032 => "'",
        0x201C..=0x201F | 0x2033 => "\"",
        0x2022 => "\u{B7}", // bullet → middle dot
        0x2026 => "...",
        0x20AC => "EUR",
        0x2122 => "(TM)",
        _ => "?",
    }
}

/// `text` in Latin-1 characters only (every `char` ≤ U+00FF).
pub fn to_latin1(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if u32::from(c) <= 0xFF {
            out.push(c);
        } else {
            out.push_str(replacement(c));
        }
    }
    out
}

/// Latin-1 bytes of text that [`to_latin1`] produced (any other character becomes `?`).
pub fn latin1_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin1_characters_pass_through() {
        let s = "Café crème, Ångström, Ærøskøbing, Größe, ÿ, «»";
        assert_eq!(to_latin1(s), s);
        assert_eq!(latin1_bytes("é"), [0xE9]);
    }

    #[test]
    fn typographic_punctuation() {
        assert_eq!(to_latin1("Guns N\u{2019} Roses"), "Guns N' Roses");
        assert_eq!(
            to_latin1("\u{201C}Live\u{201D} \u{2013} part\u{2014}two\u{2026}"),
            "\"Live\" - part-two..."
        );
        assert_eq!(
            to_latin1("5\u{20AC} \u{2022} Brand\u{2122}"),
            "5EUR \u{B7} Brand(TM)"
        );
        assert_eq!(to_latin1("a\u{200B}b\u{00A0}c\u{2009}d"), "ab\u{00A0}c d");
    }

    #[test]
    fn letters_lose_their_accents() {
        assert_eq!(
            to_latin1("Ștefan Țăranu – Crăciun fericit"),
            "Stefan Taranu - Craciun fericit"
        );
        assert_eq!(
            to_latin1("Şerban Ţuţea"),
            "Serban Tutea",
            "cedilla forms too"
        );
        assert_eq!(
            to_latin1("Łódź Wrocław Gdańsk Żółć"),
            "Lódz Wroclaw Gdansk Zólc"
        );
        assert_eq!(
            to_latin1("Dvořák Ľubomír Œuvre ĳ"),
            "Dvorák Lubomír OEuvre ij"
        );
        assert_eq!(to_latin1("Ő ű Ÿ ſ"), "O u Y s");
        // Decomposed input: the combining mark is dropped, the base letter stays.
        assert_eq!(to_latin1("s\u{0326}t\u{0326}"), "st");
    }

    #[test]
    fn everything_else_becomes_a_question_mark() {
        assert_eq!(to_latin1("Ελλάδα 日本 🎵"), "?????? ?? ?");
        for c in ['\u{0100}', '\u{017F}', '\u{0218}', '\u{FFFF}', '\u{10FFFF}'] {
            let out = to_latin1(&c.to_string());
            assert!(out.chars().all(|c| u32::from(c) <= 0xFF), "{c:?} → {out:?}");
        }
    }

    #[test]
    fn the_table_is_complete_and_ascii() {
        for (i, s) in EXTENDED_A.iter().enumerate() {
            assert!(!s.is_empty() && s.is_ascii(), "U+{:04X}", 0x100 + i);
        }
        // Spot checks against the character names.
        assert_eq!(to_latin1("\u{0102}\u{0103}"), "Aa"); // A/a with breve
        assert_eq!(to_latin1("\u{0141}\u{0142}"), "Ll"); // L/l with stroke
        assert_eq!(to_latin1("\u{0160}\u{0161}"), "Ss"); // S/s with caron
        assert_eq!(to_latin1("\u{017D}\u{017E}"), "Zz"); // Z/z with caron
        assert_eq!(to_latin1("\u{0152}\u{0153}"), "OEoe"); // ligature OE
        assert_eq!(to_latin1("\u{0149}"), "'n"); // n preceded by apostrophe
    }
}
