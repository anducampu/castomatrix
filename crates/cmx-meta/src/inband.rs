//! Titles carried inside the source stream (spec "Metadata → Where metadata comes from", 3):
//! Vorbis comments (Ogg Opus `OpusTags`, the Vorbis comment header, FLAC `VORBIS_COMMENT`
//! blocks) and ID3v2 tags in MP3/AAC streams. The result is [`Metadata`] with
//! [`Origin::Inband`], sanitised like every other title.
//!
//! Formats from public specifications only: the Vorbis I comment header (also used by RFC
//! 7845 and FLAC) and the ID3v2.2/2.3/2.4 structure documents. Every input is untrusted:
//! lengths are checked, nothing is allocated beyond the input, malformed parts are skipped.

use crate::{Metadata, Origin, sanitize};

fn meta(title: Option<String>, artist: Option<String>, album: Option<String>) -> Option<Metadata> {
    let clean = |v: Option<String>| v.map(|s| sanitize(&s)).filter(|s| !s.is_empty());
    let (title, artist, album) = (clean(title), clean(artist), clean(album));
    if title.is_none() && artist.is_none() {
        return None;
    }
    Some(Metadata {
        title,
        artist,
        album,
        origin: Origin::Inband,
        ..Metadata::default()
    })
}

/// A Vorbis comment body (after any magic: vendor length, vendor, count, comments). Uses the
/// first `TITLE`, `ARTIST` and `ALBUM` (keys case-insensitive). `None` without a title or
/// artist, or if the body is malformed before any comment could be read.
pub fn from_vorbis_comment(body: &[u8]) -> Option<Metadata> {
    let u32_at = |at: usize| -> Option<usize> {
        let b = body.get(at..at.checked_add(4)?)?;
        usize::try_from(u32::from_le_bytes(b.try_into().ok()?)).ok()
    };
    let vendor = u32_at(0)?;
    let mut at = 4usize.checked_add(vendor)?;
    let count = u32_at(at)?;
    at += 4;
    let (mut title, mut artist, mut album) = (None, None, None);
    for _ in 0..count {
        let Some(len) = u32_at(at) else { break };
        let Some(c) = at
            .checked_add(4)
            .and_then(|s| body.get(s..s.checked_add(len)?))
        else {
            break;
        };
        at += 4 + len;
        let Some(eq) = c.iter().position(|&b| b == b'=') else {
            continue;
        };
        let (key, value) = (&c[..eq], &c[eq + 1..]);
        let Ok(value) = std::str::from_utf8(value) else {
            continue; // comments are UTF-8 by definition; skip broken ones
        };
        let slot = if key.eq_ignore_ascii_case(b"TITLE") {
            &mut title
        } else if key.eq_ignore_ascii_case(b"ARTIST") {
            &mut artist
        } else if key.eq_ignore_ascii_case(b"ALBUM") {
            &mut album
        } else {
            continue;
        };
        if slot.is_none() {
            *slot = Some(value.to_owned());
        }
    }
    meta(title, artist, album)
}

/// Undoes ID3 unsynchronisation (`FF 00` → `FF`).
fn unsync(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev_ff = false;
    for &b in data {
        if prev_ff && b == 0 {
            prev_ff = false;
            continue;
        }
        out.push(b);
        prev_ff = b == 0xFF;
    }
    out
}

fn syncsafe(b: &[u8]) -> Option<usize> {
    if b.len() != 4 || b.iter().any(|&x| x & 0x80 != 0) {
        return None;
    }
    Some(b.iter().fold(0usize, |acc, &x| (acc << 7) | usize::from(x)))
}

fn be(b: &[u8]) -> usize {
    b.iter().fold(0usize, |acc, &x| (acc << 8) | usize::from(x))
}

/// An ID3 text frame body: encoding byte, then text; the first of several values.
fn id3_text(body: &[u8]) -> Option<String> {
    let (&enc, text) = body.split_first()?;
    let utf16 = |bytes: &[u8], big_endian: bool| -> String {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| {
                if big_endian {
                    u16::from_be_bytes([c[0], c[1]])
                } else {
                    u16::from_le_bytes([c[0], c[1]])
                }
            })
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    };
    let s = match enc {
        0 => text
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| char::from(b))
            .collect(),
        1 => match text {
            [0xFF, 0xFE, rest @ ..] => utf16(rest, false),
            [0xFE, 0xFF, rest @ ..] => utf16(rest, true),
            _ => return None,
        },
        2 => utf16(text, true),
        3 => {
            let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
            String::from_utf8_lossy(&text[..end]).into_owned()
        }
        _ => return None,
    };
    Some(s)
}

/// An ID3v2 tag (from its `ID3` header; possibly cut short: frames past the end are simply not
/// found). Reads TIT2/TPE1/TALB (v2.3, v2.4) or TT2/TP1/TAL (v2.2).
pub fn from_id3v2(tag: &[u8]) -> Option<Metadata> {
    if tag.len() < 10 || &tag[..3] != b"ID3" {
        return None;
    }
    let version = tag[3];
    let flags = tag[5];
    let size = syncsafe(&tag[6..10])?;
    let end = 10usize.checked_add(size)?.min(tag.len());
    let mut body = tag[10..end].to_vec();
    // v2.2/v2.3: unsynchronisation covers the whole tag. v2.4: per frame (below).
    let whole_unsync = flags & 0x80 != 0;
    if whole_unsync && version < 4 {
        body = unsync(&body);
    }
    let mut at = 0usize;
    if flags & 0x40 != 0 && version >= 3 {
        // Extended header: v2.3 size excludes its 4 bytes; v2.4 size (syncsafe) includes them.
        let ext = body.get(..4)?;
        at = if version == 3 {
            be(ext).checked_add(4)?
        } else {
            syncsafe(ext)?
        };
    }
    let (id_len, header_len) = if version == 2 { (3, 6) } else { (4, 10) };
    let (mut title, mut artist, mut album) = (None, None, None);
    while at + header_len <= body.len() {
        let h = &body[at..at + header_len];
        if h[0] == 0 {
            break; // padding
        }
        let id = &h[..id_len];
        let len = match version {
            2 => be(&h[3..6]),
            3 => be(&h[4..8]),
            _ => match syncsafe(&h[4..8]) {
                Some(l) => l,
                None => break,
            },
        };
        let start = at + header_len;
        let Some(stop) = start.checked_add(len) else {
            break;
        };
        let Some(raw) = body.get(start..stop) else {
            break;
        };
        at = stop;
        let slot = match id {
            b"TIT2" | b"TT2" => &mut title,
            b"TPE1" | b"TP1" => &mut artist,
            b"TALB" | b"TAL" => &mut album,
            _ => continue,
        };
        let mut data = raw.to_vec();
        if version == 4 {
            let fmt = h[9];
            if fmt & 0x0C != 0 {
                continue; // compressed or encrypted
            }
            if fmt & 0x02 != 0 || whole_unsync {
                data = unsync(&data);
            }
            if fmt & 0x01 != 0 {
                data = data.get(4..).map(<[u8]>::to_vec).unwrap_or_default(); // data length indicator
            }
        } else if version == 3 && h[9] & 0xC0 != 0 {
            continue; // compressed or encrypted
        }
        if slot.is_none() {
            *slot = id3_text(&data);
        }
    }
    meta(title, artist, album)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vc(entries: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(b"vnd");
        b.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for e in entries {
            b.extend_from_slice(&(e.len() as u32).to_le_bytes());
            b.extend_from_slice(e);
        }
        b
    }

    #[test]
    fn vorbis_comments() {
        let m = from_vorbis_comment(&vc(&[
            b"ENCODER=x",
            b"title=Cr\xc4\x83ciun",
            b"ARTIST=\xc8\x98tefan",
            b"TITLE=second title ignored",
            b"ALBUM=  A\x07lbum ",
        ]))
        .unwrap();
        assert_eq!(m.origin, Origin::Inband);
        assert_eq!(m.display_title(), "Ștefan - Crăciun");
        assert_eq!(m.album.as_deref(), Some("Album"));
        assert_eq!(from_vorbis_comment(&vc(&[b"ENCODER=x", b"ALBUM=a"])), None);
        assert_eq!(from_vorbis_comment(&vc(&[b"TITLE=   "])), None);
        assert!(from_vorbis_comment(&vc(&[b"TITLE=\xff\xfe", b"ARTIST=ok"])).is_some());
    }

    #[test]
    fn malformed_vorbis_comments_never_panic() {
        let good = vc(&[b"TITLE=x", b"ARTIST=y"]);
        for cut in 0..good.len() {
            let _ = from_vorbis_comment(&good[..cut]);
        }
        let mut huge = good.clone();
        huge[7..11].copy_from_slice(&u32::MAX.to_le_bytes()); // comment count
        assert!(
            from_vorbis_comment(&huge).is_some(),
            "stops at the end of the input"
        );
        let mut bad_len = good;
        bad_len[11..15].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(from_vorbis_comment(&bad_len), None);
        assert_eq!(from_vorbis_comment(&[0xFF; 4]), None);
    }

    fn syncsafe_bytes(n: usize) -> [u8; 4] {
        [
            (n >> 21) as u8 & 0x7F,
            (n >> 14) as u8 & 0x7F,
            (n >> 7) as u8 & 0x7F,
            n as u8 & 0x7F,
        ]
    }

    fn id3(version: u8, flags: u8, frames: &[(&[u8], Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, data) in frames {
            body.extend_from_slice(id);
            match version {
                2 => body.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]),
                3 => body.extend_from_slice(&(data.len() as u32).to_be_bytes()),
                _ => body.extend_from_slice(&syncsafe_bytes(data.len())),
            }
            if version > 2 {
                body.extend_from_slice(&[0, 0]);
            }
            body.extend_from_slice(data);
        }
        body.extend_from_slice(&[0; 16]); // padding
        let mut t = b"ID3".to_vec();
        t.extend_from_slice(&[version, 0, flags]);
        t.extend_from_slice(&syncsafe_bytes(body.len()));
        t.extend(body);
        t
    }

    fn text(enc: u8, s: &[u8]) -> Vec<u8> {
        let mut v = vec![enc];
        v.extend_from_slice(s);
        v
    }

    #[test]
    fn id3_versions_and_encodings() {
        let utf16le_bom = {
            let mut v = vec![0xFF, 0xFE];
            for u in "Ștefan".encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v.extend_from_slice(&[0, 0]);
            v
        };
        let utf16be: Vec<u8> = "Album".encode_utf16().flat_map(u16::to_be_bytes).collect();
        let t = id3(
            3,
            0,
            &[
                (b"TPE1", text(1, &utf16le_bom)),
                (b"APIC", vec![0; 1000]),
                (b"TIT2", text(0, b"Caf\xe9\0")),
                (b"TALB", text(2, &utf16be)),
            ],
        );
        let m = from_id3v2(&t).unwrap();
        assert_eq!(m.display_title(), "Ștefan - Café");
        assert_eq!(m.album.as_deref(), Some("Album"));

        let t = id3(
            4,
            0,
            &[(b"TIT2", text(3, "Crăciun\0second value".as_bytes()))],
        );
        assert_eq!(from_id3v2(&t).unwrap().title.as_deref(), Some("Crăciun"));
        let t = id3(
            2,
            0,
            &[(b"TT2", text(0, b"Old")), (b"TP1", text(0, b"Tag"))],
        );
        assert_eq!(from_id3v2(&t).unwrap().display_title(), "Tag - Old");
        assert_eq!(
            from_id3v2(&id3(3, 0, &[(b"TALB", text(0, b"only album"))])),
            None
        );
    }

    #[test]
    fn id3_unsync_and_extended_headers() {
        // v2.4 frame with per-frame unsync and a data length indicator.
        let mut data = vec![0, 0, 0, 5];
        data.extend(text(0, b"\xff\x00T\xff\x00"));
        let mut t = id3(4, 0, &[(b"TIT2", data)]);
        t[10 + 9] = 0x03; // frame format flags: unsync + data length indicator
        assert_eq!(from_id3v2(&t).unwrap().title.as_deref(), Some("ÿTÿ"));
        // v2.3 whole-tag unsync.
        let t = id3(3, 0x80, &[(b"TIT2", text(0, b"A\xff\x00B"))]);
        assert_eq!(from_id3v2(&t).unwrap().title.as_deref(), Some("AÿB"));
        // v2.3 extended header (6 bytes + its 4-byte size).
        let mut t = id3(3, 0x40, &[(b"TIT2", text(0, b"Ext"))]);
        let ext = [0, 0, 0, 6, 0, 0, 0, 0, 0, 0];
        t.splice(10..10, ext);
        let size = syncsafe_bytes(t.len() - 10);
        t[6..10].copy_from_slice(&size);
        assert_eq!(from_id3v2(&t).unwrap().title.as_deref(), Some("Ext"));
        // Compressed frames are skipped.
        let mut t = id3(
            4,
            0,
            &[(b"TIT2", text(0, b"zipped")), (b"TPE1", text(0, b"Plain"))],
        );
        t[10 + 9] = 0x08;
        let m = from_id3v2(&t).unwrap();
        assert_eq!((m.title, m.artist.as_deref()), (None, Some("Plain")));
    }

    #[test]
    fn truncated_or_malformed_id3_never_panics() {
        let t = id3(
            4,
            0x40,
            &[
                (b"TIT2", text(1, &[0xFF, 0xFE, 0x41])),
                (b"TPE1", text(9, b"x")),
            ],
        );
        for cut in 0..t.len() {
            let _ = from_id3v2(&t[..cut]);
        }
        let mut t = id3(3, 0, &[(b"TIT2", text(0, b"x"))]);
        t[10 + 4..10 + 8].copy_from_slice(&u32::MAX.to_be_bytes()); // frame size beyond the end
        assert_eq!(from_id3v2(&t), None);
        let mut t = id3(3, 0, &[(b"TIT2", text(0, b"Cut short"))]);
        t.truncate(20); // the capture stopped early
        assert_eq!(from_id3v2(&t), None);
        assert_eq!(
            from_id3v2(b"ID3\x03\x00\x00\x80\x00\x00\x00"),
            None,
            "bad syncsafe size"
        );
        assert_eq!(from_id3v2(b"TAG"), None);
    }
}
