//! Titles from inside a stream (ID3v2, Vorbis comments) and from the API (JSON).

use cmx_meta::inband::{from_id3v2, from_vorbis_comment};
use cmx_meta::json::{MAX_DELAY_MS, PatchV1, PostV1};

pub fn run(data: &[u8]) {
    for found in [from_id3v2(data), from_vorbis_comment(data)]
        .into_iter()
        .flatten()
    {
        crate::check_metadata(&found);
    }
    if let Ok((found, delay)) = PostV1::parse(data) {
        crate::check_metadata(&found);
        assert!(delay <= MAX_DELAY_MS);
    }
    if let Ok(patch) = PatchV1::parse(data) {
        let old = cmx_meta::Metadata::from_song("Artist - Title");
        if let Ok(new) = patch.apply(&old) {
            crate::check_metadata(&new);
            assert!(!new.display_title().is_empty());
            // The same change again changes nothing.
            assert_eq!(patch.apply(&new).as_ref(), Ok(&new));
        }
    }
    if let Some(comment) = cmx_codec::flac::vorbis_comment(data) {
        from_vorbis_comment(comment);
    }
    let text = String::from_utf8_lossy(data);
    let clean = cmx_meta::sanitize(&text);
    crate::check_text(&clean);
    assert_eq!(cmx_meta::sanitize(&clean), clean);
    let latin1 = cmx_meta::latin1::to_latin1(&clean);
    assert!(latin1.chars().all(|c| u32::from(c) < 256));
}
