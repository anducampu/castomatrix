//! What each fuzz target feeds to its parser, and what must hold whatever the input is.
//!
//! No panic, no overflow and no endless loop are checked by the fuzzer itself. On top of that:
//! - the network cuts a stream anywhere, so a parser fed in pieces must find the same as one fed
//!   at once ([`pieces`]);
//! - buffers stay within their limits;
//! - what we send on is valid.
//!
//! The input is the raw format, without control bytes, so that any captured stream is a seed. What
//! else a target needs (where to cut) is derived from the input itself.

pub mod adts;
pub mod api_body;
pub mod api_path;
pub mod api_query;
pub mod audit;
pub mod callback_answer;
pub mod chunked;
pub mod config;
pub mod deinterleave;
pub mod detect;
pub mod dns;
pub mod flac;
pub mod forwarded;
pub mod icy;
pub mod import;
pub mod listen_key;
pub mod listener_token;
pub mod login;
pub mod metadata;
pub mod mp3;
pub mod networks;
pub mod ogg;
pub mod proxy_header;
pub mod request;
pub mod response;
pub mod revoke;
pub mod sessions;
pub mod state;
mod sync;
pub mod tls;
pub mod token;

/// Numbers derived from the input: the same input always gives the same run.
pub struct Numbers(u64);

impl Numbers {
    pub fn of(data: &[u8]) -> Self {
        // FNV-1a.
        Self(data.iter().fold(0xCBF2_9CE4_8422_2325, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3)
        }))
    }

    /// 0 up to `n`, without it.
    pub fn below(&mut self, n: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n.max(1) as u64) as usize
    }
}

/// `data` as a network might deliver it: single bytes, small pieces and large ones.
pub fn pieces(data: &[u8]) -> Vec<&[u8]> {
    let mut numbers = Numbers::of(data);
    let most = [1, 7, 64, 1500, 16 * 1024][numbers.below(5)];
    let mut rest = data;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (piece, after) = rest.split_at((1 + numbers.below(most)).min(rest.len()));
        out.push(piece);
        rest = after;
    }
    out
}

/// Text that may be shown and logged: cleaned, and not too long.
fn check_text(text: &str) {
    assert!(
        !text.chars().any(cmx_meta::is_unwanted),
        "unwanted character in {text:?}"
    );
    assert!(text.chars().count() <= cmx_meta::MAX_FIELD_CHARS);
}

/// The same for all of a title's fields.
fn check_metadata(m: &cmx_meta::Metadata) {
    for text in [&m.stream_title, &m.title, &m.artist, &m.album]
        .into_iter()
        .flatten()
        .chain(m.tags.keys())
        .chain(m.tags.values())
    {
        check_text(text);
    }
    if let Some(url) = &m.artwork_url {
        assert!(!url.chars().any(cmx_meta::is_unwanted), "{url:?}");
    }
}
