//! Ogg for Castomatrix (spec "Metadata → Opus specifics"): page parsing with CRC checks,
//! codec identification and header capture for Opus, Vorbis and FLAC, and chain handling.
//!
//! Clean-room: from RFC 3533 (Ogg), RFC 7845 (Ogg Opus), the Vorbis I specification and the
//! FLAC Ogg mapping, never from Icecast code.

#![forbid(unsafe_code)]

pub mod chain;
mod close;
mod cut;
pub mod page;
pub mod stream;

pub use chain::{Rechainer, header_comments};
pub use close::closing_page;
pub use stream::{OggCodec, OggError, OggEvent, OggSplitter};
