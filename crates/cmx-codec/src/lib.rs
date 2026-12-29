//! Codec framing for pass-through ingest: detect the codec from the stream, split it into whole
//! frames, and group them into chunks for the ring (spec "Ingest", "Data path"). Ogg lives in
//! `cmx-ogg`.
//!
//! Clean-room: frame formats come from public specifications and descriptions, never from
//! Icecast code.

#![forbid(unsafe_code)]

pub mod adts;
pub mod chunker;
pub mod detect;
pub mod flac;
pub mod mp3;
pub mod sync;

use std::fmt;
use std::time::Duration;

use bytes::Bytes;

pub use sync::Dropped;

/// A codec Castomatrix recognises in a source stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Codec {
    /// MPEG audio (MP3; Layer I/II too).
    Mp3,
    /// AAC in ADTS framing (LC, HE-AAC, HE-AACv2).
    Aac,
    /// Ogg (Opus, Vorbis or FLAC inside; told apart by `cmx-ogg`).
    Ogg,
    /// Native FLAC (`fLaC`).
    Flac,
}

impl Codec {
    /// Default `Content-Type` for listeners.
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Mp3 => "audio/mpeg",
            Self::Aac => "audio/aac",
            Self::Ogg => "audio/ogg",
            Self::Flac => "audio/flac",
        }
    }
}

impl fmt::Display for Codec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Mp3 => "mp3",
            Self::Aac => "aac",
            Self::Ogg => "ogg",
            Self::Flac => "flac",
        })
    }
}

/// A codec-neutral audio frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFrame {
    pub data: Bytes,
    pub duration: Duration,
}

/// A frame splitter for one detected codec, so callers don't need to know which.
#[derive(Debug)]
pub enum Splitter {
    Mp3(mp3::Mp3Splitter, Vec<mp3::Frame>),
    Aac(adts::AdtsSplitter, Vec<adts::Frame>),
}

impl Splitter {
    /// A splitter for `codec`, or `None` if it isn't supported yet (Ogg, native FLAC).
    pub fn for_codec(codec: Codec) -> Option<Self> {
        match codec {
            Codec::Mp3 => Some(Self::Mp3(mp3::Mp3Splitter::new(), Vec::new())),
            Codec::Aac => Some(Self::Aac(adts::AdtsSplitter::new(), Vec::new())),
            Codec::Ogg | Codec::Flac => None,
        }
    }

    /// Feeds bytes in and appends every complete frame to `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<AudioFrame>) {
        fn convert<H>(frames: &mut Vec<sync::Frame<H>>, out: &mut Vec<AudioFrame>) {
            out.extend(frames.drain(..).map(|f| AudioFrame {
                data: f.data,
                duration: f.duration,
            }));
        }
        match self {
            Self::Mp3(s, scratch) => {
                s.feed(input, scratch);
                convert(scratch, out);
            }
            Self::Aac(s, scratch) => {
                s.feed(input, scratch);
                convert(scratch, out);
            }
        }
    }

    /// ID3v2 tags met since the last call (their first `MAX_TAG_CAPTURE` bytes), for
    /// in-band titles.
    pub fn take_tags(&mut self) -> Vec<bytes::Bytes> {
        match self {
            Self::Mp3(s, _) => s.take_tags(),
            Self::Aac(s, _) => s.take_tags(),
        }
    }

    /// What was dropped so far.
    pub fn dropped(&self) -> Dropped {
        match self {
            Self::Mp3(s, _) => s.dropped(),
            Self::Aac(s, _) => s.dropped(),
        }
    }

    /// Bitrate in kbit/s if the codec's frame headers carry one (MP3), from the last frame.
    pub fn bitrate_kbps(&self) -> Option<u32> {
        match self {
            Self::Mp3(s, _) => s.last_header().map(|h| h.bitrate_kbps),
            Self::Aac(..) => None,
        }
    }

    /// Junk bytes since the last good frame.
    pub fn junk_run(&self) -> u64 {
        match self {
            Self::Mp3(s, _) => s.junk_run(),
            Self::Aac(s, _) => s.junk_run(),
        }
    }
}
