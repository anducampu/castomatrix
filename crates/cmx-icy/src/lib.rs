//! ICY / Icecast-compatible wire protocol (spec: "Delivery outputs", "Metadata").
//!
//! Clean-room implementation: behaviour is taken from public descriptions of the ICY
//! protocol and from observing servers over the network. Do not port Icecast code.

#![forbid(unsafe_code)]

pub mod auth;
pub mod chunked;
pub mod deinterleave;
pub mod interleave;
pub mod metadata;
pub mod proxy;
pub mod query;
pub mod request;
pub mod response;

/// Default number of audio bytes between ICY metadata blocks.
pub const DEFAULT_METAINT: usize = 16_000;
