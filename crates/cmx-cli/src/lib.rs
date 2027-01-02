//! What the `castomatrix` command does besides running the server; a library so that the parts that
//! read files from elsewhere can be fuzzed.

#![forbid(unsafe_code)]

pub mod audit;
mod csv;
pub mod hash_password;
pub mod hours;
pub mod import;
pub mod listen_key;
pub mod listener_token;
pub mod sessions;
pub mod songs;
pub mod token;
pub mod webhook;
