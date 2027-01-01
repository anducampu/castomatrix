//! Access tokens and the state file they are kept in (docs/SPEC.md "Identity and access").
//!
//! - [`listener`]: signed tokens that open private mounts. No I/O.
//! - [`token`]: what a token looks like and what it may do. No I/O.
//! - [`store`]: the state file (`state.redb`), its schema version and upgrades.
//! - [`Tokens`]: the tokens the server knows, checked in memory and changed on disk.
#![forbid(unsafe_code)]

mod copy;
pub mod listener;
pub mod store;
pub mod token;
mod tokens;

pub use store::{Store, StoreError};
pub use token::{
    DEFAULT_PRIORITY, NewToken, PREFIX, PRIORITIES, Permission, Presented, Role, Secret, Token,
    TokenError,
};
pub use tokens::{ChangeError, Refused, Tokens};

/// Seconds since 1970, the only form of time that is stored.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
