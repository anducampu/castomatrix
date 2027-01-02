//! Access tokens and the state file they are kept in (docs/SPEC.md "Identity and access").
//!
//! - [`listen_key`]: permanent keys for listeners' devices. No I/O.
//! - [`listener`]: signed tokens that open private mounts. No I/O.
//! - [`token`]: what a token looks like and what it may do. No I/O.
//! - [`revoked`]: users and signed tokens whose streams were ended. No I/O.
//! - [`store`]: the state file (`state.redb`), its schema version and upgrades.
//! - [`stats`]: the hours listened (`stats.redb`), in a file of their own: they grow, and if they are damaged
//!   nobody is refused.
//! - [`Tokens`]: the tokens and listen keys the server knows, checked in memory and changed on disk.
#![forbid(unsafe_code)]

mod copy;
mod db;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
pub mod listen_key;
pub mod listener;
pub mod revoked;
pub mod stats;
pub mod store;
pub mod tier;
pub mod token;
mod tokens;

pub use listen_key::{ListenKey, ListenKeyChange, ListenKeyError, NewListenKey};
pub use store::{Store, StoreError};
pub use token::{
    DEFAULT_PRIORITY, NewToken, PREFIX, PRIORITIES, Permission, Presented, Role, Secret, Token,
    TokenError,
};
pub use tokens::{ChangeError, Position, Refused, Tokens, revokes_on};

/// Seconds since 1970, the only form of time that is stored.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
