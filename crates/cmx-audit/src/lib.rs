//! The audit log (docs/SPEC.md "Security model"): who was on air, who changed what, and which
//! logins were refused.
//!
//! - [`Record`]: one line, in JSON. The format is `docs/schema/audit-v1.json`.
//! - [`Files`]: one file per day, deleted by age and size.
//! - [`read()`]: the newest lines that match a [`Query`].
//!
//! Nothing here is async, and all of it may wait for the disk.
#![forbid(unsafe_code)]

mod files;
mod read;
mod record;
pub mod time;

pub use files::{Failed, Files, Limits, Part, create_dir};
pub use read::{Cursor, Page, Query, read, scan};
pub use record::{Change, Event, Kind, Record, TokenRef, VERSION, Who};

/// The directory of the files, inside the server's state directory.
pub const DIR: &str = "audit";
