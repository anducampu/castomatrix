//! The REST API `/api/v1` (docs/SPEC.md "Operations and observability"): which endpoints there
//! are, what they need and what they answer. No I/O: `cmx-server` serves them.
//!
//! - [`Endpoint`]: paths, methods and the [`Need`] of each.
//! - [`answers`]: the JSON.
//! - [`query`]: the query strings of the lists.
//! - [`OPENAPI`]: the description, written by hand and compared with the other two by tests.
#![forbid(unsafe_code)]

pub mod answers;
mod endpoint;
pub mod query;

pub use endpoint::{Endpoint, NO_MOUNT_SUFFIX, Need, mount_url};

/// The OpenAPI 3.1 description, as `GET /api/v1/openapi.json` answers it.
pub const OPENAPI: &str = include_str!("../openapi.json");
/// Listeners, audit events or session records in one answer, at most.
pub const MAX_PAGE: usize = 1000;
/// Listeners, audit events or session records in one answer, if the request doesn't say.
pub const DEFAULT_PAGE: usize = 100;
