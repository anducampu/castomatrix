//! DNS messages, without I/O: questions and their answers (RFC 1035), changes to a zone (RFC 2136)
//! and their signatures (TSIG, RFC 8945). Only what a certificate by DNS-01 needs: `TXT` records are
//! set and removed, and `NS`, `SOA`, `CNAME` and `TXT` records are asked for.
//!
//! Answers come from the network and may be anything: [`Message::parse`] never panics and never
//! takes more memory than the message has.

#![forbid(unsafe_code)]

mod message;
mod name;
mod tsig;

pub use message::{Data, Message, ParseError, Record, RecordType, Update, code_name, query};
pub use name::{Name, NameError};
pub use tsig::{Algorithm, Key, SignatureError};
