//! `castomatrix import`: turns an `icecast.xml` into a Castomatrix config.
//!
//! [`convert`] is a plain function from text to text, without files, network or clock. What the
//! settings of Icecast do was observed on running servers
//! (`tests/fixtures/observed/icecast-2.4.4/README.md`); none of its files were read.

mod files;
mod links;
mod map;
mod write;
mod xml;

use std::fmt;
use std::path::Path;

pub use files::{Args, run};
pub use xml::{MAX_SIZE, decode};

/// Most mounts an import makes.
pub const MAX_MOUNTS: usize = 1000;

/// Why a file can't be imported. Never quotes it: it is full of passwords.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ImportError {
    #[error("the file is too large for an icecast.xml")]
    TooLarge,
    #[error("the file is neither UTF-8 nor marked as ISO-8859-1")]
    Encoding,
    #[error("line {0}: not well-formed XML (a tag not closed, or a bare & or < in a value?)")]
    Xml(u32),
    #[error("the file ends in the middle: is a part missing, or a tag not closed?")]
    CutOff,
    #[error("the file has a document type declaration (<!DOCTYPE …>), which is not supported")]
    Dtd,
    #[error("this is not an icecast.xml: it doesn't start with <icecast>")]
    NotIcecast,
    #[error("more than {MAX_MOUNTS} mounts")]
    TooManyMounts,
    #[error("--mount {0}")]
    Mount(String),
    #[error("--status: not the JSON of an Icecast's /status-json.xsl")]
    Status,
    #[error("--relay-from: {0}")]
    RelayFrom(String),
    #[error("the new config would not be valid ({0}); please report this")]
    Output(String),
}

/// What the command line adds to the file.
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// Mounts that the file may not name.
    pub mounts: &'a [String],
    /// The body of `/status-json.xsl` of the running server: its mounts are added too.
    pub status: Option<&'a str>,
    /// Every mount gets a relay from this server.
    pub relay_from: Option<&'a str>,
    /// Where the secrets file will be.
    pub secrets_file: &'a Path,
}

/// A password from the file. Its `Debug` doesn't show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    /// The name the config uses.
    pub name: String,
    /// The password, or none: it can't be kept, and a new one has to be made.
    pub password: Option<String>,
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({})", self.name)
    }
}

/// Something the station should know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// Line of the `icecast.xml`.
    pub line: Option<u32>,
    /// Needs a decision or a change elsewhere.
    pub important: bool,
    pub text: String,
}

/// The result of an import.
#[derive(Debug, Clone)]
pub struct Imported {
    /// The new `castomatrix.toml`.
    pub config: String,
    pub mounts: usize,
    /// To be hashed, for the secrets file.
    pub secrets: Vec<Secret>,
    /// Passwords of relays, which are sent as they are: for the environment.
    pub environment: Vec<Secret>,
    /// Important ones first, then by line.
    pub notes: Vec<Note>,
}

/// Converts the text of an `icecast.xml`.
pub fn convert(text: &str, options: &Options) -> Result<Imported, ImportError> {
    let doc = xml::parse(text)?;
    map::Map::new(options, xml::Item::root(&doc)).convert()
}

#[cfg(test)]
mod tests;
