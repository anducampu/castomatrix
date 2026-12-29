//! Reads the XML of an `icecast.xml` into sections and settings, with their line numbers.

use roxmltree::{Document, Node, ParsingOptions};

use super::ImportError;

/// Far more than any real file.
pub const MAX_SIZE: usize = 1024 * 1024;

/// The file as text: UTF-8, or Latin-1 if it says so.
pub fn decode(bytes: &[u8]) -> Result<String, ImportError> {
    if bytes.len() > MAX_SIZE {
        return Err(ImportError::TooLarge);
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let first = bytes.split(|b| *b == b'>').next().unwrap_or_default();
    let first = String::from_utf8_lossy(first).to_ascii_lowercase();
    let latin1 = first.starts_with("<?xml")
        && ["iso-8859-1", "latin1", "latin-1"]
            .iter()
            .any(|name| first.contains(name));
    if latin1 {
        return Ok(bytes.iter().map(|b| char::from(*b)).collect());
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| ImportError::Encoding)
}

/// Parses `text`, whose root must be `<icecast>`. Document type declarations are refused, and
/// with them every entity a file could define.
pub(super) fn parse(text: &str) -> Result<Document<'_>, ImportError> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 100_000,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(text, options).map_err(|e| match e {
        roxmltree::Error::DtdDetected => ImportError::Dtd,
        roxmltree::Error::NodesLimitReached => ImportError::TooLarge,
        roxmltree::Error::UnclosedRootNode | roxmltree::Error::UnexpectedEndOfStream => {
            ImportError::CutOff
        }
        // Only the line: the parser's own message may quote a password.
        e => ImportError::Xml(e.pos().row),
    })?;
    if doc.root_element().tag_name().name() == "icecast" {
        Ok(doc)
    } else {
        Err(ImportError::NotIcecast)
    }
}

/// One setting or block of the file.
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Item<'a>(Node<'a, 'a>);

impl<'a> Item<'a> {
    pub(super) fn root(doc: &'a Document<'a>) -> Self {
        Self(doc.root_element())
    }

    pub(super) fn name(self) -> &'a str {
        self.0.tag_name().name()
    }

    pub(super) fn line(self) -> u32 {
        self.0.document().text_pos_at(self.0.range().start).row
    }

    /// Its text as written, spaces included.
    pub(super) fn text(self) -> String {
        self.0
            .children()
            .filter(Node::is_text)
            .filter_map(|n| n.text())
            .collect()
    }

    pub(super) fn number(self) -> Option<i64> {
        self.text().trim().parse().ok()
    }

    /// `1`, and the words that 2.5.0 takes too (observed).
    pub(super) fn is_on(self) -> bool {
        match self.number() {
            Some(n) => n != 0,
            None => ["yes", "true", "on"]
                .iter()
                .any(|w| self.text().trim().eq_ignore_ascii_case(w)),
        }
    }

    pub(super) fn attribute(self, name: &str) -> Option<&'a str> {
        self.0.attribute(name)
    }

    pub(super) fn items(self) -> impl DoubleEndedIterator<Item = Self> {
        self.0.children().filter(Node::is_element).map(Self)
    }

    /// The setting `name`; given twice, the last one counts (observed: 2.4.4 and 2.5.0).
    pub(super) fn get(self, name: &str) -> Option<Self> {
        self.items().rev().find(|i| i.name() == name)
    }
}
