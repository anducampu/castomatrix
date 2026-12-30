//! Writing XML. Names of players, titles and what sources say of themselves come from strangers:
//! all text goes through [`push_text`].

/// A document that is written from the front to the back.
pub(crate) struct Xml(String);

impl Xml {
    pub(crate) fn new() -> Self {
        Self("<?xml version=\"1.0\"?>\n".to_owned())
    }

    /// `<name>`. Names are our own, never from outside.
    pub(super) fn open(&mut self, name: &str) {
        self.0.push('<');
        self.0.push_str(name);
        self.0.push('>');
    }

    /// `<name key="value">`
    pub(crate) fn open_with(&mut self, name: &str, key: &str, value: &str) {
        self.0.push('<');
        self.0.push_str(name);
        self.0.push(' ');
        self.0.push_str(key);
        self.0.push_str("=\"");
        push_text(&mut self.0, value);
        self.0.push_str("\">");
    }

    pub(crate) fn close(&mut self, name: &str) {
        self.0.push_str("</");
        self.0.push_str(name);
        self.0.push('>');
    }

    /// `<name>text</name>`
    pub(crate) fn text(&mut self, name: &str, text: &str) {
        self.open(name);
        push_text(&mut self.0, text);
        self.close(name);
    }

    pub(super) fn number(&mut self, name: &str, n: impl std::fmt::Display) {
        self.text(name, &n.to_string());
    }

    pub(crate) fn finish(mut self) -> String {
        self.0.push('\n');
        self.0
    }
}

/// Text for between tags and for attributes. What XML 1.0 can't have at all, also not escaped
/// (control characters, two others), becomes a space, and so do line breaks, which readers change.
fn push_text(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}') => out.push(' '),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_can_only_be_text() {
        let mut x = Xml::new();
        x.open_with("source", "mount", "/a\"><b>");
        x.text("title", "A & B <C> 'd' \u{0}\u{1b}\r\n\u{ffff}ș]]>");
        x.number("id", 7);
        x.close("source");
        assert_eq!(
            x.finish(),
            "<?xml version=\"1.0\"?>\n<source mount=\"/a&quot;&gt;&lt;b&gt;\"><title>A &amp; B \
             &lt;C&gt; 'd'      ș]]&gt;</title><id>7</id></source>\n"
        );
    }

    /// Every character there is. Each is written on its own, so no text can do more than these.
    #[test]
    fn no_character_breaks_the_document() {
        for c in '\0'..=char::MAX {
            let mut out = String::new();
            push_text(&mut out, c.encode_utf8(&mut [0; 4]));
            let escaped = matches!(&*out, "&amp;" | "&lt;" | "&gt;" | "&quot;");
            // XML 1.0, "Char" and "AttValue".
            let plain = out.chars().all(|c| {
                matches!(c, ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
                    && !matches!(c, '&' | '<' | '"')
            });
            assert!(!out.is_empty() && (escaped || plain), "{c:?} → {out}");
        }
    }
}
