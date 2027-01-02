//! Tables for spreadsheets: RFC 4180, with a header.

/// The rows as CSV. A cell that a spreadsheet would take for a formula gets a `'` in front: players choose
/// their name themselves.
pub(crate) fn csv<const N: usize>(rows: &[[String; N]]) -> String {
    let mut out = String::new();
    for row in rows {
        let cells = row.each_ref().map(|c| cell(c));
        out += &cells.join(",");
        out += "\r\n";
    }
    out
}

fn cell(text: &str) -> String {
    let formula = text.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let text = if formula {
        format!("'{text}")
    } else {
        text.to_owned()
    };
    if text.contains(['"', ',', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_stay_cells() {
        let row = ["a,b", "say \"x\"", "=1+1", "/live", "", "two\nlines"].map(str::to_owned);
        assert_eq!(
            csv(&[row]),
            "\"a,b\",\"say \"\"x\"\"\",'=1+1,/live,,\"two\nlines\"\r\n"
        );
    }
}
