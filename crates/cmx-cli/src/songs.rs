//! `castomatrix songs`: what was on air and how many heard it, asked of the running server through its control
//! socket.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Args as ClapArgs;
use cmx_audit::time;
use serde_json::Value;

use crate::audit::{encoded, parse_when};
use crate::csv::csv;
use crate::hours::in_hours;
use crate::token::{lined_up, request};

/// Songs in one answer.
const PAGE: usize = 1000;

#[derive(ClapArgs)]
pub struct Args {
    /// Began from this time on: 12h, 7d or 4w ago, or a day or time in UTC (2027-01-04, 2027-01-04T18:00:00Z).
    #[arg(long, value_parser = parse_when)]
    since: Option<u64>,
    /// Began before this time, written the same way.
    #[arg(long, value_parser = parse_when)]
    until: Option<u64>,
    /// Only this mount.
    #[arg(long)]
    mount: Option<String>,
    /// Show the last so many.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    limit: u32,
    /// For a spreadsheet.
    #[arg(long, conflicts_with = "json")]
    csv: bool,
    /// One JSON object per line, as in the API.
    #[arg(long)]
    json: bool,
    /// The running server's control socket (server.control_socket).
    #[arg(long, default_value = cmx_server::control::SOCKET)]
    socket: PathBuf,
}

/// Runs the command.
pub fn run(args: Args) -> Result<()> {
    let mut query = String::new();
    for (key, value) in [
        ("since", args.since.map(time::format)),
        ("until", args.until.map(time::format)),
        ("mount", args.mount),
    ] {
        if let Some(value) = value {
            query += &format!("&{key}={}", encoded(&value));
        }
    }
    let limit = args.limit as usize;
    let mut songs = Vec::new();
    let mut cursor = String::new();
    let more = loop {
        let page = PAGE.min(limit - songs.len());
        let path = format!("/api/v1/stats/songs?limit={page}{query}{cursor}");
        let mut answer = request(&args.socket, "GET", &path, None)?;
        let Some(found) = answer["songs"].as_array_mut() else {
            bail!("the server's answer has no songs");
        };
        songs.append(found);
        match answer["next"].as_str() {
            None => break false,
            Some(_) if songs.len() >= limit => break true,
            Some(next) => cursor = format!("&cursor={}", encoded(next)),
        }
    };
    // The newest is the last, as in a log.
    songs.reverse();
    if args.json {
        for s in &songs {
            println!("{s}");
        }
    } else if args.csv {
        print!("{}", csv(&cells(&songs)));
    } else {
        print!("{}", table(&songs));
    }
    if more {
        eprintln!("There are older ones: --limit shows more.");
    }
    Ok(())
}

const FIELDS: [&str; 10] = [
    "start",
    "end",
    "mount",
    "display_title",
    "artist",
    "title",
    "album",
    "isrc",
    "listeners",
    "listened_ms",
];

fn cells(songs: &[Value]) -> Vec<[String; 10]> {
    let one = |s: &Value| {
        FIELDS.map(|k| match &s[k] {
            Value::String(t) => t.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        })
    };
    std::iter::once(FIELDS.map(str::to_owned))
        .chain(songs.iter().map(one))
        .collect()
}

fn table(songs: &[Value]) -> String {
    let heads = [
        "FROM (UTC)",
        "UNTIL",
        "MOUNT",
        "LISTENERS",
        "HOURS",
        "TITLE",
    ];
    let mut rows = vec![heads.map(str::to_owned)];
    for s in songs {
        let text = |k: &str| s[k].as_str().unwrap_or_default();
        let number = |k: &str| s[k].as_u64().unwrap_or_default();
        let row = [
            text("start")
                .get(..19)
                .unwrap_or_default()
                .replace('T', " "),
            text("end").get(11..19).unwrap_or_default().to_owned(),
            text("mount").to_owned(),
            number("listeners").to_string(),
            in_hours(number("listened_ms")),
            text("display_title").to_owned(),
        ];
        // Nothing in it may command the terminal.
        rows.push(row.map(|cell| cell.replace(char::is_control, " ")));
    }
    lined_up(&rows)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn tables_for_people_and_programs() {
        let songs = [
            json!({ "start": "2027-01-04T19:58:02.120Z", "end": "2027-01-04T20:01:02.120Z", "mount": "/live", "display_title": "A, B - C",
                    "artist": "A, B", "title": "C", "album": null, "isrc": "X", "listeners": 12, "listened_ms": 1_800_000 }),
            // Whatever a later version answers.
            json!({}),
        ];
        assert_eq!(
            table(&songs[..1]),
            "\
FROM (UTC)           UNTIL     MOUNT  LISTENERS  HOURS  TITLE
2027-01-04 19:58:02  20:01:02  /live  12         0.50   A, B - C
"
        );
        let text = csv(&cells(&songs));
        assert!(
            text.contains("/live,\"A, B - C\",\"A, B\",C,,X,12,1800000\r\n"),
            "{text}"
        );
        table(&songs);
    }
}
