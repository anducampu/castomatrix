//! `castomatrix sessions list | revoke`: asks the running server through its control socket, like
//! `castomatrix token`.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::{Args as ClapArgs, Subcommand};
use cmx_audit::time;
use serde_json::{Value, json};

use crate::audit::{duration, encoded, parse_when};
use crate::csv::csv;
use crate::token::{lined_up, request};

/// Records in one answer.
const PAGE: usize = 1000;

#[derive(ClapArgs)]
pub struct Args {
    /// The running server's control socket (server.control_socket).
    #[arg(long, global = true, default_value = cmx_server::control::SOCKET)]
    socket: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show who listened to what, and for how long ([sessions] enabled = true). This is personal data.
    List(List),
    /// End all streams of a user, a signed token or a listen key at once, and refuse what was signed before.
    Revoke {
        #[command(flatten)]
        whom: Whom,
        /// Revoke the user's listen keys too. This can't be undone.
        #[arg(long, requires = "sub")]
        listen_keys: bool,
    },
}

#[derive(ClapArgs)]
struct List {
    /// Ended from this time on: 12h, 7d or 4w ago, or a day or time in UTC (2027-01-04, 2027-01-04T18:00:00Z).
    #[arg(long, value_parser = parse_when)]
    since: Option<u64>,
    /// Ended before this time, written the same way.
    #[arg(long, value_parser = parse_when)]
    until: Option<u64>,
    /// Only on this mount.
    #[arg(long)]
    mount: Option<String>,
    /// Only this user: your own ID of them.
    #[arg(long)]
    sub: Option<String>,
    /// Show the last so many.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    limit: u32,
    /// For a spreadsheet.
    #[arg(long, conflicts_with = "json")]
    csv: bool,
    /// One JSON object per line, as in the files.
    #[arg(long)]
    json: bool,
}

#[derive(ClapArgs)]
#[group(required = true, multiple = false)]
struct Whom {
    /// Your own ID of the user, as in signed tokens, listen keys and your backend's answers.
    #[arg(long)]
    sub: Option<String>,
    /// The ID of one signed token.
    #[arg(long)]
    jti: Option<String>,
    /// The ID of a listen key: the same as castomatrix listen-key revoke.
    #[arg(long)]
    listen_key: Option<String>,
}

/// Runs the command.
pub fn run(args: Args) -> Result<()> {
    let (whom, listen_keys) = match args.command {
        Command::List(wanted) => return list(&args.socket, wanted),
        Command::Revoke { whom, listen_keys } => (whom, listen_keys),
    };
    let body = json!({
        "sub": whom.sub, "jti": whom.jti, "listen_key": whom.listen_key, "listen_keys": listen_keys,
    });
    let path = "/api/v1/sessions/revoke";
    let done = request(&args.socket, "POST", path, Some(&body))?;
    println!("{}", summary(&done));
    if let Some(n) = done["listen_keys_left"].as_u64().filter(|n| *n > 0) {
        eprintln!(
            "Listen keys of the user that still work: {n}. Their devices may come again; --listen-keys revokes them."
        );
    }
    Ok(())
}

fn list(socket: &Path, args: List) -> Result<()> {
    let mut query = String::new();
    for (key, value) in [
        ("since", args.since.map(time::format)),
        ("until", args.until.map(time::format)),
        ("mount", args.mount),
        ("sub", args.sub),
    ] {
        if let Some(value) = value {
            query += &format!("&{key}={}", encoded(&value));
        }
    }
    let limit = args.limit as usize;
    let (mut found, mut unreadable, mut enabled) = (Vec::new(), 0, true);
    let mut cursor = String::new();
    let more = loop {
        let page = PAGE.min(limit - found.len());
        let path = format!("/api/v1/sessions?limit={page}{query}{cursor}");
        let mut answer = request(socket, "GET", &path, None)?;
        unreadable += answer["unreadable"].as_u64().unwrap_or(0);
        enabled &= answer["enabled"] != false;
        let Some(sessions) = answer["sessions"].as_array_mut() else {
            bail!("the server's answer has no sessions");
        };
        found.append(sessions);
        match answer["next"].as_str() {
            None => break false,
            Some(_) if found.len() >= limit => break true,
            Some(next) => cursor = format!("&cursor={}", encoded(next)),
        }
    };
    // The newest is the last, as in a log.
    found.reverse();
    if args.json {
        for s in &found {
            println!("{s}");
        }
    } else if args.csv {
        print!("{}", csv(&cells(&found)));
    } else {
        print!("{}", table(&found));
    }
    if more {
        eprintln!("There may be older ones: --limit shows more.");
    }
    if unreadable > 0 {
        eprintln!("{unreadable} damaged lines were passed over.");
    }
    if !enabled {
        eprintln!(
            "The server writes no session records now: [sessions] enabled = true switches them on."
        );
    }
    Ok(())
}

const FIELDS: [&str; 17] = [
    "at",
    "event",
    "id",
    "session",
    "mount",
    "start",
    "duration_ms",
    "bytes",
    "sub",
    "login",
    "listen_key",
    "player",
    "address",
    "address_hash",
    "https",
    "preview",
    "reason",
];

/// Every field, for programs, and how many of those that were only counted.
fn cells(found: &[Value]) -> Vec<[String; 18]> {
    let row = |cell: &dyn Fn(&str) -> String| {
        let mut row: [String; 18] = Default::default();
        for (to, field) in row.iter_mut().zip(FIELDS.iter().chain(&["count"])) {
            *to = cell(field);
        }
        row
    };
    let one = |s: &Value| {
        row(&|k| match &s[k] {
            Value::String(t) => t.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        })
    };
    let head = row(&|k| k.to_owned());
    std::iter::once(head).chain(found.iter().map(one)).collect()
}

fn table(found: &[Value]) -> String {
    let heads = [
        "ENDED (UTC)",
        "MOUNT",
        "LISTENED",
        "USER",
        "ADDRESS",
        "PLAYER",
        "ENDED BY",
    ];
    let mut rows = vec![heads.map(str::to_owned)];
    for s in found {
        let text = |k: &str| s[k].as_str().unwrap_or_default();
        let count = s["count"].as_u64().unwrap_or_default();
        let why = match text("event") {
            "sessions_counted" => format!("{count} more of this address"),
            "records_lost" => format!("{count} records are missing"),
            _ => text("reason").replace('_', " "),
        };
        let row = [
            text("at").get(..19).unwrap_or_default().replace('T', " "),
            text("mount").to_owned(),
            s["duration_ms"].as_u64().map(duration).unwrap_or_default(),
            text("sub").to_owned(),
            format!("{}{}", text("address"), text("address_hash")),
            text("player").to_owned(),
            why,
        ];
        // Nothing in it may command the terminal.
        rows.push(row.map(|cell| cell.replace(char::is_control, " ")));
    }
    lined_up(&rows)
}

fn summary(done: &Value) -> String {
    let mut out = "revoked".to_owned();
    if let Some(n) = done["disconnected"].as_u64() {
        out += &format!("; streams ended: {n}");
    }
    if let Some(n) = done["listen_keys_revoked"].as_u64().filter(|n| *n > 0) {
        out += &format!("; listen keys revoked: {n}");
    }
    if let Some(until) = done["remembered_until"].as_str() {
        out += &format!("; remembered until {until}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_says_what_was_done() {
        let done = json!({ "disconnected": 2, "remembered_until": "2027-01-11T10:03:00Z", "listen_keys_revoked": 1, "listen_keys_left": 0 });
        assert_eq!(
            summary(&done),
            "revoked; streams ended: 2; listen keys revoked: 1; remembered until 2027-01-11T10:03:00Z"
        );
        let token =
            json!({ "disconnected": null, "remembered_until": "x", "listen_keys_revoked": 0 });
        assert_eq!(summary(&token), "revoked; remembered until x");
        // Whatever a later version answers.
        assert_eq!(summary(&json!([])), "revoked");
    }

    #[test]
    fn records_for_people_and_programs() {
        let found = [
            json!({ "v": 1, "at": "2027-01-04T19:58:02.120Z", "event": "session_ended", "mount": "/live", "duration_ms": 61_000,
                    "sub": "u1", "address_hash": "0123456789abcdef", "player": "=VLC\u{1b}[31m", "https": true, "reason": "source_gone" }),
            json!({ "at": "2027-01-04T19:59:02.120Z", "event": "sessions_counted", "mount": "/live", "address": "203.0.113.7", "count": 9 }),
            json!({ "at": "2027-01-04T20:00:00.000Z", "event": "records_lost", "count": 3 }),
        ];
        assert_eq!(
            table(&found),
            "\
ENDED (UTC)          MOUNT  LISTENED  USER  ADDRESS           PLAYER     ENDED BY
2027-01-04 19:58:02  /live  1m 1s     u1    0123456789abcdef  =VLC [31m  source gone
2027-01-04 19:59:02  /live                  203.0.113.7                  9 more of this address
2027-01-04 20:00:00                                                      3 records are missing
"
        );
        let rows = cells(&found);
        assert_eq!(rows[0][17], "count");
        assert_eq!((&*rows[1][14], &*rows[3][17]), ("true", "3"));
        assert!(csv(&rows).contains(",'=VLC"));
        // Every field of the format but its version and `since`.
        let schema: Value =
            serde_json::from_str(include_str!("../../../docs/schema/session-v1.json")).unwrap();
        for field in schema["properties"].as_object().unwrap().keys() {
            let there = rows[0].contains(field);
            assert!(there || field == "v" || field == "since", "{field}");
        }
        table(&[json!([]), json!({ "at": 1 })]);
    }
}
