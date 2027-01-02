//! `castomatrix audit`: shows the running server's audit log, asked for through its control socket.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::{Args as ClapArgs, ValueEnum, builder::PossibleValue};
use cmx_audit::{Event, time};
use serde_json::Value;

use crate::token::{lined_up, parse_time, request};

/// Lines in one answer.
const PAGE: usize = 1000;

#[derive(Clone, Copy, Debug)]
struct EventArg(Event);

impl ValueEnum for EventArg {
    fn value_variants<'a>() -> &'a [Self] {
        static ALL: std::sync::OnceLock<Vec<EventArg>> = std::sync::OnceLock::new();
        ALL.get_or_init(|| Event::ALL.iter().map(|e| EventArg(*e)).collect())
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(PossibleValue::new(self.0.as_str()))
    }
}

#[derive(ClapArgs)]
pub struct Args {
    /// From this time on: 12h, 7d or 4w ago, or a day or time in UTC (2027-01-04, 2027-01-04T18:00:00Z).
    #[arg(long, value_parser = parse_when)]
    since: Option<u64>,
    /// Until before this time, written the same way.
    #[arg(long, value_parser = parse_when)]
    until: Option<u64>,
    /// Only what happened on this mount.
    #[arg(long)]
    mount: Option<String>,
    /// Only what this token did, or what was done to it, or to this listen key: its ID (castomatrix token list, listen-key list).
    #[arg(long)]
    token: Option<String>,
    /// Only this kind.
    #[arg(long, value_enum)]
    event: Option<EventArg>,
    /// Show the last so many.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    limit: u32,
    /// One JSON object per line, as in the files.
    #[arg(long)]
    json: bool,
    /// The running server's control socket (server.control_socket).
    #[arg(long, default_value = cmx_server::control::SOCKET)]
    socket: PathBuf,
}

/// Milliseconds since 1970.
pub(crate) fn parse_when(text: &str) -> Result<u64, String> {
    time::parse(text)
        .or_else(|| {
            let ago: Duration = parse_time(text).ok()?;
            Some(time::now().saturating_sub(u64::try_from(ago.as_millis()).ok()?))
        })
        .ok_or_else(|| {
            "expected 12h, 7d or 4w, or a day or time in UTC: 2027-01-04, 2027-01-04T18:00:00Z"
                .to_owned()
        })
}

/// For the query: everything but letters, digits and a few signs as `%xx`.
pub(crate) fn encoded(text: &str) -> String {
    let one = |b: u8| match b {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'/' | b':' => {
            char::from(b).to_string()
        }
        b => format!("%{b:02X}"),
    };
    text.bytes().map(one).collect()
}

/// Runs the command.
pub fn run(args: Args) -> Result<()> {
    let mut query = String::new();
    let mut add = |key: &str, value: Option<String>| {
        if let Some(value) = value {
            query += &format!("&{key}={}", encoded(&value));
        }
    };
    add("since", args.since.map(time::format));
    add("until", args.until.map(time::format));
    add("mount", args.mount);
    add("token", args.token);
    add("event", args.event.map(|e| e.0.as_str().to_owned()));

    let limit = args.limit as usize;
    let (mut events, mut unreadable) = (Vec::new(), 0);
    let mut cursor = String::new();
    let more = loop {
        let page = PAGE.min(limit - events.len());
        let path = format!("/api/v1/audit?limit={page}{query}{cursor}");
        let mut answer = request(&args.socket, "GET", &path, None)?;
        unreadable += answer["unreadable"].as_u64().unwrap_or(0);
        let Some(found) = answer["events"].as_array_mut() else {
            bail!("the server's answer has no events");
        };
        events.append(found);
        match answer["next"].as_str() {
            None => break false,
            Some(_) if events.len() >= limit => break true,
            Some(next) => cursor = format!("&cursor={}", encoded(next)),
        }
    };
    // The newest is the last, as in a log.
    events.reverse();
    if args.json {
        for e in &events {
            println!("{e}");
        }
    } else {
        print!("{}", table(&events));
    }
    if more {
        eprintln!("There may be older ones: --limit shows more.");
    }
    if unreadable > 0 {
        eprintln!("{unreadable} damaged lines were passed over.");
    }
    Ok(())
}

/// `token 7KQ2M9XA "Ana"`, `password`, `on the server`
fn who(v: &Value) -> String {
    let text = |k: &str| v[k].as_str().unwrap_or_default();
    match (text("kind"), text("id")) {
        ("local", _) => "on the server".to_owned(),
        ("signal", _) => "SIGHUP".to_owned(),
        ("server", _) => String::new(),
        (kind, "") => kind.to_owned(),
        (_, id) => format!("token {id} \"{}\"", text("name")),
    }
}

pub(crate) fn duration(ms: u64) -> String {
    let s = ms / 1000;
    match (s / 3600, s / 60 % 60, s % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m {s}s"),
        (h, m, _) => format!("{h}h {m}m"),
    }
}

/// What else there is to say about it.
fn details(e: &Value) -> String {
    let mut out = Vec::new();
    let words = |v: &Value| v.as_str().map(|t| t.replace('_', " "));
    let list = |v: &Value| {
        let all = v.as_array().into_iter().flatten().filter_map(Value::as_str);
        Some(all.collect::<Vec<_>>().join(", ")).filter(|l| !l.is_empty())
    };
    let day = |v: &Value| v.as_str().and_then(|d| d.get(..10)).map(str::to_owned);
    if e["token"].is_object() {
        out.push(who(&e["token"]));
    }
    if let Some(id) = e["listen_key"]["id"].as_str() {
        let name = e["listen_key"]["name"].as_str().unwrap_or_default();
        out.push(format!("listen key {id} \"{name}\""));
    }
    out.extend(e["sub"].as_str().map(|s| format!("user \"{s}\"")));
    out.extend(e["jti"].as_str().map(|t| format!("signed token \"{t}\"")));
    if e["source"].is_object() {
        let source = who(&e["source"]);
        out.push(match e["event"].as_str() {
            Some("source_replaced") => format!("instead of {source}"),
            Some("source_refused") => format!("on air: {source}"),
            _ => source,
        });
    }
    out.extend(words(&e["reason"]));
    out.extend(words(&e["used_for"]).map(|u| format!("for {u}")));
    if let Some(n) = e["count"].as_u64() {
        let since = e["since"].as_str().and_then(|t| t.get(11..19));
        let since = since.map_or(String::new(), |t| format!(" since {t}"));
        out.push(format!("{n} times{since}"));
    }
    let number = |k: &str| e[k].as_u64();
    out.extend(number("lockouts").map(|n| format!("{n} addresses locked out")));
    out.extend(e["role"].as_str().map(|r| format!("role {r}")));
    out.extend(number("priority").map(|p| format!("priority {p}")));
    out.extend(list(&e["mounts"]).map(|m| format!("mounts {m}")));
    out.extend(day(&e["expires"]).map(|d| format!("expires {d}")));
    out.extend(number("duration_ms").map(|ms| format!("after {}", duration(ms))));
    out.extend(number("bytes").map(|b| format!("{b} bytes")));
    out.extend(e["codec"].as_str().map(str::to_owned));
    out.extend(e["url"].as_str().map(str::to_owned));
    out.extend(number("connections").map(|n| format!("connections {n}")));
    out.extend(e["listener"].as_str().map(|l| format!("listener {l}")));
    out.extend(list(&e["names"]));
    out.extend(e["version"].as_str().map(|v| format!("version {v}")));
    for c in e["changes"].as_array().into_iter().flatten() {
        let text = |k: &str| c[k].as_str().unwrap_or_default();
        let not = if c["applied"] == false {
            " (not applied)"
        } else {
            ""
        };
        out.push(format!("{}: {}{not}", text("setting"), text("detail")));
    }
    out.extend(e["detail"].as_str().map(str::to_owned));
    out.join(", ")
}

fn table(events: &[Value]) -> String {
    let mut rows =
        vec![["TIME (UTC)", "EVENT", "MOUNT", "BY", "ADDRESS", "DETAILS"].map(str::to_owned)];
    for e in events {
        let text = |k: &str| e[k].as_str().unwrap_or_default();
        let time = text("at").get(..19).unwrap_or_default().replace('T', " ");
        let row = [
            time,
            text("event").replace('_', " "),
            text("mount").to_owned(),
            who(&e["by"]),
            text("address").to_owned(),
            details(e),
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
    fn times() {
        assert_eq!(
            parse_when("2027-01-04"),
            Ok(time::parse("2027-01-04").unwrap())
        );
        // It looks at the clock too, so it goes first.
        let then = parse_when("2d").unwrap();
        let ago = time::now() - then;
        assert!((2 * time::DAY_MS..2 * time::DAY_MS + 5000).contains(&ago));
        for bad in ["", "yesterday", "2027-02-30", "3y", "-1d"] {
            assert!(parse_when(bad).is_err(), "{bad}");
        }
        assert_eq!(encoded("/live é&x=%"), "/live%20%C3%A9%26x%3D%25");
    }

    #[test]
    fn a_table_for_people() {
        let ana = json!({ "kind": "token", "id": "7KQ2M9XA", "name": "DJ Ana" });
        let events = [
            json!({ "at": "2027-01-04T19:58:02.120Z", "event": "source_connected", "mount": "/live", "by": ana,
                    "address": "203.0.113.7", "priority": 60 }),
            json!({ "at": "2027-01-04T21:40:17.000Z", "event": "source_disconnected", "mount": "/live", "by": ana,
                    "address": "203.0.113.7", "reason": "ended", "duration_ms": 6_135_000, "bytes": 98_160_000, "codec": "mp3" }),
            json!({ "at": "2027-01-04T22:03:51.000Z", "since": "2027-01-04T22:03:02.000Z", "event": "login_refused",
                    "mount": "/live", "address": "192.0.2.50", "reason": "wrong_password", "count": 14 }),
            json!({ "at": "2027-01-05T09:12:30.000Z", "event": "token_revoked", "by": { "kind": "local" },
                    "token": { "id": "7KQ2M9XA", "name": "DJ \u{1b}[31mAna" }, "mounts": ["/live"] }),
        ];
        assert_eq!(
            table(&events),
            "\
TIME (UTC)           EVENT                MOUNT  BY                       ADDRESS      DETAILS
2027-01-04 19:58:02  source connected     /live  token 7KQ2M9XA \"DJ Ana\"  203.0.113.7  priority 60
2027-01-04 21:40:17  source disconnected  /live  token 7KQ2M9XA \"DJ Ana\"  203.0.113.7  ended, after 1h 42m, 98160000 bytes, mp3
2027-01-04 22:03:51  login refused        /live                           192.0.2.50   wrong password, 14 times since 22:03:02
2027-01-05 09:12:30  token revoked               on the server                         token 7KQ2M9XA \"DJ  [31mAna\", mounts /live
"
        );
        // Whatever a later version writes.
        table(&[
            json!({}),
            json!([]),
            json!({ "at": "é".repeat(30), "changes": 5 }),
        ]);
    }
}
