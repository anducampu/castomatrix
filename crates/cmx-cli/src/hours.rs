//! `castomatrix hours`: how long people listened, asked of the running server through its control socket.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args as ClapArgs, ValueEnum};
use cmx_audit::time;
use serde_json::Value;

use crate::audit::{encoded, parse_when};
use crate::csv::csv;
use crate::token::{lined_up, request};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum By {
    Hour,
    Day,
    Month,
}

#[derive(ClapArgs)]
pub struct Args {
    /// From this time on: 12h, 7d or 4w ago, or a day or time in UTC (2027-01-04, 2027-01-04T18:00:00Z).
    /// Default: 30 days.
    #[arg(long, value_parser = parse_when)]
    since: Option<u64>,
    /// Until before this time, written the same way.
    #[arg(long, value_parser = parse_when)]
    until: Option<u64>,
    /// What one line is. Days and months are those of UTC.
    #[arg(long, value_enum, default_value = "day")]
    by: By,
    /// Only this mount.
    #[arg(long)]
    mount: Option<String>,
    /// For a spreadsheet.
    #[arg(long, conflicts_with = "json")]
    csv: bool,
    /// As the API answers it.
    #[arg(long)]
    json: bool,
    /// The running server's control socket (server.control_socket).
    #[arg(long, default_value = cmx_server::control::SOCKET)]
    socket: PathBuf,
}

/// Runs the command.
pub fn run(args: Args) -> Result<()> {
    let by = match args.by {
        By::Hour => "hour",
        By::Day => "day",
        By::Month => "month",
    };
    let mut path = format!("/api/v1/stats/hours?by={by}");
    let times = [("since", args.since), ("until", args.until)];
    let times = times.map(|(key, t)| (key, t.map(time::format)));
    for (key, value) in times.into_iter().chain([("mount", args.mount)]) {
        if let Some(value) = value {
            path += &format!("&{key}={}", encoded(&value));
        }
    }
    let answer = request(&args.socket, "GET", &path, None)?;
    let Some(periods) = answer["periods"].as_array() else {
        bail!("the server's answer has no periods");
    };
    if args.json {
        println!("{answer}");
    } else if args.csv {
        print!("{}", csv(&numbers(periods)));
    } else {
        print!("{}", table(periods, args.by));
    }
    Ok(())
}

/// Hours with two decimals, rounded down.
pub(crate) fn in_hours(ms: u64) -> String {
    let hundredths = ms / 36_000;
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

fn numbers(periods: &[Value]) -> Vec<[String; 7]> {
    let head = [
        "start", "mount", "hours", "starts", "short", "peak", "bytes",
    ];
    let mut rows = vec![head.map(str::to_owned)];
    for p in periods {
        let text = |k: &str| p[k].as_str().unwrap_or_default().to_owned();
        let number = |k: &str| p[k].as_u64().unwrap_or_default();
        rows.push([
            text("start"),
            text("mount"),
            in_hours(number("listened_ms")),
            number("starts").to_string(),
            number("short").to_string(),
            number("peak").to_string(),
            number("bytes").to_string(),
        ]);
    }
    rows
}

fn table(periods: &[Value], by: By) -> String {
    let mut rows = numbers(periods);
    let heads = [
        "FROM (UTC)",
        "MOUNT",
        "HOURS",
        "STARTS",
        "UNDER 1 MIN",
        "PEAK",
        "BYTES",
    ];
    let shown = match by {
        By::Hour => 16,
        By::Day => 10,
        By::Month => 7,
    };
    for row in &mut rows {
        let start = row[0].get(..shown).map(|t| t.replace('T', " "));
        row[0] = start.unwrap_or_default();
    }
    rows[0] = heads.map(str::to_owned);
    lined_up(&rows)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn tables_for_people_and_programs() {
        let periods = [
            json!({ "start": "2027-01-04T00:00:00Z", "mount": "/live", "listened_ms": 5_436_000, "starts": 12, "short": 3, "peak": 7, "bytes": 98160 }),
            // Whatever a later version answers.
            json!({}),
        ];
        assert_eq!(
            table(&periods[..1], By::Day),
            "\
FROM (UTC)  MOUNT  HOURS  STARTS  UNDER 1 MIN  PEAK  BYTES
2027-01-04  /live  1.51   12      3            7     98160
"
        );
        assert_eq!(
            csv(&numbers(&periods)),
            "start,mount,hours,starts,short,peak,bytes\r\n2027-01-04T00:00:00Z,/live,1.51,12,3,7,98160\r\n,,0.00,0,0,0,0\r\n"
        );
    }
}
