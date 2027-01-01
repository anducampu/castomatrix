//! `castomatrix token create | list | set | revoke | backup`: asks the running server through its
//! control socket (`cmx_server::control`).

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args as ClapArgs, Subcommand};
use cmx_server::control::PRIORITIES;
use serde_json::{Value, json};

/// Longer than the server takes to give up.
const WAIT: Duration = Duration::from_secs(15);
/// 10,000 tokens with 100 long mount paths each would be more; nobody has that.
const MAX_ANSWER: u64 = 64 * 1024 * 1024;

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
    /// Make a token. Its text goes to stdout, once: the server keeps only a hash.
    Create {
        /// Whose it is; shown in lists and in the log.
        #[arg(long)]
        name: String,
        /// source (publish and set titles), metadata (titles only), operator, viewer, keys (listen keys only) or admin.
        #[arg(long)]
        role: String,
        /// A mount it is for, such as /live. Give it again for more.
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Refuse it after this time: 12h, 90d or 52w. Default: never.
        #[arg(long, value_parser = parse_time)]
        expires: Option<Duration>,
        /// Which sources it may replace where the mount's `takeover` allows it: 1 to 100.
        /// Default: 50, which is also what a source password counts as.
        #[arg(long, value_parser = priority())]
        priority: Option<u8>,
    },
    /// List all tokens, without their text.
    List {
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// Change a token's priority. It counts at once, also for a source that is on air with it.
    Set {
        /// Its ID (castomatrix token list).
        id: String,
        /// 1 to 100.
        #[arg(long, value_parser = priority())]
        priority: u8,
    },
    /// Write a copy of the state file, with every token, to a new file. The server goes on.
    Backup {
        /// Where to. There must be no such file yet.
        file: PathBuf,
    },
    /// Sign a token for a listener of a private mount, to try one out. Not for the running server: needs the private key.
    Issue(crate::listener_token::Issue),
    /// Revoke a token. A source that uses it is cut off at once.
    Revoke {
        /// Its ID (castomatrix token list).
        id: String,
    },
}

fn priority() -> clap::builder::RangedI64ValueParser<u8> {
    let (least, most) = (*PRIORITIES.start(), *PRIORITIES.end());
    clap::value_parser!(u8).range(i64::from(least)..=i64::from(most))
}

pub(crate) fn parse_time(text: &str) -> Result<Duration, String> {
    let hours = |unit| match unit {
        'h' => Some(1),
        'd' => Some(24),
        'w' => Some(24 * 7),
        _ => None,
    };
    let seconds = || {
        let unit = text.chars().last()?;
        let number: u64 = text.strip_suffix(unit)?.parse().ok()?;
        number.checked_mul(hours(unit)? * 3600).filter(|s| *s > 0)
    };
    seconds()
        .map(Duration::from_secs)
        .ok_or_else(|| "expected a number of hours, days or weeks: 12h, 90d, 52w".to_owned())
}

/// Runs the command.
pub fn run(args: Args) -> Result<()> {
    let ask = |method, path: &str, body: Option<&Value>| request(&args.socket, method, path, body);
    match args.command {
        Command::Create {
            name,
            role,
            mounts,
            expires,
            priority,
        } => {
            let mut body = json!({ "name": name, "role": role, "mounts": mounts });
            if let Some(time) = expires {
                body["expires_in"] = time.as_secs().into();
            }
            if let Some(priority) = priority {
                body["priority"] = priority.into();
            }
            let made = ask("POST", "/api/v1/tokens", Some(&body))?;
            let Some(token) = made["token"].as_str() else {
                bail!("the server's answer has no token");
            };
            println!("{token}");
            let until = made["expires"]
                .as_str()
                .map_or(String::new(), |e| format!(" It expires {e}."));
            eprintln!(
                "This is shown only now.{until} In an encoder it is the password, with the user name \"source\"."
            );
        }
        Command::List { json: as_json } => {
            let list = ask("GET", "/api/v1/tokens", None)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list["tokens"])?);
            } else {
                print!("{}", table(&list["tokens"]));
            }
        }
        Command::Set { id, priority } => {
            check_id(&id, "castomatrix token list")?;
            let body = json!({ "priority": priority });
            ask("PATCH", &format!("/api/v1/tokens/{id}"), Some(&body))?;
            println!("{id} has priority {priority} now");
        }
        Command::Backup { file } => {
            let copy = exchange(&args.socket, "GET", "/state", None)?;
            save(&file, &copy).with_context(|| file.display().to_string())?;
            println!("{} bytes written to {}", copy.len(), file.display());
            eprintln!(
                "To use it: stop the server and put it in place of state.redb in the state directory, with the same owner."
            );
        }
        Command::Issue(args) => crate::listener_token::issue(&args)?,
        Command::Revoke { id } => {
            check_id(&id, "castomatrix token list")?;
            let done = ask("DELETE", &format!("/api/v1/tokens/{id}"), None)?;
            let ended = words(&done["sources_ended"]);
            if ended.is_empty() {
                println!("{id} revoked");
            } else {
                println!("{id} revoked; its source was cut off: {ended}");
            }
        }
    }
    Ok(())
}

/// Writes a new file that only its owner can read, whole or not at all.
pub(crate) fn save(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// Anything else would end up in the request line.
pub(crate) fn check_id(id: &str, list: &str) -> Result<()> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("that is not an ID: see {list}");
    }
    Ok(())
}

pub(crate) fn words(list: &Value) -> String {
    let all = list.as_array().into_iter().flatten();
    all.filter_map(Value::as_str).collect::<Vec<_>>().join(",")
}

/// The day of a time.
pub(crate) fn day(v: &Value) -> Option<String> {
    v.as_str().and_then(|d| d.get(..10)).map(str::to_owned)
}

fn table(tokens: &Value) -> String {
    let mut rows = vec![
        [
            "ID",
            "NAME",
            "ROLE",
            "MOUNTS",
            "PRIORITY",
            "EXPIRES",
            "LAST USED",
        ]
        .map(str::to_owned),
    ];
    for t in tokens.as_array().into_iter().flatten() {
        let text = |key: &str| t[key].as_str().unwrap_or("?").to_owned();
        let mounts = Some(words(&t["mounts"])).filter(|m| !m.is_empty());
        let mut expires = day(&t["expires"]).unwrap_or_else(|| "never".to_owned());
        if t["expired"] == true {
            expires += " (expired)";
        }
        rows.push([
            text("id"),
            text("name"),
            text("role"),
            mounts.unwrap_or_else(|| "all".to_owned()),
            t["priority"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), |p| p.to_string()),
            expires,
            day(&t["last_used"]).unwrap_or_else(|| "never".to_owned()),
        ]);
    }
    lined_up(&rows)
}

/// The rows as text, with columns of one width.
pub(crate) fn lined_up<const N: usize>(rows: &[[String; N]]) -> String {
    let mut widths = [0; N];
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = cell.chars().count().max(*width);
        }
    }
    let mut out = String::new();
    for row in rows {
        let mut line = String::new();
        for (width, cell) in widths.iter().zip(row) {
            line += &format!("{cell:<width$}  ");
        }
        out += line.trim_end();
        out.push('\n');
    }
    out
}

/// One request; the JSON answer.
pub(crate) fn request(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value> {
    let answer = exchange(socket, method, path, body)?;
    serde_json::from_slice(&answer).context("the server's answer is not JSON")
}

/// One request; the answer's body, or the server's explanation as the error.
fn exchange(socket: &Path, method: &str, path: &str, body: Option<&Value>) -> Result<Vec<u8>> {
    let mut stream = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e) => {
            let hint = match e.kind() {
                ErrorKind::PermissionDenied => "run this as root (sudo)",
                ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
                    "is the server running? --socket names another place"
                }
                _ => "the server's control socket",
            };
            return Err(e).with_context(|| format!("{}: {hint}", socket.display()));
        }
    };
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let body = body.map_or(String::new(), Value::to_string);
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut answer = Vec::new();
    stream
        .take(MAX_ANSWER)
        .read_to_end(&mut answer)
        .context("the server did not answer")?;
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("the server closed the connection without an answer")?;
    let body = answer.split_off(end + 4);
    let head = String::from_utf8_lossy(&answer);
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .and_then(|n| n.parse().ok());
    if length != Some(body.len()) {
        bail!("the server's answer is not complete");
    }
    if !head
        .split(' ')
        .nth(1)
        .is_some_and(|status| status.starts_with('2'))
    {
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        bail!("{}", body["detail"].as_str().unwrap_or("refused"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_have_a_number_and_a_unit() {
        assert_eq!(parse_time("12h"), Ok(Duration::from_secs(12 * 3600)));
        assert_eq!(parse_time("90d"), Ok(Duration::from_secs(90 * 86400)));
        assert_eq!(parse_time("2w"), Ok(Duration::from_secs(14 * 86400)));
        for bad in [
            "",
            "d",
            "0d",
            "-1d",
            "90",
            "1y",
            "1.5d",
            "99999999999999999999d",
            "9999999999999999d",
            "5é",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_list_lines_up() {
        let tokens = json!([
            { "id": "7KQ2M9XA", "name": "Ana, Friday show", "role": "source", "mounts": ["/live"], "priority": 80,
              "expires": "2027-03-29T10:00:00Z", "expired": false, "last_used": null },
            { "id": "0ABCDEFG", "name": "Zoë", "role": "viewer", "mounts": [],
              "expires": null, "expired": false, "last_used": "2026-12-29T10:00:00Z" },
        ]);
        assert_eq!(
            table(&tokens),
            "ID        NAME              ROLE    MOUNTS  PRIORITY  EXPIRES     LAST USED\n\
             7KQ2M9XA  Ana, Friday show  source  /live   80        2027-03-29  never\n\
             0ABCDEFG  Zoë               viewer  all     -         never       2026-12-29\n"
        );
    }
}
