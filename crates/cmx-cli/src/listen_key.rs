//! `castomatrix listen-key create | list | revoke`: asks the running server through its control
//! socket, like `castomatrix token`.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::{Args as ClapArgs, Subcommand};
use serde_json::{Value, json};

use crate::token::{check_id, day, lined_up, parse_time, request, words};

const PATH: &str = "/api/v1/listen-keys";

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
    /// Make a key for one device. Its text goes to stdout, once: the server keeps only a hash.
    Create {
        /// Which device it is for, such as "Kitchen radio"; shown in lists and in the log.
        #[arg(long)]
        name: String,
        /// Whose it is: your own ID of the user, no name or e-mail address.
        #[arg(long)]
        sub: Option<String>,
        /// A private mount it opens, such as /live, or all below one: "/premium/*". Give it again for more.
        #[arg(long = "mount", required = true)]
        mounts: Vec<String>,
        /// Refuse it after this time: 12h, 90d or 52w. Default: never.
        #[arg(long, value_parser = parse_time)]
        expires: Option<Duration>,
        /// How many streams may play with it at once, 1 to 1000. Default: what the mount allows its user.
        #[arg(long)]
        max_streams: Option<u32>,
    },
    /// List the keys, without their text, the oldest first.
    List {
        /// Only this user's.
        #[arg(long)]
        sub: Option<String>,
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a key. Whoever listens with it is disconnected at once.
    Revoke {
        /// Its ID (castomatrix listen-key list).
        id: String,
    },
}

/// Runs the command.
pub fn run(args: Args) -> Result<()> {
    let ask = |method, path: &str, body: Option<&Value>| request(&args.socket, method, path, body);
    match args.command {
        Command::Create {
            name,
            sub,
            mounts,
            expires,
            max_streams,
        } => {
            let mut body = json!({ "name": name, "sub": sub, "mounts": mounts });
            if let Some(time) = expires {
                body["expires_in"] = time.as_secs().into();
            }
            if let Some(most) = max_streams {
                body["max_streams"] = most.into();
            }
            let made = ask("POST", PATH, Some(&body))?;
            let Some(key) = made["key"].as_str() else {
                bail!("the server's answer has no key");
            };
            println!("{key}");
            let until = made["expires"]
                .as_str()
                .map_or(String::new(), |e| format!(" It expires {e}."));
            eprintln!(
                "This is shown only now.{until} It goes at the end of the stream's address, ?key=..., or in a player's \
                 password field with any user name. Whoever has it can listen."
            );
        }
        Command::List { sub, json } => {
            let keys = all(sub.as_deref(), |path| ask("GET", path, None))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&keys)?);
            } else {
                print!("{}", table(&keys));
            }
        }
        Command::Revoke { id } => {
            check_id(&id, "castomatrix listen-key list")?;
            let done = ask("DELETE", &format!("{PATH}/{id}"), None)?;
            match done["disconnected"].as_u64().unwrap_or(0) {
                0 => println!("{id} revoked"),
                n => println!("{id} revoked; connections ended: {n}"),
            }
        }
    }
    Ok(())
}

/// Every page of the list.
fn all(sub: Option<&str>, get: impl Fn(&str) -> Result<Value>) -> Result<Vec<Value>> {
    let mut path = format!("{PATH}?limit=1000");
    if let Some(sub) = sub {
        path += "&sub=";
        path.extend(sub.bytes().map(|b| format!("%{b:02X}")));
    }
    let (mut keys, mut next) = (Vec::new(), String::new());
    loop {
        let mut page = get(&format!("{path}{next}"))?;
        if let Some(found) = page["listen_keys"].as_array_mut() {
            keys.append(found);
        }
        match page["next"].as_str() {
            Some(after) => next = format!("&after={after}"),
            None => return Ok(keys),
        }
    }
}

fn table(keys: &[Value]) -> String {
    let head = [
        "ID",
        "NAME",
        "SUB",
        "MOUNTS",
        "STREAMS",
        "EXPIRES",
        "LAST USED",
    ];
    let mut rows = vec![head.map(str::to_owned)];
    for k in keys {
        let text = |key: &str| k[key].as_str().unwrap_or("-").to_owned();
        let mut expires = day(&k["expires"]).unwrap_or_else(|| "never".to_owned());
        if k["expired"] == true {
            expires += " (expired)";
        }
        rows.push([
            text("id"),
            text("name"),
            text("sub"),
            words(&k["mounts"]),
            k["max_streams"]
                .as_u64()
                .map_or("-".to_owned(), |n| n.to_string()),
            expires,
            day(&k["last_used"]).unwrap_or_else(|| "never".to_owned()),
        ]);
    }
    lined_up(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_has_every_page_and_lines_up() {
        let asked = std::cell::RefCell::new(Vec::new());
        let keys = all(Some("u&1"), |path| {
            asked.borrow_mut().push(path.to_owned());
            Ok(if path.contains("after") {
                json!({ "listen_keys": [{ "id": "3VX8R1TC", "name": "Car", "sub": null, "mounts": ["/a", "/b"],
                    "expires": null, "expired": false, "last_used": "2027-01-01T10:00:00Z" }], "next": null })
            } else {
                json!({ "listen_keys": [{ "id": "7KQ2M9XA", "name": "Kitchen radio", "sub": "u123", "mounts": ["/premium/*"],
                    "max_streams": 1, "expires": "2026-12-31T10:00:00Z", "expired": true, "last_used": null }], "next": "5-7KQ2M9XA" })
            })
        });
        let first = "/api/v1/listen-keys?limit=1000&sub=%75%26%31";
        assert_eq!(
            asked.into_inner(),
            [first.to_owned(), format!("{first}&after=5-7KQ2M9XA")]
        );
        assert_eq!(
            table(&keys.unwrap()),
            "ID        NAME           SUB   MOUNTS      STREAMS  EXPIRES               LAST USED\n\
             7KQ2M9XA  Kitchen radio  u123  /premium/*  1        2026-12-31 (expired)  never\n\
             3VX8R1TC  Car            -     /a,/b       -        never                 2027-01-01\n"
        );
    }
}
