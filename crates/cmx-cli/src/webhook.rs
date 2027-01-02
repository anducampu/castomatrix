//! `castomatrix webhook test`: asks the running server through its control socket to send a webhook a test event.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args as ClapArgs, Subcommand};
use serde_json::Value;

use crate::token::request;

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
    /// Send it a signed event of the kind "test" now, once, and show what it answers.
    Test {
        /// Its name in the config file.
        name: String,
    },
}

/// Runs the command.
pub fn run(args: &Args) -> Result<()> {
    let Command::Test { name } = &args.command;
    let named = |b: u8| b.is_ascii_alphanumeric() || b"-_".contains(&b);
    if name.is_empty() || !name.bytes().all(named) {
        bail!("that is not the name of a webhook: see [[webhook]] in the config file");
    }
    let path = format!("/api/v1/webhooks/{name}/test");
    let answer = request(&args.socket, "POST", &path, None)?;
    println!("{}", outcome(name, &answer)?);
    Ok(())
}

fn outcome(name: &str, answer: &Value) -> Result<String> {
    let ms = answer["ms"].as_u64().unwrap_or(0);
    if answer["delivered"] == true {
        let status = answer["status"].as_u64().unwrap_or(0);
        return Ok(format!(
            "{name} took the event: status {status}, after {ms} ms"
        ));
    }
    let error = answer["error"].as_str().unwrap_or("no reason given");
    bail!("{name} did not take the event: {error}, after {ms} ms");
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn says_what_came_of_it() {
        let good = json!({"webhook": "a", "delivered": true, "status": 204, "ms": 31});
        assert_eq!(
            outcome("a", &good).unwrap(),
            "a took the event: status 204, after 31 ms"
        );
        let bad = json!({"webhook": "a", "delivered": false, "status": 401, "error": "status 401", "ms": 5});
        let e = outcome("a", &bad).unwrap_err().to_string();
        assert_eq!(e, "a did not take the event: status 401, after 5 ms");
    }
}
