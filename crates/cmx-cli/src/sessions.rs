//! `castomatrix sessions revoke`: asks the running server through its control socket, like
//! `castomatrix token`.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args as ClapArgs, Subcommand};
use serde_json::{Value, json};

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
    let Command::Revoke { whom, listen_keys } = args.command;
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
}
