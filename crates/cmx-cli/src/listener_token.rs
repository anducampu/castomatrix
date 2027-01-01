//! `castomatrix keygen` and `castomatrix token issue`: the platform's side of signed listener
//! tokens. Neither needs a running server.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use cmx_auth::listener::{PrivateKey, new_id};
use cmx_core::config::listener_tokens::{Algorithm, MountPattern, is_key_id};
use cmx_core::config::tier::tier_name_problem;
use cmx_core::config::{Cidr, MAX_STREAMS, units::Duration};
use serde_json::json;

/// More than any key file.
const MAX_FILE: u64 = 64 * 1024;

/// How the key signs.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Kind {
    /// Ed25519: small and fast.
    #[value(name = "EdDSA", alias = "eddsa")]
    EdDsa,
    /// P-256, for platforms without Ed25519.
    #[value(name = "ES256", alias = "es256")]
    Es256,
}

/// `castomatrix keygen`.
#[derive(Debug, Args)]
pub struct Keygen {
    /// The new file for the private key. Only its owner can read it.
    file: PathBuf,
    #[arg(long, value_enum, default_value = "EdDSA")]
    algorithm: Kind,
    /// Its ID, which every token names. Default: from the key itself.
    #[arg(long, value_parser = key_id)]
    id: Option<String>,
}

/// `castomatrix token issue`.
#[derive(Debug, Args)]
pub struct Issue {
    /// The private key (castomatrix keygen).
    #[arg(long)]
    key: PathBuf,
    /// The key's ID in the server's config. Default: the one keygen gives.
    #[arg(long, value_parser = key_id)]
    key_id: Option<String>,
    /// The server's listener_tokens.audience.
    #[arg(long)]
    audience: String,
    /// What it opens: /live, or /premium/* for everything below. Several: with commas, or again.
    #[arg(
        long = "mounts",
        alias = "mount",
        required_unless_present = "tier",
        value_delimiter = ','
    )]
    mounts: Vec<String>,
    /// The user's plan: a [[tier]] of the server's config, which says what it opens.
    #[arg(long)]
    tier: Option<String>,
    /// How long it can be used to start listening.
    #[arg(long, default_value = "15m")]
    ttl: Duration,
    /// Whose it is: shown in the list of listeners.
    #[arg(long)]
    sub: Option<String>,
    /// How many streams this user may play at once, whatever the mount's own limit is.
    #[arg(long, requires = "sub", value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_STREAMS)))]
    max_streams: Option<u32>,
    /// Good only from this address or network. Again for more.
    #[arg(long)]
    cidr: Vec<Cidr>,
}

fn key_id(text: &str) -> Result<String, String> {
    if is_key_id(text) {
        Ok(text.to_owned())
    } else {
        Err("up to 64 letters, digits, '_', '-' and '.'".to_owned())
    }
}

/// Makes a key pair. What the server's config needs goes to stdout.
pub fn keygen(args: &Keygen) -> Result<()> {
    let pair = PrivateKey::generate(match args.algorithm {
        Kind::EdDsa => Algorithm::EdDsa,
        Kind::Es256 => Algorithm::Es256,
    })?;
    crate::token::save(&args.file, pair.to_pem().as_bytes())
        .with_context(|| args.file.display().to_string())?;
    let id = args.id.clone().unwrap_or_else(|| pair.default_id());
    println!(
        "[[listener_tokens.key]]\nid = \"{id}\"\nalgorithm = \"{}\"\npublic_key = \"{}\"",
        pair.public().algorithm().as_str(),
        pair.public()
    );
    eprintln!(
        "{} is the private key: it belongs on the platform that signs the tokens, not on this server. The lines above go into the server's config.",
        args.file.display()
    );
    Ok(())
}

/// Signs a token. Its text goes to stdout.
pub fn issue(args: &Issue) -> Result<()> {
    let now = cmx_auth::unix_now();
    println!("{}", signed(args, &read(&args.key)?, now)?);
    Ok(())
}

fn read(path: &Path) -> Result<PrivateKey> {
    let name = || path.display().to_string();
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE).read_to_string(&mut text))
        .with_context(name)?;
    PrivateKey::from_pem(&text).with_context(name)
}

fn signed(args: &Issue, pair: &PrivateKey, now: u64) -> Result<String> {
    for mount in &args.mounts {
        mount
            .parse::<MountPattern>()
            .with_context(|| format!("--mounts {mount}"))?;
    }
    let ttl = args.ttl.as_std().as_secs();
    if ttl == 0 {
        bail!("--ttl has to be at least 1s");
    }
    let mut claims = json!({
        "aud": args.audience,
        "iat": now,
        "exp": now.saturating_add(ttl),
        "jti": new_id()?,
    });
    if !args.mounts.is_empty() {
        claims["mounts"] = args.mounts.as_slice().into();
    }
    if let Some(tier) = &args.tier {
        if let Some(problem) = tier_name_problem(tier) {
            bail!("--tier {problem}");
        }
        claims["tier"] = tier.as_str().into();
    }
    if let Some(most) = args.max_streams {
        claims["max_streams"] = most.into();
    }
    if let Some(sub) = &args.sub {
        claims["sub"] = sub.as_str().into();
    }
    if !args.cidr.is_empty() {
        let all: Vec<String> = args.cidr.iter().map(Cidr::to_string).collect();
        claims["cidr"] = all.into();
    }
    let id = args.key_id.clone().unwrap_or_else(|| pair.default_id());
    Ok(pair.sign(&id, &claims)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use cmx_auth::listener::{Key, Rules, check};
    use std::sync::Arc;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        issue: Issue,
    }

    fn args(more: &[&str]) -> Result<Issue, clap::Error> {
        let all = ["x", "--key", "k", "--audience", "a"].iter().chain(more);
        Cli::try_parse_from(all).map(|c| c.issue)
    }

    #[test]
    fn what_it_signs_is_taken() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        let more = [
            "--mounts",
            "/a,/b/*",
            "--mount",
            "/c",
            "--sub",
            "u1",
            "--cidr",
            "10.0.0.0/8",
            "--max-streams",
            "2",
            "--tier",
            "gold",
        ];
        let token = signed(&args(&more).unwrap(), &pair, 1_000).unwrap();
        let id = pair.default_id();
        let key = Arc::new(Key::new(&id, pair.public().clone(), None).unwrap());
        let rules = Rules {
            audience: "a",
            max_ttl: 900,
            now: 1_000,
        };
        let find = |kid: &str| (kid == id).then_some(key);
        let grant = check(token.as_bytes(), find, rules).unwrap();
        assert_eq!((grant.subject(), grant.expires()), (Some("u1"), 1_900));
        assert_eq!((grant.max_streams(), grant.tier()), (Some(2), Some("gold")));
        assert!(grant.id().is_some());
        assert!(["/a", "/b/x", "/c"].iter().all(|m| grant.opens(m)));
        assert!(grant.is_for("10.1.1.1".parse().ok()) && !grant.is_for("11.1.1.1".parse().ok()));
    }

    #[test]
    fn mistakes_are_named() {
        let pair = PrivateKey::generate(Algorithm::EdDsa).unwrap();
        assert!(args(&[]).is_err(), "a token without mounts opens nothing");
        assert!(args(&["--mounts", "/a", "--ttl", "soon"]).is_err());
        assert!(
            args(&["--mounts", "/a", "--max-streams", "2"]).is_err(),
            "of whom?"
        );
        assert!(args(&["--mounts", "/a", "--sub", "u", "--max-streams", "0"]).is_err());
        assert!(signed(&args(&["--tier", "gold"]).unwrap(), &pair, 1_000).is_ok());
        assert!(signed(&args(&["--tier", ""]).unwrap(), &pair, 1_000).is_err());
        assert!(args(&["--mounts", "/a", "--key-id", "a b"]).is_err());
        for wrong in [&["--mounts", "a"][..], &["--mounts", "/a", "--ttl", "0s"]] {
            assert!(signed(&args(wrong).unwrap(), &pair, 1_000).is_err());
        }
    }
}
