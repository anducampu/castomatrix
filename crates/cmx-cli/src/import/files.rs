//! The command around [`convert`](super::convert): reads the files, writes the new ones, says what
//! to look at.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{Read, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use cmx_core::password;

use super::{Imported, MAX_SIZE, Options, convert, decode, write};
use crate::hash_password::generated;

/// `castomatrix import`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The file to convert; it is only read.
    icecast_xml: PathBuf,
    /// Directory for the new files. None of them may exist yet.
    #[arg(short, long, default_value = ".")]
    out: PathBuf,
    /// A mount that the file doesn't name (/live). Can be given several times.
    #[arg(long = "mount", value_name = "PATH")]
    mounts: Vec<String>,
    /// The running Icecast's /status-json.xsl, saved to a file, or - for stdin: its mounts are added.
    #[arg(long, value_name = "FILE")]
    status: Option<PathBuf>,
    /// Let every mount play what this server has (http://old-server:8000), to try both side by side.
    #[arg(long, value_name = "URL")]
    relay_from: Option<String>,
}

/// At most `MAX_SIZE` bytes and one more, so that a larger file is noticed and not kept.
fn read(path: &Path) -> Result<Vec<u8>> {
    let limit = MAX_SIZE as u64 + 1;
    let mut bytes = Vec::new();
    let read = if path == Path::new("-") {
        std::io::stdin().lock().take(limit).read_to_end(&mut bytes)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut bytes))
    };
    read.with_context(|| format!("reading {}", path.display()))?;
    Ok(bytes)
}

/// Converts, writes and reports.
pub fn run(args: &Args) -> Result<()> {
    let text = decode(&read(&args.icecast_xml)?)
        .with_context(|| args.icecast_xml.display().to_string())?;
    let status = match &args.status {
        Some(path) => Some(String::from_utf8_lossy(&read(path)?).into_owned()),
        None => None,
    };
    // The config names the secrets file by its full path: the server may start anywhere.
    let out = std::path::absolute(&args.out)?;
    let secrets_file = out.join("secrets.toml");
    let imported = convert(
        &text,
        &Options {
            mounts: &args.mounts,
            status: status.as_deref(),
            relay_from: args.relay_from.as_deref(),
            secrets_file: &secrets_file,
        },
    )
    .with_context(|| args.icecast_xml.display().to_string())?;

    let (hashes, made) = hashes(&imported)?;
    let mut environment = String::new();
    for s in &imported.environment {
        let password = s.password.as_deref().unwrap_or_default();
        environment += &write::environment_line(&s.name, password);
    }
    let mut files = vec![
        (
            out.join("castomatrix.toml"),
            imported.config.as_str(),
            0o644,
        ),
        (secrets_file, hashes.as_str(), 0o600),
    ];
    if !environment.is_empty() {
        files.push((out.join("secrets.env"), environment.as_str(), 0o600));
    }
    std::fs::create_dir_all(&out).with_context(|| format!("creating {}", out.display()))?;
    write_all(&files)?;

    print!("{}", report(&imported, &files));
    for (name, password) in made {
        eprintln!("New password (shown only now) {name}: {password}");
    }
    Ok(())
}

/// The text of the secrets file, and the passwords that had to be made.
fn hashes(imported: &Imported) -> Result<(String, Vec<(String, String)>)> {
    let mut text = "# Password hashes (castomatrix hash-password makes more).\n".to_owned();
    let mut made = Vec::new();
    for s in &imported.secrets {
        let password = match &s.password {
            Some(p) => p.clone(),
            None => {
                let new = generated()?;
                made.push((s.name.clone(), new.clone()));
                new
            }
        };
        let _ = writeln!(text, "{} = '{}'", s.name, password::hash(&password)?);
    }
    Ok((text, made))
}

/// All files or none; an existing one is never touched.
fn write_all(files: &[(PathBuf, &str, u32)]) -> Result<()> {
    if let Some((path, ..)) = files.iter().find(|(p, ..)| p.symlink_metadata().is_ok()) {
        bail!(
            "{} exists already, and is not overwritten (choose another directory with --out)",
            path.display()
        );
    }
    // What this run has made, and nothing else.
    let mut made: Vec<&Path> = Vec::new();
    for (path, text, mode) in files {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(*mode)
            .open(path);
        let written = file.and_then(|mut f| {
            made.push(path);
            f.write_all(text.as_bytes())
        });
        if let Err(e) = written {
            for path in made {
                let _ = std::fs::remove_file(path);
            }
            return Err(e).with_context(|| format!("writing {}", path.display()));
        }
    }
    Ok(())
}

fn report(imported: &Imported, files: &[(PathBuf, &str, u32)]) -> String {
    let mut out = String::new();
    for (path, ..) in files {
        let _ = writeln!(out, "wrote {}", path.display());
    }
    let count = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
    let _ = writeln!(
        out,
        "{}, {}",
        count(imported.mounts, "mount"),
        count(
            imported.secrets.len() + imported.environment.len(),
            "password"
        )
    );
    for (important, head) in [
        (true, "Look at these before you start it:"),
        (false, "Good to know:"),
    ] {
        let mut notes = imported
            .notes
            .iter()
            .filter(|n| n.important == important)
            .peekable();
        if notes.peek().is_some() {
            let _ = writeln!(out, "\n{head}");
        }
        for n in notes {
            let line = n.line.map_or(String::new(), |l| format!("line {l}"));
            let _ = writeln!(out, "  {line:<9} {}", n.text);
        }
    }
    if let Some((config, ..)) = files.first() {
        let _ = writeln!(
            out,
            "\nNext: castomatrix check-config --config {}\nFor the service: docs/DEPLOY.md, \"Coming from Icecast\".",
            config.display()
        );
    }
    out
}
