//! `castomatrix hash-password`: makes the hash for `server.secrets_file`.

use std::io::{BufRead, IsTerminal, Read};

use anyhow::{Context, Result, bail};
use cmx_core::password;

/// More than any password; bounds what is read from a pipe.
const MAX_LEN: u64 = 1024;

/// Characters of a generated password: 6 bits each, none that a URL or a shell treats specially.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/// 144 bits.
const GENERATED_LEN: usize = 24;

/// Prints the hash on stdout, as a line for the secrets file if there is a `name`. A generated
/// password goes to stderr, so that stdout can be sent to the file.
pub fn run(name: Option<&str>, generate: bool) -> Result<()> {
    if let Some(name) = name
        && !cmx_core::config::is_env_name(name)
    {
        bail!("the name may have letters, digits and _, and can't start with a digit");
    }
    let password = if generate {
        let p = generated()?;
        eprintln!("Password (shown only now): {p}");
        p
    } else {
        ask()?
    };
    check(&password)?;
    let hash = password::hash(&password)?;
    match name {
        Some(name) => println!("{name} = '{hash}'"),
        None => println!("{hash}"),
    }
    Ok(())
}

/// From the terminal, twice and not shown; else the first line of stdin.
fn ask() -> Result<String> {
    if std::io::stdin().is_terminal() {
        let read = |prompt| rpassword::prompt_password(prompt).context("reading the password");
        let first = read("Password: ")?;
        check(&first)?;
        if read("Again: ")? != first {
            bail!("the two passwords differ");
        }
        return Ok(first);
    }
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(MAX_LEN + 2)
        .read_line(&mut line)
        .context("reading the password from stdin")?;
    let line = line.strip_suffix('\n').unwrap_or(&line);
    Ok(line.strip_suffix('\r').unwrap_or(line).to_owned())
}

/// A hash can't be checked for strength later, so a weak password is refused here.
fn check(password: &str) -> Result<()> {
    if password.len() as u64 > MAX_LEN {
        bail!("the password is longer than {MAX_LEN} bytes");
    }
    if password.chars().any(char::is_control) {
        bail!("the password has control characters");
    }
    if password.starts_with(password::PREFIX) {
        bail!("this is already a hash");
    }
    if let Some(reason) = password::weakness(password) {
        bail!("the password is weak: {reason} (--generate makes a good one)");
    }
    Ok(())
}

/// A new random password.
pub fn generated() -> Result<String> {
    let mut bytes = [0u8; GENERATED_LEN];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .context("reading random bytes")?;
    Ok(bytes
        .iter()
        .filter_map(|b| ALPHABET.get(usize::from(b & 63)))
        .map(|b| char::from(*b))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_and_unusable_passwords_are_refused() {
        for bad in [
            "",
            "hackme",
            "short",
            "with\ttab-and-more",
            "$argon2id$v=19$m",
        ] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
        assert!(check(&"x".repeat(1025)).is_err());
        check("a long enough: pass/wörd").unwrap();
    }

    #[test]
    fn generated_passwords_are_long_and_differ() {
        let (a, b) = (generated().unwrap(), generated().unwrap());
        assert_eq!(a.len(), GENERATED_LEN);
        assert_ne!(a, b);
        check(&a).unwrap();
    }
}
