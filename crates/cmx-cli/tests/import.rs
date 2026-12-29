//! `castomatrix import` as a station runs it: the files it writes, and what it says.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use cmx_core::config::SecretsFile;

/// An empty directory of its own, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cmx-import-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn files(&self) -> Vec<String> {
        let list = std::fs::read_dir(&self.0).unwrap();
        let mut names: Vec<_> = list
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn castomatrix(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_castomatrix"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may end before it has read everything.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait_with_output().unwrap()
}

fn example(name: &str) -> String {
    format!("{}/tests/icecast/{name}.xml", env!("CARGO_MANIFEST_DIR"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn writes_files_the_server_takes() {
    let dir = Dir::new("writes");
    let out = dir.0.join("new");
    let out = out.to_str().unwrap();
    let r = castomatrix(&["import", &example("one-mount"), "--out", out], b"");
    let (said, errors) = (text(&r.stdout), text(&r.stderr));
    assert!(r.status.success(), "{errors}");
    assert!(said.contains("1 mount, 2 passwords"), "{said}");
    assert!(!format!("{said}{errors}").contains("studio77"));

    let secrets = Path::new(out).join("secrets.toml");
    let mode = secrets.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let hashes = SecretsFile::parse(&std::fs::read_to_string(&secrets).unwrap()).unwrap();
    let is = |name: &str, password: &str| {
        let hash = cmx_core::password::Hashed::parse(hashes.get(name).unwrap()).unwrap();
        hash.verify(password.as_bytes())
    };
    assert!(is("CMX_SOURCE", "studio77"));
    // The new admin password is the one it showed.
    let new = errors
        .split("CMX_ADMIN_PASSWORD: ")
        .nth(1)
        .unwrap()
        .trim()
        .to_owned();
    assert!(new.len() >= 20 && is("CMX_ADMIN_PASSWORD", &new));

    let config = format!("{out}/castomatrix.toml");
    let r = castomatrix(&["check-config", "--config", &config], b"");
    assert!(r.status.success(), "{}", text(&r.stderr));

    // Again: nothing is overwritten.
    let before = std::fs::read(&config).unwrap();
    let r = castomatrix(&["import", &example("relays"), "--out", out], b"");
    assert!(!r.status.success());
    assert!(text(&r.stderr).contains("exists already"));
    assert_eq!(std::fs::read(&config).unwrap(), before);
    assert!(!Path::new(out).join("secrets.env").exists());
}

#[test]
fn relay_passwords_have_a_file_of_their_own() {
    let dir = Dir::new("relays");
    let out = dir.0.to_str().unwrap();
    let r = castomatrix(&["import", &example("relays"), "--out", out], b"");
    assert!(r.status.success(), "{}", text(&r.stderr));
    assert_eq!(
        dir.files(),
        ["castomatrix.toml", "secrets.env", "secrets.toml"]
    );
    let env = dir.0.join("secrets.env");
    assert_eq!(env.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let env = std::fs::read_to_string(env).unwrap();
    assert!(env.starts_with("CMX_RELAY_PARTNER="));
}

#[test]
fn mounts_from_the_status_page() {
    let dir = Dir::new("status");
    let out = dir.0.to_str().unwrap();
    let status = br#"{"icestats":{"source":{"listenurl":"http://localhost:8000/now.mp3"}}}"#;
    let file = example("no-mounts");
    let r = castomatrix(
        &[
            "import", &file, "--out", out, "--status", "-", "--mount", "/also",
        ],
        status,
    );
    assert!(r.status.success(), "{}", text(&r.stderr));
    let config = std::fs::read_to_string(dir.0.join("castomatrix.toml")).unwrap();
    for path in ["/now.mp3", "/also"] {
        assert!(config.contains(&format!("path = \"{path}\"")), "{config}");
    }
}

#[test]
fn a_file_that_cannot_be_used_leaves_nothing() {
    let dir = Dir::new("broken");
    let input = dir.0.join("in.xml");
    let out = dir.0.join("new");
    let huge = vec![b'x'; 100 * 1024 * 1024];
    for (bytes, says) in [
        (
            &b"<icecast><source-password>TopSecret"[..],
            "ends in the middle",
        ),
        (&b"<icecast>\n<a>TopSecret & b</a></icecast>"[..], "line 2"),
        (&b"\x89PNG\r\n"[..], "UTF-8"),
        (&huge[..], "too large"),
    ] {
        std::fs::write(&input, bytes).unwrap();
        let args = [
            "import",
            input.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ];
        let r = castomatrix(&args, b"");
        let errors = text(&r.stderr);
        assert!(!r.status.success());
        assert!(errors.contains(says), "{errors}");
        assert!(!errors.contains("TopSecret"), "{errors}");
        assert!(!out.exists());
    }
}
