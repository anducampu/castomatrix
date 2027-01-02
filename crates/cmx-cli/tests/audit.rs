//! `castomatrix audit` against a running server, and what is left of the log after `kill -9`.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_castomatrix");

struct Server {
    dir: PathBuf,
    child: Child,
}

impl Server {
    fn start(dir: &Path) -> Self {
        let child = Command::new(BIN)
            .args(["run", "--config"])
            .arg(dir.join("config.toml"))
            .env("RUST_LOG", "warn")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let s = Self {
            dir: dir.to_owned(),
            child,
        };
        s.wait_until("it started", || {
            s.ask("GET", "/api/v1/server", "").is_some()
        });
        s
    }

    fn wait_until(&self, what: &str, done: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < end, "not in time: {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn ask(&self, method: &str, path: &str, body: &str) -> Option<String> {
        let mut s = UnixStream::connect(self.dir.join("control.sock")).ok()?;
        let length = body.len();
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nContent-Length: {length}\r\n\r\n{body}"
        )
        .ok()?;
        let mut answer = String::new();
        s.read_to_string(&mut answer).ok()?;
        Some(answer.split_once("\r\n\r\n")?.1.to_owned())
    }

    fn signal(&self, signal: &str) {
        let pid = self.child.id().to_string();
        let ok = Command::new("kill").args([signal, &pid]).status().unwrap();
        assert!(ok.success());
    }

    fn audit(&self, more: &[&str]) -> String {
        let out = Command::new(BIN)
            .arg("audit")
            .arg("--socket")
            .arg(self.dir.join("control.sock"))
            .args(more)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn folder(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cmx-cli-audit-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let config = format!(
        "[server]\nstate_dir = {dir:?}\ncontrol_socket = {:?}\n[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\n",
        dir.join("control.sock")
    );
    std::fs::write(dir.join("config.toml"), config).unwrap();
    dir
}

const TOKEN: &str = r#"{"name":"Ana","role":"source","mounts":["/live"]}"#;

#[test]
fn the_command_shows_what_happened() {
    let dir = folder("command");
    let mut server = Server::start(&dir);
    server.ask("POST", "/api/v1/tokens", TOKEN).unwrap();
    let config = std::fs::read(dir.join("config.toml")).unwrap();
    std::fs::write(dir.join("config.toml"), "nonsense = 1").unwrap();
    server.signal("-HUP");
    server.wait_until("SIGHUP", || server.audit(&[]).contains("reload refused"));
    std::fs::write(dir.join("config.toml"), config).unwrap();
    server.signal("-TERM");
    assert!(server.child.wait().unwrap().success());

    // The next one goes on with the same file.
    let server = Server::start(&dir);
    server.wait_until("its start", || {
        server.audit(&[]).matches("server started").count() == 2
    });
    let all = server.audit(&["--since", "1h"]);
    let events: Vec<&str> = all
        .lines()
        .skip(1)
        .map(|l| l[21..].split("  ").next().unwrap())
        .collect();
    let expected = [
        "server started",
        "token created",
        "reload refused",
        "server stopped",
        "server started",
    ];
    assert_eq!(events, expected, "{all}");
    let refused = all.lines().nth(3).unwrap();
    assert!(
        refused.contains("SIGHUP") && refused.contains("nonsense"),
        "{refused}"
    );
    let one = server.audit(&["--event", "token_created", "--mount", "/live", "--json"]);
    let line: serde_json::Value = serde_json::from_str(&one).unwrap();
    assert_eq!(
        (&line["by"]["kind"], &line["token"]["name"]),
        (&"local".into(), &"Ana".into())
    );
    assert_eq!(server.audit(&["--limit", "1"]).lines().count(), 2);
    assert_eq!(server.audit(&["--until", "2020-01-01"]).lines().count(), 1);
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_kill_costs_at_most_the_last_second() {
    let rounds: Vec<_> = (0..4)
        .map(|n| std::thread::spawn(move || killed(n)))
        .collect();
    let changes: usize = rounds.into_iter().map(|r| r.join().unwrap()).sum();
    assert!(changes > 40, "too few changes to mean anything: {changes}");
}

fn killed(round: u64) -> usize {
    let dir = folder(&format!("kill-{round}"));
    let mut server = Server::start(&dir);
    let made: serde_json::Value =
        serde_json::from_str(&server.ask("POST", "/api/v1/tokens", TOKEN).unwrap()).unwrap();
    let path = format!("/api/v1/tokens/{}", made["id"].as_str().unwrap());
    let start = Instant::now();
    let mut answered = Vec::new();
    while start.elapsed() < Duration::from_millis(1500 + round * 37) {
        let priority = 1 + answered.len() % 100;
        let body = format!("{{\"priority\":{priority}}}");
        server.ask("PATCH", &path, &body).unwrap();
        answered.push((priority, Instant::now()));
    }
    server.child.kill().unwrap();
    let killed = Instant::now();
    server.child.wait().unwrap();

    // The next server passes over a cut-off line, if there is one.
    let server = Server::start(&dir);
    let limit = (answered.len() + 100).to_string();
    let lines = server.audit(&["--event", "token_changed", "--json", "--limit", &limit]);
    let written: Vec<usize> = lines
        .lines()
        .map(|l| {
            let line: serde_json::Value = serde_json::from_str(l).unwrap();
            usize::try_from(line["priority"].as_u64().unwrap()).unwrap()
        })
        .collect();
    let sent: Vec<usize> = answered.iter().map(|a| a.0).collect();
    assert_eq!(written, sent[..written.len()], "a gap");
    let old = answered
        .iter()
        .filter(|a| killed - a.1 > Duration::from_secs(1));
    assert!(
        written.len() >= old.count(),
        "{} of {}",
        written.len(),
        sent.len()
    );
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
    sent.len()
}

#[test]
fn listen_keys_are_made_listed_and_revoked() {
    let dir = folder("listen-key");
    let server = Server::start(&dir);
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .arg("listen-key")
            .args(args)
            .arg("--socket")
            .arg(dir.join("control.sock"))
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.success(), text(out.stdout), text(out.stderr))
    };
    let radio = ["create", "--name", "Kitchen radio", "--sub", "u 1&x"];
    let more = [
        "--mount",
        "/premium/*",
        "--mount",
        "/live",
        "--expires",
        "52w",
    ];
    let (ok, key, hint) = run(&[&radio[..], &more].concat());
    assert!(
        ok && key.starts_with("cmxk_") && key.trim_end().len() == 46,
        "{key}{hint}"
    );
    assert!(
        hint.contains("only now") && !hint.contains("cmxk_"),
        "{hint}"
    );
    assert!(run(&["create", "--name", "Car", "--mount", "/live"]).0);
    let id = &key[5..13];

    let (_, all, _) = run(&["list"]);
    assert_eq!(all.lines().count(), 3, "{all}");
    let (_, one, _) = run(&["list", "--sub", "u 1&x"]);
    assert!(
        one.lines().count() == 2 && one.contains(id) && one.contains("/premium/*,/live"),
        "{one}"
    );
    let (_, json, _) = run(&["list", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 2);

    assert_eq!(
        run(&["revoke", id]),
        (true, format!("{id} revoked\n"), String::new())
    );
    for bad in [
        &["revoke", id][..],
        &["revoke", "a/b"],
        &["create", "--name", "x", "--mount", "live"],
        &["create", "--name", "x"],
    ] {
        let (ok, out, err) = run(bad);
        assert!(!ok && out.is_empty() && !err.is_empty(), "{bad:?}");
    }
    let log = server.audit(&["--token", id]);
    assert!(
        log.contains(&format!("listen key {id} \"Kitchen radio\"")),
        "{log}"
    );
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn all_streams_of_a_user_are_ended_by_a_command() {
    let dir = folder("sessions");
    let server = Server::start(&dir);
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .args(args)
            .arg("--socket")
            .arg(dir.join("control.sock"))
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.success(), text(out.stdout), text(out.stderr))
    };
    let revoke = ["sessions", "revoke"];
    let radio = [
        "listen-key",
        "create",
        "--name",
        "Radio",
        "--sub",
        "u123",
        "--mount",
        "/live",
    ];
    assert!(run(&radio).0);
    let (ok, out, hint) = run(&[&revoke[..], &["--sub", "u123"]].concat());
    assert!(
        ok && out.starts_with("revoked; streams ended: 0; remembered until 20"),
        "{out}{hint}"
    );
    assert!(hint.contains("still work: 1"), "{hint}");
    let (ok, out, hint) = run(&[&revoke[..], &["--sub", "u123", "--listen-keys"]].concat());
    assert!(
        ok && out.contains("listen keys revoked: 1") && hint.is_empty(),
        "{out}{hint}"
    );
    assert!(run(&[&revoke[..], &["--jti", "t-1"]].concat()).0);
    for bad in [
        &[][..],
        &["--sub", "a", "--jti", "b"],
        &["--jti", "a", "--listen-keys"],
        &["--sub", ""],
        &["--listen-key", "7KQ2M9XA"],
    ] {
        let (ok, out, err) = run(&[&revoke[..], bad].concat());
        assert!(!ok && out.is_empty() && !err.is_empty(), "{bad:?} {out}");
    }
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
