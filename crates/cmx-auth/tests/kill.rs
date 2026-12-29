//! Killed at any moment, the state file has every change that was answered.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use cmx_auth::{NewToken, Role, Store, Tokens};

fn new() -> NewToken {
    NewToken {
        name: "killed".into(),
        role: Role::Source,
        mounts: vec!["/live".into()],
        expires: None,
    }
}

/// The process that gets killed: makes tokens, revokes every third, and says so when it is done.
#[test]
#[ignore = "started by the other test"]
fn child() {
    let Some(dir) = std::env::var_os("CMX_KILL_DIR") else {
        return;
    };
    let tokens = Tokens::load(Store::open(&PathBuf::from(dir)).unwrap()).unwrap();
    let mut out = std::io::stderr();
    for i in 1.. {
        let (t, _) = tokens.create(new(), 1).unwrap();
        writeln!(out, "+{}", t.id).unwrap();
        if i % 3 == 0 {
            writeln!(out, "?{}", t.id).unwrap();
            tokens.revoke(&t.id).unwrap();
            writeln!(out, "-{}", t.id).unwrap();
        }
    }
}

#[test]
fn every_answered_change_survives_a_kill() {
    let sets: Vec<_> = (0..4)
        .map(|set| std::thread::spawn(move || rounds(set)))
        .collect();
    let answered: usize = sets.into_iter().map(|s| s.join().unwrap()).sum();
    assert!(
        answered > 400,
        "too few changes to mean anything: {answered}"
    );
}

/// 50 kills; returns how many changes were answered.
fn rounds(set: u64) -> usize {
    let dir = std::env::temp_dir().join(format!("cmx-auth-kill-{}-{set}", std::process::id()));
    let mut answered = 0;
    for round in 0..50 {
        // A new file now and then, so that its making is hit too.
        if round % 10 == 0 {
            let _ = std::fs::remove_dir_all(&dir);
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "child", "--nocapture"])
            .env("CMX_KILL_DIR", &dir)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        // One in five while it starts, the others in the middle of its changes.
        let first = (round % 5 != 0).then(|| lines.next().unwrap().unwrap());
        std::thread::sleep(Duration::from_micros((set * 50 + round) * 7_919 % 40_000));
        child.kill().unwrap();
        child.wait().unwrap();

        let tokens = Tokens::load(Store::open(&dir).unwrap()).unwrap();
        // The last thing said about each token.
        let mut said = HashMap::new();
        for line in first.into_iter().chain(lines.map(Result::unwrap)) {
            match line.split_at_checked(1) {
                Some((what @ ("+" | "?" | "-"), id)) => {
                    said.insert(id.to_owned(), what.to_owned());
                }
                _ => panic!("the child failed: {line}"),
            }
        }
        for (id, what) in &said {
            let there = tokens.get(id).is_some();
            match what.as_str() {
                "+" => assert!(there, "{set}/{round}: {id} is lost"),
                "-" => assert!(!there, "{set}/{round}: {id} came back"),
                // Killed while it was being revoked: either is right.
                _ => {}
            }
        }
        answered += said.len();
    }
    let _ = std::fs::remove_dir_all(&dir);
    answered
}
