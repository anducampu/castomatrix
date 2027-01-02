//! Killed at any moment, the state file has every change that was answered.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cmx_auth::revoked::Whom;
use cmx_auth::{NewToken, Role, Store, Tokens};

fn new() -> NewToken {
    NewToken {
        name: "killed".into(),
        role: Role::Source,
        mounts: vec!["/live".into()],
        expires: None,
        priority: None,
    }
}

/// The process that gets killed: makes tokens, revokes every third and a signed one, and says so when it is
/// done.
#[test]
#[ignore = "started by the other test"]
fn child() {
    let Some(dir) = std::env::var_os("CMX_KILL_DIR") else {
        return;
    };
    let tokens = Tokens::load(Store::open(&PathBuf::from(dir)).unwrap()).unwrap();
    // Each line in one write: killed between two, it would say half an ID.
    let say = |what: char, id: &str| {
        let line = format!("{what}{id}\n");
        std::io::stderr().write_all(line.as_bytes()).unwrap();
    };
    for i in 1.. {
        let (t, _) = tokens.create(new(), 1).unwrap();
        say('+', &t.id);
        if i % 3 == 0 {
            say('?', &t.id);
            tokens.revoke(&t.id).unwrap();
            say('-', &t.id);
            let whom = Whom::Token(t.id.as_str().into());
            tokens.revoke_signed(None, whom, 1).unwrap().1.unwrap();
            say('!', &t.id);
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

/// Opens the file, and says so just before.
#[test]
#[ignore = "started by the test below"]
fn upgrading_child() {
    if let Some(dir) = std::env::var_os("CMX_KILL_DIR") {
        eprintln!("now");
        Store::open(&PathBuf::from(dir)).unwrap();
        eprintln!("done");
    }
}

#[test]
fn an_upgrade_that_is_killed_loses_nothing() {
    let sets: Vec<_> = (0..5)
        .map(|set| std::thread::spawn(move || upgrades(set)))
        .collect();
    let half_way: usize = sets.into_iter().map(|s| s.join().unwrap()).sum();
    assert!(half_way >= 10, "too few kills hit the upgrade: {half_way}");
}

/// 10 kills; returns how many came before the upgrade was done.
fn upgrades(set: u64) -> usize {
    let old = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/state/v1.redb");
    let dir = std::env::temp_dir().join(format!("cmx-auth-upgrade-{}-{set}", std::process::id()));
    let mut half_way = 0;
    for round in 0..10 {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("state.redb");
        std::fs::write(&file, std::fs::read(old).unwrap()).unwrap();
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "upgrading_child", "--nocapture"])
            .env("CMX_KILL_DIR", &dir)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "now");
        std::thread::sleep(Duration::from_micros((set * 10 + round) * 300));
        child.kill().unwrap();
        child.wait().unwrap();
        half_way += usize::from(lines.next().is_none());

        let tokens = Tokens::load(Store::open(&dir).unwrap()).unwrap().list();
        let [t] = &tokens[..] else {
            panic!("{set}/{round}: {tokens:?}")
        };
        assert_eq!((t.name.as_str(), t.priority()), ("Version 1", 50));
    }
    let _ = std::fs::remove_dir_all(&dir);
    half_way
}

/// 50 kills; returns how many changes were answered.
fn rounds(set: u64) -> usize {
    let dir = std::env::temp_dir().join(format!("cmx-auth-kill-{}-{set}", std::process::id()));
    let mut answered = 0;
    let mut revoked = 0;
    for round in 0..50 {
        // A new file now and then, so that its making is hit too.
        if round % 10 == 0 {
            let _ = std::fs::remove_dir_all(&dir);
            revoked = 0;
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
                Some(("!", _)) => revoked += 1,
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
        let there = tokens.revoked().len();
        assert!(there >= revoked, "{set}/{round}: {there} of {revoked}");
        revoked = there;
        answered += said.len();
    }
    let _ = std::fs::remove_dir_all(&dir);
    answered
}

/// Copies taken while tokens come and go are whole, and have every change answered before.
#[test]
fn a_backup_during_changes_has_every_answered_one() {
    let dir = std::env::temp_dir().join(format!("cmx-auth-backup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tokens = Tokens::load(Store::open(&dir).unwrap()).unwrap();
    let copies = dir.join("copy");
    std::fs::create_dir(&copies).unwrap();
    let (made, done) = (std::sync::Mutex::new(Vec::new()), AtomicBool::new(false));
    let copied = AtomicUsize::new(0);
    let taken = std::thread::scope(|s| {
        s.spawn(|| {
            // Until there are enough copies: how many fit in is up to the disk and the scheduler.
            let start = Instant::now();
            let enough = |i| {
                let few = copied.load(Ordering::Acquire) < 5;
                i >= 300 && !(few && start.elapsed() < Duration::from_secs(60))
            };
            for i in 0.. {
                if enough(i) {
                    break;
                }
                let (t, _) = tokens.create(new(), 1).unwrap();
                made.lock().unwrap().push(t.id.clone());
                if i % 3 == 0 {
                    let id = made.lock().unwrap().remove(0);
                    tokens.revoke(&id).unwrap();
                }
                // Without a pause it may have the lock again before the one who waits wakes up.
                std::thread::sleep(Duration::from_millis(1));
            }
            done.store(true, Ordering::Release);
        });
        let mut taken = 0;
        while !done.load(Ordering::Acquire) {
            let before = made.lock().unwrap().clone();
            let copy = tokens.backup().unwrap();
            let after = made.lock().unwrap().clone();
            let file = copies.join("state.redb");
            std::fs::write(&file, copy).unwrap();
            std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
            let copy = Tokens::load(Store::open(&copies).unwrap()).unwrap();
            // Those that were there all the time.
            for id in before.iter().filter(|id| after.contains(id)) {
                assert!(copy.get(id).is_some(), "{id} is missing in copy {taken}");
            }
            taken += 1;
            copied.store(taken, Ordering::Release);
        }
        taken
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert!(taken >= 5, "too few copies to mean anything: {taken}");
}
