use std::os::unix::fs::symlink;

use serde_json::Value;

use super::*;

fn temp(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cmx-audit-server-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn audit(dir: &Path) -> Arc<Audit> {
    let audit = Audit::new(AuditConfig::default());
    audit.open(dir, true);
    Arc::new(audit)
}

fn peer(n: u32) -> Peer {
    let ip = Ipv4Addr::from(0x0A00_0000 + n);
    Peer::Tcp((ip, 1000).into())
}

/// Every line there is, the oldest first.
fn lines(dir: &Path) -> Vec<Value> {
    let query = Query {
        limit: 1_000_000,
        ..Query::default()
    };
    let page = cmx_audit::read(&dir.join("audit"), &query, Duration::from_secs(60)).unwrap();
    assert_eq!((page.next, page.unreadable), (None, 0));
    let parsed = page.lines.iter().rev();
    parsed.map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn sum(lines: &[Value], event: &str, field: &str) -> u64 {
    let of = lines.iter().filter(|l| l["event"] == event);
    of.filter_map(|l| l[field].as_u64()).sum()
}

#[tokio::test]
async fn a_flood_of_guesses_is_101_lines_and_adds_up() {
    let dir = temp("flood");
    let audit = audit(&dir);
    for n in 0..10_000 {
        audit.refused(peer(n % 1000), Some("/live"), "wrong_password", None);
        if n >= 9000 {
            audit.locked_out(peer(n % 1000));
        }
    }
    // More addresses than are counted apart.
    for n in 1000..5000 {
        audit.refused(peer(n), None, "unknown_token", None);
    }
    audit.close().await;
    let lines = lines(&dir);
    assert_eq!(lines.len(), 101);
    assert_eq!(sum(&lines, "login_refused", "count"), 14_000);
    let locked = sum(&lines, "locked_out", "count") + sum(&lines, "login_refused", "lockouts");
    assert_eq!(locked, 1000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn what_came_most_often_keeps_its_line() {
    let dir = temp("often");
    let audit = audit(&dir);
    for n in 0..500 {
        audit.refused(peer(n), Some("/live"), "wrong_password", None);
    }
    for _ in 0..14 {
        audit.refused(peer(499), Some("/live"), "wrong_password", None);
    }
    audit.close().await;
    let lines = lines(&dir);
    let most = lines.iter().find(|l| l["address"] == "10.0.1.243").unwrap();
    assert_eq!(
        (&most["count"], &most["reason"]),
        (&15.into(), &"wrong_password".into())
    );
    let others = lines.iter().find(|l| l["reason"] == "others").unwrap();
    assert_eq!(
        (&others["count"], &others["lockouts"]),
        (&400.into(), &0.into())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_encoder_that_keeps_trying_is_two_lines() {
    let dir = temp("busy");
    let audit = audit(&dir);
    for _ in 0..50 {
        audit.source_refused(
            peer(1),
            "/live",
            &Holder::Password,
            Some(&Holder::Relay),
            "mount_in_use",
        );
    }
    audit.source_refused(peer(2), "/live", &Holder::Password, None, "no_answer");
    audit.close().await;
    let lines = lines(&dir);
    assert_eq!(lines.len(), 3, "{lines:?}");
    let of = |address: &str| {
        lines
            .iter()
            .filter(|l| l["address"] == address)
            .collect::<Vec<_>>()
    };
    let one = of("10.0.0.1");
    let counts: Vec<_> = one.iter().filter_map(|l| l["count"].as_u64()).collect();
    assert_eq!((one.len(), counts), (2, vec![49]));
    assert_eq!(one[0]["source"]["kind"], "relay");
    assert!(of("10.0.0.2")[0]["count"].is_null());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_disk_that_hangs_stops_nobody() {
    let dir = temp("hang");
    std::fs::create_dir(dir.join("audit")).unwrap();
    // Opening a FIFO waits for somebody who reads it.
    let today = time::format(time::now())[..10].to_owned();
    let file = dir.join("audit").join(format!("{today}.jsonl"));
    let made = std::process::Command::new("mkfifo").arg(&file).status();
    assert!(made.unwrap().success());
    let audit = audit(&dir);
    let started = Instant::now();
    for _ in 0..5000 {
        audit.record(Record::new(Event::TokenChanged));
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    let lost = audit.lost();
    assert!((2900..=4000).contains(&lost), "{lost}");
    let started = Instant::now();
    audit.close().await;
    assert!(started.elapsed() < CLOSE_WAIT + Duration::from_secs(1));
    // It answers again: what waited is written, and how many are missing.
    let read = std::thread::spawn(move || {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::fs::File::open(file).unwrap(), &mut text).unwrap();
        text
    });
    drop(audit);
    let text = read.join().unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // A pipe can't be flushed to a disk, so every batch "fails" after it was written.
    assert!(lines.iter().any(|l| l["event"] == "lines_lost"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_full_disk_is_counted_and_told_later() {
    let dir = temp("full");
    std::fs::create_dir(dir.join("audit")).unwrap();
    let today = time::format(time::now())[..10].to_owned();
    let file = dir.join("audit").join(format!("{today}.jsonl"));
    symlink("/dev/full", &file).unwrap();
    let audit = audit(&dir);
    for _ in 0..7 {
        audit.record(Record::new(Event::TokenChanged));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!((audit.lost(), audit.written()), (7, 0));
    std::fs::remove_file(&file).unwrap();
    audit.record(Record::new(Event::TokenRevoked));
    audit.close().await;
    let lines = lines(&dir);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(
        (&lines[0]["event"], &lines[0]["count"]),
        (&"lines_lost".into(), &7.into())
    );
    assert_eq!(lines[1]["event"], "token_revoked");
    assert_eq!((audit.lost(), audit.written()), (7, 2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn turned_off_it_says_so_and_nothing_more() {
    let dir = temp("off");
    let audit = audit(&dir);
    let off = AuditConfig {
        enabled: false,
        ..AuditConfig::default()
    };
    audit.record(Record::new(Event::ServerStarted));
    audit.set_config(off);
    audit.record(Record::new(Event::TokenCreated));
    audit.refused(peer(1), None, "wrong_password", None);
    audit.record(Record::new(Event::Reloaded));
    audit.record(Record::new(Event::Reloaded));
    audit.set_config(AuditConfig::default());
    audit.record(Record::new(Event::Reloaded));
    audit.close().await;
    let events: Vec<_> = lines(&dir).iter().map(|l| l["event"].clone()).collect();
    assert_eq!(events, ["server_started", "reloaded", "reloaded"]);
    let _ = std::fs::remove_dir_all(&dir);

    // Off from the start: no directory either.
    let dir = temp("never");
    let audit = Audit::new(off);
    audit.open(&dir, true);
    audit.record(Record::new(Event::ServerStarted));
    audit.close().await;
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_server_without_a_state_directory_has_no_log() {
    let audit = Audit::new(AuditConfig::default());
    audit.open(Path::new("/nonexistent/castomatrix"), false);
    audit.record(Record::new(Event::ServerStarted));
    assert!(!audit.is_on());
    assert_eq!(audit.lost(), 0);
}

#[test]
fn addresses() {
    let cases = [
        ("203.0.113.77", "203.0.113.77", "203.0.113.0/24"),
        ("::ffff:203.0.113.77", "203.0.113.77", "203.0.113.0/24"),
        ("2001:db8:1:2:3::4", "2001:db8:1:2:3::4", "2001:db8:1::/48"),
    ];
    for (ip, full, short) in cases {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(shown(ip, Addresses::Full).unwrap(), full);
        assert_eq!(shown(ip, Addresses::Short).unwrap(), short);
        assert_eq!(shown(ip, Addresses::Off), None);
    }
}
