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
    // It answers again: what waited is written, and how many are missing. The pipe is open for writing
    // here too, so that it has no end between two batches.
    let pipe = std::fs::File::options().read(true).write(true).open(file);
    let pipe = std::io::BufReader::new(pipe.unwrap());
    let (told, all_told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // Some can be missing already when the first lines are taken from the queue.
        let mut missing = 0;
        for line in std::io::BufRead::lines(pipe) {
            let line: Value = serde_json::from_str(&line.unwrap()).unwrap();
            if line["event"] == "lines_lost" {
                missing += line["count"].as_u64().unwrap();
            }
            if missing >= lost {
                let _ = told.send(());
                return;
            }
        }
    });
    all_told.recv_timeout(Duration::from_secs(10)).unwrap();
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
    let end = Instant::now() + Duration::from_secs(10);
    while audit.lost() < 7 {
        assert!(Instant::now() < end, "{}", audit.lost());
        tokio::time::sleep(Duration::from_millis(10)).await;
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

fn a_token(name: &str) -> Arc<Token> {
    let new = cmx_auth::NewToken {
        name: name.into(),
        role: cmx_auth::Role::Source,
        mounts: vec!["/live".into()],
        expires: None,
        priority: None,
    };
    Arc::new(Token::create(new, 1).unwrap().0)
}

fn connected(by: &Holder) -> Record {
    Record::new(Event::SourceConnected)
        .on("/live")
        .by(holder(by))
}

/// Otherwise a source could push older lines out of the files.
#[tokio::test]
async fn a_source_that_comes_and_goes_is_counted_after_a_while() {
    let dir = temp("churn");
    let audit = audit(&dir);
    let ana = Holder::Token(a_token("Ana"));
    for n in 0..500 {
        let mut started = connected(&ana);
        // Another address each time doesn't help.
        started.address = audit.address(peer(n));
        let on_air = audit.on_air(started, Event::SourceDisconnected);
        on_air.end("closed", 1, "mp3".into());
    }
    // A long one is not missed, and neither is anybody else.
    let mut long = audit.on_air(connected(&ana), Event::SourceDisconnected);
    long.since = Instant::now().checked_sub(LONG).unwrap();
    long.end("ended", 1, "mp3".into());
    let other = audit.on_air(connected(&Holder::Password), Event::SourceDisconnected);
    other.end("closed", 1, "mp3".into());
    audit.close().await;
    let lines = lines(&dir);
    assert_eq!(lines.len(), 30 * 2 + 1 + 2 + 1, "{lines:?}");
    assert_eq!(sum(&lines, "source_connected", "count"), 471);
    assert_eq!(lines.iter().filter(|l| l["reason"] == "ended").count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn one_token_from_many_addresses_leaves_room_for_the_others() {
    let dir = temp("addresses");
    let audit = audit(&dir);
    let (ana, bob) = (a_token("Ana"), a_token("Bob"));
    for n in 0..20_000 {
        audit.used(peer(n), &ana, "view", Some("/live"));
        audit.source_refused(
            peer(n),
            "/live",
            &Holder::Token(ana.clone()),
            None,
            "mount_in_use",
        );
    }
    audit.used(peer(1), &bob, "view", None);
    audit.close().await;
    let lines = lines(&dir);
    assert!(lines.len() <= 100 + 30 + 2 + 1, "{}", lines.len());
    assert_eq!(sum(&lines, "token_used", "count"), 20_001);
    let refused = lines.iter().filter(|l| l["event"] == "source_refused");
    let refused: u64 = refused.map(|l| l["count"].as_u64().unwrap_or(1)).sum();
    assert_eq!(refused, 20_000);
    assert!(
        lines
            .iter()
            .any(|l| l["by"]["name"] == "Bob" && l["count"] == 1)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Refused logins of a whole day leave room for 90 days of everything.
#[test]
fn refused_logins_have_a_limit_per_day() {
    let audit = Audit::new(AuditConfig::default());
    let mut writer = Writer {
        files: Files::new(PathBuf::new(), audit.shared.limits()),
        shared: Arc::clone(&audit.shared),
        trouble: false,
        refused_today: (0, 0),
    };
    let (mut lines, mut count) = (0, 0);
    for _ in 0..1440 {
        let mut tally = Tally::default();
        for n in 0..150 {
            let mut key = Key::new(Event::LoginRefused);
            key.address = Some(n.to_string());
            tally.add(key, REFUSED_KEYS);
        }
        let of_minute = writer.refused_lines(tally);
        lines += of_minute.len();
        count += of_minute.iter().filter_map(|r| r.count).sum::<u64>();
    }
    // Midnight may pass.
    assert!(lines <= 2 * (REFUSED_LINES_A_DAY + 1) + 1440, "{lines}");
    assert_eq!(count, 1440 * 150);
}
