use std::sync::mpsc::channel;

use serde_json::Value;

use super::*;

struct Dir(PathBuf);

impl Dir {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cmx-records-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn lines(&self) -> Vec<Value> {
        let mut text = String::new();
        for f in std::fs::read_dir(&self.0).unwrap() {
            let path = f.unwrap().path();
            if path.extension().is_some_and(|e| e == "jsonl") {
                text += &std::fs::read_to_string(path).unwrap();
            }
        }
        let parsed = text.lines().map(|l| serde_json::from_str(l).unwrap());
        parsed.collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn writer(dir: &Path, addresses: ListenerAddresses) -> Writer {
    let config = SessionsConfig {
        enabled: true,
        addresses,
        ..SessionsConfig::default()
    };
    let shared = Shared::default();
    *shared.config.write().unwrap() = config;
    Writer {
        files: Files::new(dir.to_owned(), limits(config)),
        dir: dir.to_owned(),
        shared: Arc::new(shared),
        trouble: false,
        key: None,
        seen: HashMap::new(),
        uncounted: 0,
    }
}

fn ended(ip: Option<&str>, at: u64) -> Ended {
    Ended {
        address: ip.map(|ip| ip.parse().unwrap()),
        session: Session {
            at,
            id: crate::sessions::new_id(),
            session: "session-1".into(),
            mount: "/live".into(),
            duration_ms: 1000,
            bytes: 5,
            sub: None,
            login: None,
            listen_key: None,
            player: None,
            address: None,
            address_hash: None,
            https: false,
            preview: false,
            reason: "closed",
        },
    }
}

fn written(w: &mut Writer, ip: &str, at: u64) -> (Option<String>, Option<String>) {
    match w.line(ended(Some(ip), at)) {
        Some(SessionLine::Ended(s)) => (s.address, s.address_hash),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_address_is_written_as_the_station_wants() {
    let dir = Dir::new("addresses");
    let (v4, v6, now) = ("203.0.113.7", "2001:db8:1:2:3::4", time::now());
    for (setting, a, b) in [
        (ListenerAddresses::Full, Some(v4), Some(v6)),
        (
            ListenerAddresses::Short,
            Some("203.0.113.0/24"),
            Some("2001:db8:1::/48"),
        ),
        (ListenerAddresses::Off, None, None),
    ] {
        let mut w = writer(&dir.0, setting);
        for (ip, want) in [(v4, a), (v6, b)] {
            let (shown, hash) = written(&mut w, ip, now);
            assert_eq!((shown.as_deref(), hash), (want, None));
        }
        assert!(!dir.0.join(KEY_FILE).exists(), "no key without need");
    }
}

#[test]
fn a_hash_is_the_same_for_one_day_only() {
    let dir = Dir::new("hash");
    let now = time::now();
    let hash = |w: &mut Writer, ip: &str, at| {
        let (shown, hash) = written(w, ip, at);
        assert_eq!(shown, None);
        hash.unwrap()
    };
    let mut w = writer(&dir.0, ListenerAddresses::Hashed);
    let first = hash(&mut w, "203.0.113.7", now);
    assert_eq!(first.len(), 16);
    assert_ne!(first, hash(&mut w, "203.0.113.8", now));
    // Another IPv6 address of the same household, and an IPv4 address written as IPv6.
    let home = hash(&mut w, "2001:db8:1:2:3::4", now);
    assert_eq!(home, hash(&mut w, "2001:db8:1:2:9::1", now));
    assert_ne!(home, hash(&mut w, "2001:db8:1:3::1", now));
    assert_eq!(first, hash(&mut w, "::ffff:203.0.113.7", now));

    // After a restart on the same day.
    w = writer(&dir.0, ListenerAddresses::Hashed);
    w.tidy();
    assert_eq!(first, hash(&mut w, "203.0.113.7", now));
    let file = dir.0.join(KEY_FILE);
    let mode = std::os::unix::fs::PermissionsExt::mode(&file.metadata().unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    // The next day there is another key, and the old one is nowhere.
    let old = std::fs::read_to_string(&file).unwrap();
    let next = hash(&mut w, "203.0.113.7", now + time::DAY_MS);
    assert_ne!(first, next);
    let new = std::fs::read_to_string(&file).unwrap();
    let key = |text: &str| text.split_once(' ').unwrap().1.to_owned();
    assert_ne!(key(&old), key(&new));
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    // One from before midnight that comes late.
    assert_eq!(hash(&mut w, "203.0.113.7", now), next);

    // The server was off on the day after.
    std::fs::write(&file, old.replacen(&old[..5], "10000", 1)).unwrap();
    writer(&dir.0, ListenerAddresses::Hashed).tidy();
    assert!(!file.exists());
}

#[test]
fn too_many_from_one_address_are_only_counted() {
    let dir = Dir::new("flood");
    let mut w = writer(&dir.0, ListenerAddresses::Full);
    let now = time::now();
    let mut lines = Vec::new();
    for i in 0..100 {
        lines.extend(w.line(ended(Some("203.0.113.7"), now + i)));
    }
    for i in 0..100 {
        // A household has many addresses.
        lines.extend(w.line(ended(Some(&format!("2001:db8::{i:x}")), now)));
        // Through a socket of this machine, nobody knows who.
        lines.extend(w.line(ended(None, now)));
    }
    lines.extend(w.line(ended(Some("203.0.113.8"), now)));
    assert_eq!(lines.len(), 60 + 60 + 100 + 1);
    lines.extend(w.counted());
    w.write(lines);
    let all = dir.lines();
    let counted: Vec<_> = all
        .iter()
        .filter(|l| l["event"] == "sessions_counted")
        .collect();
    assert_eq!(counted.len(), 2);
    let v4 = counted
        .iter()
        .find(|l| l["address"] == "203.0.113.7")
        .unwrap();
    assert_eq!((&v4["count"], &v4["mount"]), (&40.into(), &"/live".into()));
    assert_eq!(v4["since"], time::format(now + 60));
    assert_eq!(v4["at"], time::format(now + 99));
    // A new minute.
    assert!(w.line(ended(Some("203.0.113.7"), now)).is_some());
    assert!(w.counted().is_empty());
}

#[test]
fn what_is_lost_is_said_when_the_disk_works_again() {
    let dir = Dir::new("lost");
    let inner = dir.0.join("a/sessions");
    let mut w = writer(&inner, ListenerAddresses::Off);
    let lines = |w: &mut Writer, n| {
        let all = (0..n).filter_map(|_| w.line(ended(None, time::now())));
        all.collect::<Vec<_>>()
    };
    // The directory above is not there.
    let three = lines(&mut w, 3);
    w.write(three);
    assert_eq!(w.shared.lost_total.load(Ordering::Relaxed), 3);
    std::fs::create_dir(dir.0.join("a")).unwrap();
    let two = lines(&mut w, 2);
    w.write(two);
    let one = lines(&mut w, 1);
    w.write(one);
    let text = std::fs::read_dir(&inner).unwrap();
    let text: String = text
        .map(|f| std::fs::read_to_string(f.unwrap().path()).unwrap())
        .collect();
    let events: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.len(), 4);
    assert_eq!(
        (&events[0]["event"], &events[0]["count"]),
        (&"records_lost".into(), &3.into())
    );
    assert_eq!(w.shared.written_total.load(Ordering::Relaxed), 3);
    assert_eq!(w.shared.lost_total.load(Ordering::Relaxed), 3);
}

/// Everything that came before the end is written before the end is answered.
#[test]
fn the_last_records_are_written_at_once() {
    let dir = Dir::new("close");
    let w = writer(&dir.0, ListenerAddresses::Full);
    let (queue, messages) = channel();
    for i in 0..12_000u32 {
        let ip = std::net::Ipv4Addr::from(i).to_string();
        let message = Message::Ended(Box::new(ended(Some(&ip), time::now())));
        queue.send(message).unwrap();
    }
    let (done, mut written) = oneshot::channel();
    queue.send(Message::Close(done)).unwrap();
    w.run(&messages);
    written.try_recv().unwrap();
    assert_eq!(dir.lines().len(), 12_000);
}
