use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::ops::Bound;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use redb::backends::FileBackend;
use redb::{Database, StorageBackend};

use super::*;
use crate::db::{builder, io, version_after};
use crate::listen_key::{self, NewListenKey};
use crate::revoked::{self, Revoked, Whom};
use crate::token::{NewToken, Presented, Role};

/// A directory of the test's own, removed at its end.
pub(crate) struct Dir(pub(crate) PathBuf);

impl Dir {
    pub(crate) fn new(name: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cmx-auth-{}-{n}-{name}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join(FILE)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Makes the disk "full" while set.
#[derive(Debug, Clone, Default)]
pub(crate) struct Full(Arc<AtomicBool>);

impl Full {
    pub(crate) fn set(&self, full: bool) {
        self.0.store(full, Ordering::SeqCst);
    }

    pub(crate) fn open(&self, path: &Path) -> Result<Database, StoreError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(io(path))?;
        let disk = Disk(FileBackend::new(file), self.clone());
        builder().create_with_backend(disk).map_err(failed)
    }
}

#[derive(Debug)]
struct Disk(FileBackend, Full);

type Io<T> = Result<T, redb::BackendError>;

impl Disk {
    fn room(&self) -> Io<()> {
        if self.1.0.load(Ordering::SeqCst) {
            return Err(std::io::Error::from(ErrorKind::StorageFull).into());
        }
        Ok(())
    }
}

impl StorageBackend for Disk {
    fn len(&self) -> Io<u64> {
        self.0.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Io<()> {
        self.0.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Io<()> {
        self.room()?;
        self.0.set_len(len)
    }
    fn sync_data(&self) -> Io<()> {
        self.0.sync_data()
    }
    fn write(&self, offset: u64, data: &[u8]) -> Io<()> {
        self.room()?;
        self.0.write(offset, data)
    }
    fn close(&self) -> Io<()> {
        self.0.close()
    }
    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Io<bool> {
        self.0.try_lock_range(start, end)
    }
    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Io<()> {
        self.0.unlock_range(start, end)
    }
}

/// A store on a disk that can be made full.
pub(crate) fn full_store(dir: &Path) -> (Store, Full) {
    let store = Store::open(dir).unwrap();
    let full = store.0.full.clone();
    *store.0.db.lock().unwrap() = None;
    (store, full)
}

fn token(name: &str) -> Token {
    let new = NewToken {
        name: name.into(),
        role: Role::Metadata,
        mounts: vec!["/live".into()],
        expires: Some(4_000_000_000),
        priority: None,
    };
    Token::create(new, 1).unwrap().0
}

fn names(store: &Store) -> Vec<String> {
    let mut names: Vec<_> = store
        .tokens()
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect();
    names.sort();
    names
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_new_file_is_private_and_only_one_process_can_use_it() {
    let dir = Dir::new("new");
    let inner = dir.0.join("a/b");
    let store = Store::open(&inner).unwrap();
    store.insert(&token("x")).unwrap();
    assert_eq!((mode(&inner), mode(&inner.join(FILE))), (0o700, 0o600));
    assert!(matches!(Store::open(&inner), Err(StoreError::InUse)));
    drop(store);
    assert_eq!(names(&Store::open(&inner).unwrap()), ["x"]);
    assert_eq!(std::fs::read_dir(&inner).unwrap().count(), 1);
}

#[test]
fn a_crash_while_the_file_is_made_does_not_stop_the_next_start() {
    let dir = Dir::new("half");
    std::fs::write(dir.0.join("state.redb.new"), b"half").unwrap();
    assert!(names(&Store::open(&dir.0).unwrap()).is_empty());
}

#[test]
fn a_file_others_can_use_or_that_is_no_file_is_refused() {
    let dir = Dir::new("modes");
    drop(Store::open(&dir.0).unwrap());
    let set = |m| std::fs::set_permissions(dir.file(), PermissionsExt::from_mode(m)).unwrap();
    for m in [0o604, 0o602, 0o644] {
        set(m);
        let e = Store::open(&dir.0).unwrap_err();
        assert!(
            matches!(e, StoreError::Mode { mode, .. } if mode == m),
            "{e}"
        );
    }
    set(0o640);
    assert!(Store::open(&dir.0).is_ok());

    std::fs::rename(dir.file(), dir.0.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(dir.0.join("elsewhere"), dir.file()).unwrap();
    assert!(matches!(Store::open(&dir.0), Err(StoreError::NotAFile(_))));
    std::fs::remove_file(dir.file()).unwrap();
    std::fs::create_dir(dir.file()).unwrap();
    assert!(matches!(Store::open(&dir.0), Err(StoreError::NotAFile(_))));
}

/// Whatever happened to the file: all tokens are there, or it is refused. Never fewer.
#[test]
fn a_damaged_file_is_refused_and_left_alone() {
    let dir = Dir::new("damage");
    let store = Store::open(&dir.0).unwrap();
    for i in 0..20 {
        store.insert(&token(&format!("t{i:02}"))).unwrap();
    }
    let all = names(&store);
    drop(store);
    let good = std::fs::read(dir.file()).unwrap();

    let refused = std::cell::Cell::new(0);
    let check = |bytes: &[u8], what: &str| {
        std::fs::write(dir.file(), bytes).unwrap();
        match Store::open(&dir.0).and_then(|s| s.tokens()) {
            Ok(tokens) => assert_eq!(tokens.len(), all.len(), "{what}"),
            Err(StoreError::Damaged(_)) => refused.set(refused.get() + 1),
            Err(e) => panic!("{what}: {e}"),
        }
    };
    for cut in [0, 1, 100, 4096, good.len() / 2, good.len() - 4096] {
        check(&good[..cut], &format!("cut at {cut}"));
    }
    check(b"This is not a database.", "text");
    check(&vec![0; good.len()], "zeros");
    assert_eq!(refused.get(), 8);
    // A byte in every 512.
    for at in (0..good.len()).step_by(509) {
        let mut bad = good.clone();
        bad[at] ^= 0x55;
        check(&bad, &format!("byte {at}"));
    }
    assert!(refused.get() > 15, "{refused:?}");

    std::fs::write(dir.file(), b"").unwrap();
    assert!(Store::open(&dir.0).is_err());
    assert_eq!(std::fs::read(dir.file()).unwrap(), b"", "left as it was");
}

#[test]
fn one_unreadable_token_makes_the_file_unusable() {
    let dir = Dir::new("record");
    let store = Store::open(&dir.0).unwrap();
    store.insert(&token("good")).unwrap();
    store
        .0
        .write(|tx| {
            let mut t = tx.open_table(TOKENS).map_err(failed)?;
            t.insert("7KQ2M9XA", &b"{\"v\":1,\"role\":\"admin\"}"[..])
                .map_err(failed)?;
            Ok(())
        })
        .unwrap();
    let e = store.tokens().unwrap_err().to_string();
    assert!(e.contains("7KQ2M9XA") && !e.contains("role"), "{e}");
}

fn add_table(tx: &WriteTransaction) -> Result<(), StoreError> {
    let t: TableDefinition<&str, &[u8]> = TableDefinition::new("keys");
    tx.open_table(t).map_err(failed)?;
    Ok(())
}

fn stop_half_way(tx: &WriteTransaction) -> Result<(), StoreError> {
    let mut t = tx.open_table(TOKENS).map_err(failed)?;
    t.retain(|_, _| false).map_err(failed)?;
    Err(StoreError::Write("no room".into()))
}

#[test]
fn an_upgrade_keeps_a_copy_and_happens_whole_or_not_at_all() {
    let dir = Dir::new("upgrade");
    let store = Store::open_with(&dir.0, &[]).unwrap();
    store.insert(&token("old")).unwrap();
    drop(store);

    let e = Store::open_with(&dir.0, &[add_table, stop_half_way]).unwrap_err();
    assert!(e.to_string().contains("no room"), "{e}");
    assert_eq!(
        names(&Store::open_with(&dir.0, &[]).unwrap()),
        ["old"],
        "still version 1"
    );

    let newer = Store::open_with(&dir.0, &[add_table, add_table]).unwrap();
    assert_eq!(names(&newer), ["old"]);
    drop(newer);
    // Not again.
    std::fs::remove_file(dir.0.join("state.redb.v1")).unwrap();
    drop(Store::open_with(&dir.0, &[add_table, add_table]).unwrap());
    assert!(!dir.0.join("state.redb.v1").exists());

    // Back to the older program: it says so, and the newer one can go on with the file.
    let e = Store::open_with(&dir.0, &[]).unwrap_err();
    assert!(matches!(e, StoreError::Newer { found: 3, known: 1 }), "{e}");
    let newer = Store::open_with(&dir.0, &[add_table, add_table]).unwrap();
    assert_eq!(names(&newer), ["old"]);
}

#[test]
fn the_copy_made_before_an_upgrade_can_be_used() {
    let dir = Dir::new("copy");
    let store = Store::open_with(&dir.0, &[]).unwrap();
    store.insert(&token("old")).unwrap();
    drop(store);
    drop(Store::open_with(&dir.0, &[add_table]).unwrap());
    let copy = dir.0.join("state.redb.v1");
    assert_eq!(mode(&copy), 0o600);
    std::fs::rename(copy, dir.file()).unwrap();
    assert_eq!(names(&Store::open_with(&dir.0, &[]).unwrap()), ["old"]);
}

/// Written by every version that changed the schema. All later ones must open them. The tokens are
/// for this test only.
#[test]
fn files_of_every_earlier_version_can_be_opened() {
    for (version, priority) in [(1, 50), (2, 80), (3, 80), (4, 80), (5, 80)] {
        let dir = Dir::new("versions");
        let path = format!("{}/tests/state/v{version}.redb", env!("CARGO_MANIFEST_DIR"));
        std::fs::write(dir.file(), std::fs::read(&path).unwrap()).unwrap();
        std::fs::set_permissions(dir.file(), PermissionsExt::from_mode(0o600)).unwrap();
        let store = Store::open(&dir.0).unwrap();
        let (tokens, keys) = (store.tokens().unwrap(), store.listen_keys().unwrap());
        let text = std::fs::read_to_string(path.replace(".redb", ".txt")).unwrap();
        let mut lines = text.lines();
        let shown = Presented::parse(lines.next().unwrap().as_bytes()).unwrap();
        // Since version 3.
        assert_eq!(keys.len(), usize::from(version > 2));
        for (k, line) in keys.iter().zip(lines) {
            assert!(k.matches(&listen_key::parse(line.as_bytes()).unwrap()));
            let mounts: Vec<_> = k.mounts.iter().map(ToString::to_string).collect();
            assert_eq!((&*k.name, k.sub.as_deref()), ("Radio", Some("u1")));
            assert_eq!(
                (&mounts[..], k.expires),
                (&["/a/*".to_owned()][..], Some(4_000_000_000))
            );
            assert_eq!(k.max_streams, (version > 3).then_some(2));
        }
        let revoked = store.revocations().unwrap();
        assert_eq!(revoked.len(), if version > 4 { 2 } else { 0 });
        for r in &revoked {
            let (whom, until) = (r.whom(), 4_000_000_000 + revoked::keep());
            let (mount, other) = match whom {
                Whom::Sub(s) => (&**s == "u1", r.is_for("/b")),
                Whom::Token(t) => (&**t == "t-1", !r.is_for("/b")),
            };
            assert!(mount && other && r.is_for("/a/x") && r.until() == until);
        }
        let [t] = &tokens[..] else {
            panic!("{tokens:?}")
        };
        assert!(t.matches(&shown));
        assert_eq!(t.name, format!("Version {version}"));
        assert_eq!((t.role, t.priority()), (Role::Source, priority));
        assert_eq!(
            (&t.mounts[..], t.expires),
            (&["/live".to_owned()][..], None)
        );
        let copy = dir.0.join(format!("{FILE}.v{version}"));
        assert_eq!(copy.exists(), version < version_after(UPGRADES));
    }
}

/// `CMX_WRITE_STATE=<dir> cargo test -p cmx-auth write_a_state -- --ignored` makes the files for
/// the test above when the schema changes.
#[test]
#[ignore = "makes test files"]
fn write_a_state_file() {
    let dir = PathBuf::from(std::env::var_os("CMX_WRITE_STATE").unwrap());
    let version = version_after(UPGRADES);
    let new = NewToken {
        name: format!("Version {version}"),
        role: Role::Source,
        mounts: vec!["/live".into()],
        expires: None,
        priority: Some(80),
    };
    let (t, secret) = Token::create(new, 1).unwrap();
    let key = NewListenKey {
        name: "Radio".into(),
        sub: Some("u1".into()),
        mounts: vec!["/a/*".into()],
        expires: Some(4_000_000_000),
        max_streams: Some(2),
    };
    let (k, key) = ListenKey::create(key, 1).unwrap();
    let store = Store::open(&dir).unwrap();
    store.insert(&t).unwrap();
    store.put_listen_key(&k).unwrap();
    let all = Revoked::default();
    let some = Some(vec!["/a/*".parse().unwrap()]);
    for (whom, mounts) in [
        (Whom::Sub("u1".into()), None),
        (Whom::Token("t-1".into()), some),
    ] {
        let (r, _) = all.add(whom, mounts, 4_000_000_000).unwrap();
        store.put_revocations(&[r], &[]).unwrap();
    }
    drop(store);
    std::fs::rename(dir.join(FILE), dir.join(format!("v{version}.redb"))).unwrap();
    let text = format!("{}\n{}\n", secret.reveal(), key.reveal());
    std::fs::write(dir.join(format!("v{version}.txt")), text).unwrap();
}
