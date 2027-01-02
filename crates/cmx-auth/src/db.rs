//! What the state file and the statistics have in common: one `redb` file each, with a schema version and
//! upgrades.
//!
//! Tables hold text keys and bytes of our own making (JSON with a version), so a change in how the library
//! stores its types can't make them unreadable. A file that can't be used is reported and left as it is,
//! never replaced by an empty one.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use redb::{Builder, Database, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use thiserror::Error;

pub(crate) type Table = TableDefinition<'static, &'static str, &'static [u8]>;
pub(crate) const META: Table = TableDefinition::new("meta");
/// In [`META`]: the schema version, as decimal text.
const SCHEMA: &str = "schema";

/// What is needed often is in memory anyway.
const CACHE: usize = 1024 * 1024;

/// Changes a file of one schema version into the next. All of them run in one transaction.
pub(crate) type Upgrade = fn(&WriteTransaction) -> Result<(), StoreError>;

/// One of the files.
pub(crate) struct Kind<'a> {
    /// Its name inside the state directory.
    pub(crate) file: &'static str,
    /// Makes the tables of version 1.
    pub(crate) first: Upgrade,
    /// The first one leads from version 1 to 2. The current version is one more than there are.
    pub(crate) upgrades: &'a [Upgrade],
}

/// Makes every record of a table anew.
pub(crate) fn rewrite(
    tx: &WriteTransaction,
    table: Table,
    what: &str,
    with: fn(&[u8]) -> Result<Vec<u8>, &'static str>,
) -> Result<(), StoreError> {
    let mut table = tx.open_table(table).map_err(failed)?;
    let mut new = Vec::new();
    for entry in table.iter().map_err(damaged)? {
        let (id, record) = entry.map_err(damaged)?;
        let id = id.value().to_owned();
        let record =
            with(record.value()).map_err(|e| StoreError::Damaged(format!("{what} {id:?}: {e}")))?;
        new.push((id, record));
    }
    for (id, record) in &new {
        table
            .insert(id.as_str(), record.as_slice())
            .map_err(failed)?;
    }
    Ok(())
}

/// Why a file can't be used. The text never quotes what is in it.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{}: {error}", .path.display())]
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
    #[error("{} is not a regular file", .0.display())]
    NotAFile(PathBuf),
    #[error("every user of this machine can use {} (mode {mode:04o}): run chmod o= on it", .path.display())]
    Mode { path: PathBuf, mode: u32 },
    #[error("another process is using it")]
    InUse,
    #[error("it is damaged: {0}")]
    Damaged(String),
    #[error(
        "a newer castomatrix wrote it (schema {found}, this one knows {known}): use that version, or the copy made before the upgrade"
    )]
    Newer { found: u32, known: u32 },
    #[error("could not write to it: {0}")]
    Write(String),
}

/// A file, open. Calls wait for the disk: never use one on a thread that streams.
#[derive(Debug)]
pub(crate) struct Db {
    path: PathBuf,
    /// `None` after a failed write: the library then wants the file opened again.
    pub(crate) db: Mutex<Option<Database>>,
    #[cfg(test)]
    pub(crate) full: crate::store::tests::Full,
}

impl Db {
    /// Opens the file in `dir`, or makes it if there is none. Upgrades an older one after copying it to
    /// `<file>.v<version>`.
    pub(crate) fn open(dir: &Path, kind: &Kind<'_>) -> Result<Self, StoreError> {
        let path = dir.join(kind.file);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => create(dir, &path, kind)?,
            Err(error) => return Err(StoreError::Io { path, error }),
        }
        let known = version_after(kind.upgrades);
        let mut db = open_file(&path)?;
        let found = schema(&db)?;
        if found > known {
            return Err(StoreError::Newer { found, known });
        }
        if found < known {
            // Closed first, so that the copy is a whole file.
            drop(db);
            let copy = dir.join(format!("{}.v{found}", kind.file));
            copy_file(&path, &copy)?;
            db = open_file(&path)?;
            upgrade(&db, found, kind.upgrades)?;
            tracing::info!(file = %path.display(), from = found, to = known, copy = %copy.display(), "file upgraded");
        }
        Ok(Self {
            path,
            db: Mutex::new(Some(db)),
            #[cfg(test)]
            full: crate::store::tests::Full::default(),
        })
    }

    pub(crate) fn read<T>(
        &self,
        table: Table,
        what: &str,
        parse: impl Fn(&str, &[u8]) -> Result<T, &'static str>,
    ) -> Result<Vec<T>, StoreError> {
        self.with(|db| {
            let read = db.begin_read().map_err(damaged)?;
            let table = read.open_table(table).map_err(damaged)?;
            let mut out = Vec::new();
            for entry in table.iter().map_err(damaged)? {
                let (id, record) = entry.map_err(damaged)?;
                let one = parse(id.value(), record.value())
                    .map_err(|e| StoreError::Damaged(format!("{what} {:?}: {e}", id.value())))?;
                out.push(one);
            }
            Ok(out)
        })
    }

    pub(crate) fn put(&self, table: Table, id: &str, record: &[u8]) -> Result<(), StoreError> {
        self.write(|tx| {
            let mut table = tx.open_table(table).map_err(failed)?;
            table.insert(id, record).map_err(failed)?;
            Ok(())
        })
    }

    pub(crate) fn take(&self, table: Table, id: &str) -> Result<(), StoreError> {
        self.write(|tx| {
            let mut table = tx.open_table(table).map_err(failed)?;
            table.remove(id).map_err(failed)?;
            Ok(())
        })
    }

    pub(crate) fn put_again<'a>(
        &self,
        table: Table,
        entries: impl Iterator<Item = (&'a str, Result<Vec<u8>, serde_json::Error>)>,
    ) -> Result<(), StoreError> {
        self.write(|tx| {
            let mut table = tx.open_table(table).map_err(failed)?;
            for (id, record) in entries {
                if table.get(id).map_err(failed)?.is_some() {
                    table
                        .insert(id, record.map_err(failed)?.as_slice())
                        .map_err(failed)?;
                }
            }
            Ok(())
        })
    }

    /// One change, whole or not at all. It is on disk when this returns.
    pub(crate) fn write(
        &self,
        change: impl FnOnce(&WriteTransaction) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        self.with(|db| {
            let tx = db.begin_write().map_err(failed)?;
            change(&tx)?;
            tx.commit().map_err(failed)
        })
    }

    /// Runs `f` with the file open. After an error it is opened again for the next call.
    pub(crate) fn with<T>(
        &self,
        f: impl FnOnce(&Database) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut slot = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let db = match slot.take() {
            Some(db) => db,
            None => self.reopen()?,
        };
        // Left out of the slot if `f` panics, too.
        let result = guarded(|| f(&db));
        if result.is_ok() {
            *slot = Some(db);
        }
        result
    }

    #[cfg(not(test))]
    fn reopen(&self) -> Result<Database, StoreError> {
        open_file(&self.path)
    }

    #[cfg(test)]
    fn reopen(&self) -> Result<Database, StoreError> {
        self.full.open(&self.path)
    }
}

pub(crate) fn version_after(upgrades: &[Upgrade]) -> u32 {
    u32::try_from(upgrades.len()).map_or(u32::MAX, |n| n.saturating_add(1))
}

pub(crate) fn damaged(e: impl std::fmt::Display) -> StoreError {
    StoreError::Damaged(e.to_string())
}

pub(crate) fn failed(e: impl std::fmt::Display) -> StoreError {
    StoreError::Write(e.to_string())
}

pub(crate) fn io(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    |error| StoreError::Io {
        path: path.to_owned(),
        error,
    }
}

/// The library may panic on a file that something else damaged; the server must stay on air.
fn guarded<T>(f: impl FnOnce() -> Result<T, StoreError>) -> Result<T, StoreError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| Err(StoreError::Damaged("its contents make no sense".into())))
}

pub(crate) fn builder() -> Builder {
    let mut b = Builder::new();
    // Reads the whole file, which is small; without it damage could go unnoticed.
    b.set_cache_size(CACHE).set_check_integrity_on_open(true);
    b
}

fn open_file(path: &Path) -> Result<Database, StoreError> {
    let meta = std::fs::symlink_metadata(path).map_err(io(path))?;
    if !meta.is_file() {
        return Err(StoreError::NotAFile(path.to_owned()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o007 != 0 {
        return Err(StoreError::Mode {
            path: path.to_owned(),
            mode,
        });
    }
    // The library would make a new database of it.
    if meta.len() == 0 {
        return Err(StoreError::Damaged("it is empty".into()));
    }
    guarded(|| {
        builder().open(path).map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => StoreError::InUse,
            redb::DatabaseError::Storage(redb::StorageError::Io(error))
                if !matches!(
                    error.kind(),
                    ErrorKind::InvalidData | ErrorKind::UnexpectedEof
                ) =>
            {
                StoreError::Io {
                    path: path.to_owned(),
                    error,
                }
            }
            e => damaged(e),
        })
    })
}

fn schema(db: &Database) -> Result<u32, StoreError> {
    guarded(|| {
        let read = db.begin_read().map_err(damaged)?;
        let table = read.open_table(META).map_err(damaged)?;
        let value = table.get(SCHEMA).map_err(damaged)?;
        value
            .and_then(|v| std::str::from_utf8(v.value()).ok()?.parse().ok())
            .filter(|v| *v > 0)
            .ok_or_else(|| StoreError::Damaged("it has no schema version".into()))
    })
}

fn set_schema(tx: &WriteTransaction, version: u32) -> Result<(), StoreError> {
    let mut table = tx.open_table(META).map_err(failed)?;
    table
        .insert(SCHEMA, version.to_string().as_bytes())
        .map_err(failed)?;
    Ok(())
}

/// Makes a new file under another name first, so that a crash can't leave half of one.
fn create(dir: &Path, path: &Path, kind: &Kind<'_>) -> Result<(), StoreError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io(dir))?;
    let new = dir.join(format!("{}.new", kind.file));
    new_file(&new)?;
    let db = guarded(|| builder().create(&new).map_err(failed))?;
    let tx = db.begin_write().map_err(failed)?;
    set_schema(&tx, 1)?;
    (kind.first)(&tx)?;
    tx.commit().map_err(failed)?;
    upgrade(&db, 1, kind.upgrades)?;
    drop(db);
    put_in_place(dir, &new, path)?;
    tracing::info!(file = %path.display(), "file created");
    Ok(())
}

fn upgrade(db: &Database, from: u32, upgrades: &[Upgrade]) -> Result<(), StoreError> {
    guarded(|| {
        let tx = db.begin_write().map_err(failed)?;
        for step in upgrades.iter().skip(from.saturating_sub(1) as usize) {
            step(&tx)?;
        }
        set_schema(&tx, version_after(upgrades))?;
        tx.commit().map_err(failed)
    })
}

/// An empty file for the server's user only, in place of a left-over one.
fn new_file(path: &Path) -> Result<File, StoreError> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(io(path)(e)),
        _ => {}
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io(path))
}

fn copy_file(from: &Path, to: &Path) -> Result<(), StoreError> {
    let new = to.with_extension("new");
    let mut out = new_file(&new)?;
    let mut source = File::open(from).map_err(io(from))?;
    std::io::copy(&mut source, &mut out).map_err(io(&new))?;
    out.sync_all().map_err(io(&new))?;
    put_in_place(from.parent().unwrap_or(Path::new(".")), &new, to)
}

fn put_in_place(dir: &Path, new: &Path, path: &Path) -> Result<(), StoreError> {
    std::fs::rename(new, path).map_err(io(path))?;
    // The rename itself has to reach the disk.
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}
