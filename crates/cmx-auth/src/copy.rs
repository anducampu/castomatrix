//! A copy of the state file while the server uses it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use redb::{BackendError, Database, ReadableDatabase, ReadableTable, StorageBackend};
use redb::{TableDefinition, TableHandle};

use crate::store::{StoreError, builder, damaged, failed};

/// A file in memory.
#[derive(Debug, Clone, Default)]
struct Memory(Arc<Mutex<Vec<u8>>>);

impl Memory {
    fn lock(&self) -> MutexGuard<'_, Vec<u8>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `offset..offset + len` as positions in memory.
fn range(offset: u64, len: usize) -> Result<std::ops::Range<usize>, BackendError> {
    let start = usize::try_from(offset).ok();
    let range = start.and_then(|s| Some(s..s.checked_add(len)?));
    range.ok_or_else(|| BackendError::Io(std::io::ErrorKind::InvalidInput.into()))
}

impl StorageBackend for Memory {
    fn len(&self) -> Result<u64, BackendError> {
        Ok(self.lock().len() as u64)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        let range = range(offset, out.len())?;
        let data = self.lock();
        let from = data.get(range);
        out.copy_from_slice(
            from.ok_or_else(|| BackendError::Io(std::io::ErrorKind::UnexpectedEof.into()))?,
        );
        Ok(())
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        let len = range(len, 0)?.start;
        self.lock().resize(len, 0);
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        Ok(())
    }

    fn write(&self, offset: u64, new: &[u8]) -> Result<(), BackendError> {
        let range = range(offset, new.len())?;
        let mut data = self.lock();
        let to = data.get_mut(range);
        to.ok_or_else(|| BackendError::Io(std::io::ErrorKind::UnexpectedEof.into()))?
            .copy_from_slice(new);
        Ok(())
    }
}

/// Everything in `db` as of one moment, as a whole new file. Every table there is, so that one
/// that is added later can't be forgotten here.
pub(crate) fn copy(db: &Database) -> Result<Vec<u8>, StoreError> {
    let read = db.begin_read().map_err(damaged)?;
    let memory = Memory::default();
    let new = builder()
        .create_with_backend(memory.clone())
        .map_err(failed)?;
    let tx = new.begin_write().map_err(failed)?;
    for table in read.list_tables().map_err(damaged)? {
        let table: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(table.name());
        let from = read.open_table(table).map_err(damaged)?;
        let mut to = tx.open_table(table).map_err(failed)?;
        for entry in from.iter().map_err(damaged)? {
            let (key, value) = entry.map_err(damaged)?;
            to.insert(key.value(), value.value()).map_err(failed)?;
        }
    }
    tx.commit().map_err(failed)?;
    // Closed, so that it is a whole file.
    drop(new);
    let data = std::mem::take(&mut *memory.lock());
    Ok(data)
}
