//! The state file: what the server must remember over a restart.
//!
//! One `redb` file. Tables hold text keys and bytes of our own making (JSON with a version), so a
//! change in how the library stores its types can't make them unreadable.
//!
//! A file that can't be used is reported and left as it is, never replaced by an empty one.

use std::path::Path;
use std::sync::Arc;

use redb::{TableDefinition, WriteTransaction};

pub use crate::db::StoreError;
use crate::db::{Db, Kind, Table, Upgrade, failed, rewrite};
use crate::listen_key::ListenKey;
use crate::revoked::Revocation;
use crate::token::{Token, record_1_to_2};

/// The file's name inside the state directory.
pub const FILE: &str = "state.redb";

const TOKENS: Table = TableDefinition::new("tokens");
const LISTEN_KEYS: Table = TableDefinition::new("listen_keys");
const REVOKED: Table = TableDefinition::new("revoked");
/// The first one leads from version 1 to 2. The current version is one more than there are.
const UPGRADES: &[Upgrade] = &[
    add_priorities,
    add_listen_keys,
    add_stream_limits,
    add_revocations,
];

/// Version 2: tokens have a priority.
fn add_priorities(tx: &WriteTransaction) -> Result<(), StoreError> {
    rewrite(tx, TOKENS, "token", record_1_to_2)
}

/// Version 3: there are listen keys.
fn add_listen_keys(tx: &WriteTransaction) -> Result<(), StoreError> {
    tx.open_table(LISTEN_KEYS).map_err(failed)?;
    Ok(())
}

/// Version 4: a listen key can have a limit of streams.
fn add_stream_limits(tx: &WriteTransaction) -> Result<(), StoreError> {
    rewrite(
        tx,
        LISTEN_KEYS,
        "listen key",
        crate::listen_key::record_1_to_2,
    )
}

/// Version 5: users and signed tokens that were revoked.
fn add_revocations(tx: &WriteTransaction) -> Result<(), StoreError> {
    tx.open_table(REVOKED).map_err(failed)?;
    Ok(())
}

/// The state file, open. Calls wait for the disk: never use one on a thread that streams.
#[derive(Debug)]
pub struct Store(Db);

impl Store {
    /// Opens `state.redb` in `dir`, or makes it if there is none. Upgrades an older one after
    /// copying it to `state.redb.v<version>`.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        Self::open_with(dir, UPGRADES)
    }

    fn open_with(dir: &Path, upgrades: &[Upgrade]) -> Result<Self, StoreError> {
        let kind = Kind {
            file: FILE,
            first: |tx| tx.open_table(TOKENS).map(drop).map_err(failed),
            upgrades,
        };
        Db::open(dir, &kind).map(Self)
    }

    /// All tokens. One that can't be read is an error: it may be missing a limit.
    pub fn tokens(&self) -> Result<Vec<Token>, StoreError> {
        self.0.read(TOKENS, "token", Token::from_record)
    }

    /// Adds a token. It is on disk when this returns.
    pub fn insert(&self, token: &Token) -> Result<(), StoreError> {
        let record = token.to_record().map_err(failed)?;
        self.0.put(TOKENS, &token.id, &record)
    }

    /// Removes a token. It is gone from the disk when this returns.
    pub fn remove(&self, id: &str) -> Result<(), StoreError> {
        self.0.take(TOKENS, id)
    }

    /// Writes these tokens again, except those removed meanwhile: they must not come back.
    pub fn refresh<'a>(&self, tokens: impl Iterator<Item = &'a Token>) -> Result<(), StoreError> {
        self.0
            .put_again(TOKENS, tokens.map(|t| (t.id.as_str(), t.to_record())))
    }

    /// All listen keys. One that can't be read is an error, as for tokens.
    pub(crate) fn listen_keys(&self) -> Result<Vec<ListenKey>, StoreError> {
        self.0
            .read(LISTEN_KEYS, "listen key", ListenKey::from_record)
    }

    /// Adds a listen key, or writes a changed one. It is on disk when this returns.
    pub(crate) fn put_listen_key(&self, key: &ListenKey) -> Result<(), StoreError> {
        let record = key.to_record().map_err(failed)?;
        self.0.put(LISTEN_KEYS, &key.id, &record)
    }

    /// Removes a listen key. It is gone from the disk when this returns.
    pub(crate) fn remove_listen_key(&self, id: &str) -> Result<(), StoreError> {
        self.0.take(LISTEN_KEYS, id)
    }

    /// Writes these listen keys again, except those removed meanwhile.
    pub(crate) fn refresh_listen_keys<'a>(
        &self,
        keys: impl Iterator<Item = &'a ListenKey>,
    ) -> Result<(), StoreError> {
        self.0
            .put_again(LISTEN_KEYS, keys.map(|k| (k.id.as_str(), k.to_record())))
    }

    /// The users and signed tokens that were revoked. One that can't be read is an error: somebody might
    /// get in again.
    pub(crate) fn revocations(&self) -> Result<Vec<Revocation>, StoreError> {
        self.0.read(REVOKED, "revocation", Revocation::from_record)
    }

    /// Adds these and removes the others, in one step. It is on disk when this returns.
    pub(crate) fn put_revocations(
        &self,
        new: &[Arc<Revocation>],
        gone: &[Arc<Revocation>],
    ) -> Result<(), StoreError> {
        self.0.write(|tx| {
            let mut table = tx.open_table(REVOKED).map_err(failed)?;
            for r in gone {
                table.remove(r.key().as_str()).map_err(failed)?;
            }
            for r in new {
                let record = r.to_record().map_err(failed)?;
                table
                    .insert(r.key().as_str(), record.as_slice())
                    .map_err(failed)?;
            }
            Ok(())
        })
    }

    /// The bytes of a state file with everything in this one now.
    pub fn copy(&self) -> Result<Vec<u8>, StoreError> {
        self.0.with(crate::copy::copy)
    }
}

#[cfg(test)]
pub(crate) mod tests;
