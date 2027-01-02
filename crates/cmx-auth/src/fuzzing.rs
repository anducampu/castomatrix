//! Ways in for the fuzz targets (`fuzz/`) to what is private to this crate. Compiled only for fuzzing
//! (`--cfg fuzzing`, which cargo-fuzz sets), so they are not part of any other build.

use crate::revoked::Revocation;
use crate::stats::{self, Hour, Song};
use crate::{ListenKey, ListenKeyChange, ListenKeyError, StoreError, Token, listen_key, token};

type Read<T> = Result<T, &'static str>;
type Written = Result<Vec<u8>, serde_json::Error>;

pub fn token(id: &str, record: &[u8]) -> Read<Token> {
    Token::from_record(id, record)
}

pub fn token_record(t: &Token) -> Written {
    t.to_record()
}

/// The upgrade of an entry from before tokens had a priority.
pub fn token_1_to_2(record: &[u8]) -> Read<Vec<u8>> {
    token::record_1_to_2(record)
}

pub fn listen_key(id: &str, record: &[u8]) -> Read<ListenKey> {
    ListenKey::from_record(id, record)
}

pub fn listen_key_record(k: &ListenKey) -> Written {
    k.to_record()
}

/// The upgrade of an entry from before keys had a limit of streams.
pub fn listen_key_1_to_2(record: &[u8]) -> Read<Vec<u8>> {
    listen_key::record_1_to_2(record)
}

pub fn listen_key_changed(
    k: &ListenKey,
    change: ListenKeyChange,
    now: u64,
) -> Result<ListenKey, ListenKeyError> {
    k.changed(change, now)
}

pub fn revocation(key: &str, record: &[u8]) -> Read<Revocation> {
    Revocation::from_record(key, record)
}

/// Its name in the file, and the record.
pub fn revocation_record(r: &Revocation) -> (String, Written) {
    (r.key(), r.to_record())
}

pub fn hour(key: &str, record: &[u8]) -> Result<Hour, StoreError> {
    stats::parse(key, record)
}

pub fn hour_record(h: &Hour) -> (String, Written) {
    (stats::key(h.start, &h.mount), stats::record(h.totals))
}

pub fn song(key: &str, record: &[u8]) -> Result<Song, StoreError> {
    stats::parse_song(key, record)
}

pub fn song_record(s: &Song) -> (String, Written) {
    (stats::song_key(s.start, &s.mount), stats::song_record(s))
}
