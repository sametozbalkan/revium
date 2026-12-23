//! Persistent validated analysis cache in SQLite schema v5 (`analysis_cache`).
//!
//! Every cache mutation runs inside a `SAVEPOINT` so an interrupted or failed
//! cache write never affects committed snapshots, notes, or analyst edits.

use super::{Project, version};
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};

pub const CACHE_SCHEMA_MIN: i64 = 5;
pub const MAX_CACHE_ENTRY: usize = 12 * 1024 * 1024;
pub const MAX_CACHE_TOTAL_BYTES: i64 = 64 * 1024 * 1024;
pub const MAX_CACHE_ENTRIES: i64 = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey {
    pub input_sha256: String,
    pub debug_sha256: String,
    pub recipe_hash: String,
    pub analysis_version: u32,
    pub schema_version: i64,
    pub query_kind: String,
    pub scope: String,
    pub flags_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheOutcome {
    Hit(Vec<u8>),
    Miss,
    Corrupt(String),
    Unavailable,
}

pub fn hash_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn validate_key(key: &CacheKey) -> Result<()> {
    ensure!(
        key.input_sha256.len() == 64 && key.input_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid cache input_sha256"
    );
    ensure!(
        key.debug_sha256.is_empty()
            || (key.debug_sha256.len() == 64
                && key.debug_sha256.bytes().all(|b| b.is_ascii_hexdigit())),
        "invalid cache debug_sha256"
    );
    ensure!(
        key.recipe_hash.len() == 64 && key.recipe_hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid cache recipe_hash"
    );
    ensure!(key.analysis_version >= 1, "invalid analysis_version");
    ensure!(key.schema_version >= 1, "invalid schema_version");
    ensure!(
        (1..=64).contains(&key.query_kind.len()),
        "invalid cache query_kind"
    );
    ensure!((1..=128).contains(&key.scope.len()), "invalid cache scope");
    ensure!(
        key.flags_hash.len() == 64 && key.flags_hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid cache flags_hash"
    );
    Ok(())
}

impl Project {
    pub fn cache_get(&mut self, key: &CacheKey) -> Result<CacheOutcome> {
        if version(&self.0)? < CACHE_SCHEMA_MIN {
            return Ok(CacheOutcome::Unavailable);
        }
        validate_key(key)?;
        let row: Option<(Vec<u8>, String, i64)> = self
            .0
            .query_row(
                "SELECT payload, payload_sha256, last_used FROM analysis_cache
                 WHERE input_sha256 = ?1 AND debug_sha256 = ?2 AND recipe_hash = ?3
                   AND analysis_version = ?4 AND schema_version = ?5
                   AND query_kind = ?6 AND scope = ?7 AND flags_hash = ?8",
                params![
                    &key.input_sha256,
                    &key.debug_sha256,
                    &key.recipe_hash,
                    i64::from(key.analysis_version),
                    key.schema_version,
                    &key.query_kind,
                    &key.scope,
                    &key.flags_hash,
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((payload, expected_sha, row_tick)) = row else {
            return Ok(CacheOutcome::Miss);
        };

        if payload.is_empty() || payload.len() > MAX_CACHE_ENTRY {
            let _ = self.cache_evict(key);
            return Ok(CacheOutcome::Corrupt("payload length out of bounds".into()));
        }
        let actual_sha = hash_hex(&payload);
        if actual_sha != expected_sha {
            let _ = self.cache_evict(key);
            return Ok(CacheOutcome::Corrupt("payload digest mismatch".into()));
        }

        // Only write an LRU tick when another entry is newer (avoids fsync on repeated warm hits).
        let max_tick: i64 = self.0.query_row(
            "SELECT COALESCE(MAX(last_used), 0) FROM analysis_cache",
            [],
            |r| r.get(0),
        )?;
        if row_tick < max_tick {
            let sp = self.0.savepoint()?;
            let next_tick = max_tick.saturating_add(1);
            sp.execute(
                "UPDATE analysis_cache SET last_used = ?9
                 WHERE input_sha256 = ?1 AND debug_sha256 = ?2 AND recipe_hash = ?3
                   AND analysis_version = ?4 AND schema_version = ?5
                   AND query_kind = ?6 AND scope = ?7 AND flags_hash = ?8",
                params![
                    &key.input_sha256,
                    &key.debug_sha256,
                    &key.recipe_hash,
                    i64::from(key.analysis_version),
                    key.schema_version,
                    &key.query_kind,
                    &key.scope,
                    &key.flags_hash,
                    next_tick,
                ],
            )?;
            sp.commit()?;
        }

        Ok(CacheOutcome::Hit(payload))
    }

    pub fn cache_evict(&mut self, key: &CacheKey) -> Result<()> {
        if version(&self.0)? < CACHE_SCHEMA_MIN {
            return Ok(());
        }
        validate_key(key)?;
        let sp = self.0.savepoint()?;
        sp.execute(
            "DELETE FROM analysis_cache
             WHERE input_sha256 = ?1 AND debug_sha256 = ?2 AND recipe_hash = ?3
               AND analysis_version = ?4 AND schema_version = ?5
               AND query_kind = ?6 AND scope = ?7 AND flags_hash = ?8",
            params![
                &key.input_sha256,
                &key.debug_sha256,
                &key.recipe_hash,
                i64::from(key.analysis_version),
                key.schema_version,
                &key.query_kind,
                &key.scope,
                &key.flags_hash,
            ],
        )?;
        sp.commit()?;
        Ok(())
    }

    pub fn cache_put(&mut self, key: &CacheKey, payload: &[u8]) -> Result<()> {
        if version(&self.0)? < CACHE_SCHEMA_MIN
            || payload.is_empty()
            || payload.len() > MAX_CACHE_ENTRY
        {
            return Ok(());
        }
        validate_key(key)?;
        let payload_sha = hash_hex(payload);

        let sp = self.0.savepoint()?;
        let next_tick: i64 = sp.query_row(
            "SELECT COALESCE(MAX(last_used), 0) + 1 FROM analysis_cache",
            [],
            |r| r.get(0),
        )?;
        sp.execute(
            "INSERT OR REPLACE INTO analysis_cache (
               input_sha256, debug_sha256, recipe_hash, analysis_version,
               schema_version, query_kind, scope, flags_hash,
               payload, payload_sha256, last_used
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &key.input_sha256,
                &key.debug_sha256,
                &key.recipe_hash,
                i64::from(key.analysis_version),
                key.schema_version,
                &key.query_kind,
                &key.scope,
                &key.flags_hash,
                payload,
                &payload_sha,
                next_tick,
            ],
        )?;

        // Enforce entry-count and total-byte LRU budgets deterministically.
        loop {
            let (count, total_bytes): (i64, i64) = sp.query_row(
                "SELECT COUNT(*), COALESCE(SUM(length(payload)), 0) FROM analysis_cache",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if count <= MAX_CACHE_ENTRIES && total_bytes <= MAX_CACHE_TOTAL_BYTES {
                break;
            }
            let deleted = sp.execute(
                "DELETE FROM analysis_cache WHERE rowid = (
                   SELECT rowid FROM analysis_cache ORDER BY last_used ASC, rowid ASC LIMIT 1
                 )",
                [],
            )?;
            if deleted == 0 {
                break;
            }
        }
        sp.commit()?;
        Ok(())
    }
}
