//! Chunked large-artifact storage and bounded random-access SQLite reader.

use super::{MAX_ARTIFACT, Manifest, SnapshotMeta, version};
use anyhow::{Context, Result, ensure};
use revium_core::{ByteSource, MAX_LARGE_FILE};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, limits::Limit, params};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    io::{self, ErrorKind},
    path::Path,
    sync::Mutex,
    time::Duration,
};

pub const CHUNK_SIZE: usize = 1024 * 1024;
const VERIFY_CHUNK: usize = 256 * 1024;
const LRU_CHUNKS: usize = 4;

/// Streaming SHA-256 over any [`ByteSource`] using a fixed 256 KiB buffer.
pub fn stream_digest(source: &dyn ByteSource) -> Result<String> {
    let total = source.len();
    ensure!(
        (1..=MAX_LARGE_FILE).contains(&total),
        "artifact length out of bounds"
    );
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; VERIFY_CHUNK];
    let mut off = 0u64;
    while off < total {
        let take = ((total - off) as usize).min(buf.len());
        source.read_exact_at(off, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        off += take as u64;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Stage an artifact into `artifact` (<= 64 MiB) or chunked `large_artifact` +
/// `artifact_chunk` (> 64 MiB up to 512 MiB) without loading large binaries into RAM.
pub(crate) fn stage_source(
    tx: &Transaction<'_>,
    source: &dyn ByteSource,
    manifest: &Manifest,
    id: &str,
) -> Result<()> {
    let total = source.len();
    ensure!(
        (1..=MAX_LARGE_FILE).contains(&total) && manifest.size() == total,
        "artifact length mismatch"
    );

    if total <= MAX_ARTIFACT as u64 {
        let bytes = match source.as_slice() {
            Some(s) => s.to_vec(),
            None => source.read_range(0, total as usize, MAX_ARTIFACT)?,
        };
        let actual = format!("{:x}", Sha256::digest(&bytes));
        ensure!(actual == manifest.artifact, "artifact digest mismatch");
        tx.execute(
            "INSERT INTO artifact(digest, bytes) VALUES (?1, ?2) ON CONFLICT(digest) DO NOTHING",
            params![manifest.artifact, bytes],
        )?;
    } else {
        ensure!(
            version(tx)? >= 5,
            "inputs over 64 MiB need a v5 project. Use upgrade to create a copy"
        );
        tx.execute(
            "INSERT INTO artifact(digest, bytes) VALUES (?1, NULL) ON CONFLICT(digest) DO NOTHING",
            params![manifest.artifact],
        )?;
        let already: Option<i64> = tx
            .query_row(
                "SELECT size FROM large_artifact WHERE digest = ?1",
                [&manifest.artifact],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing_size) = already {
            ensure!(
                existing_size == i64::try_from(total)?,
                "large artifact size mismatch"
            );
        } else {
            let chunk_count = total.div_ceil(CHUNK_SIZE as u64);
            tx.execute(
                "INSERT INTO large_artifact(digest, size, chunk_size, chunk_count)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    manifest.artifact,
                    i64::try_from(total)?,
                    CHUNK_SIZE as i64,
                    i64::try_from(chunk_count)?,
                ],
            )?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut off = 0u64;
            let mut idx = 0i64;
            while off < total {
                let take = ((total - off) as usize).min(CHUNK_SIZE);
                source.read_exact_at(off, &mut buf[..take])?;
                hasher.update(&buf[..take]);
                tx.execute(
                    "INSERT INTO artifact_chunk(digest, idx, data) VALUES (?1, ?2, ?3)",
                    params![manifest.artifact, idx, &buf[..take]],
                )?;
                off += take as u64;
                idx += 1;
            }
            let actual = format!("{:x}", hasher.finalize());
            ensure!(
                actual == manifest.artifact,
                "artifact changed during streaming import"
            );
        }
    }

    tx.execute(
        "INSERT INTO snapshot(id, artifact, manifest) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO NOTHING",
        params![id, manifest.artifact, serde_json::to_vec(manifest)?],
    )?;
    verify_artifact_in_tx(tx, &manifest.artifact, manifest.size())?;
    tx.execute("INSERT INTO event(snapshot) VALUES (?1)", [id])?;
    Ok(())
}

/// Verify stored artifact bytes (inline or chunked) against its SHA-256 digest
/// and declared byte length without loading large blobs into RAM.
pub(crate) fn verify_artifact_in_tx(
    tx: &Connection,
    digest: &str,
    expected_size: u64,
) -> Result<()> {
    let inline_len: Option<i64> = tx
        .query_row(
            "SELECT length(bytes) FROM artifact WHERE digest = ?1",
            [digest],
            |r| r.get(0),
        )
        .context("artifact row is missing")?;

    if let Some(len) = inline_len {
        ensure!(
            len >= 1 && len as u64 == expected_size,
            "artifact length mismatch"
        );
        let mut hasher = Sha256::new();
        let mut off = 0u64;
        while off < expected_size {
            let take = ((expected_size - off) as usize).min(VERIFY_CHUNK);
            let slice: Vec<u8> = tx.query_row(
                "SELECT substr(bytes, ?1, ?2) FROM artifact WHERE digest = ?3",
                params![i64::try_from(off + 1)?, take as i64, digest],
                |r| r.get(0),
            )?;
            ensure!(slice.len() == take, "truncated inline artifact read");
            hasher.update(&slice);
            off += take as u64;
        }
        ensure!(
            format!("{:x}", hasher.finalize()) == digest,
            "artifact digest mismatch"
        );
        return Ok(());
    }

    // Chunked v5 large artifact
    ensure!(
        version(tx)? >= 5,
        "missing inline artifact bytes in legacy project"
    );
    let (size, chunk_size, chunk_count): (i64, i64, i64) = tx
        .query_row(
            "SELECT size, chunk_size, chunk_count FROM large_artifact WHERE digest = ?1",
            [digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .context("missing large_artifact metadata")?;
    ensure!(
        size >= 1
            && size as u64 == expected_size
            && (4096..=CHUNK_SIZE as i64).contains(&chunk_size)
            && chunk_count >= 1
            && chunk_count == i64::try_from(expected_size.div_ceil(chunk_size as u64))?,
        "invalid large_artifact metadata"
    );

    let mut stmt =
        tx.prepare("SELECT idx, data FROM artifact_chunk WHERE digest = ?1 ORDER BY idx ASC")?;
    let mut rows = stmt.query([digest])?;
    let mut hasher = Sha256::new();
    let mut expected_idx = 0i64;
    let mut total_seen = 0u64;
    while let Some(row) = rows.next()? {
        let idx: i64 = row.get(0)?;
        ensure!(idx == expected_idx, "artifact chunk index gap");
        let data = row.get_ref(1)?.as_blob()?;
        ensure!(
            !data.is_empty()
                && data.len() as i64 <= chunk_size
                && (expected_idx == chunk_count - 1 || data.len() as i64 == chunk_size),
            "invalid artifact chunk size"
        );
        hasher.update(data);
        total_seen = total_seen
            .checked_add(data.len() as u64)
            .context("chunk length overflow")?;
        expected_idx += 1;
    }
    ensure!(
        expected_idx == chunk_count && total_seen == expected_size,
        "incomplete chunked artifact"
    );
    ensure!(
        format!("{:x}", hasher.finalize()) == digest,
        "chunked artifact digest mismatch"
    );
    Ok(())
}

struct DbReaderState {
    db: Connection,
    cache: VecDeque<(i64, Vec<u8>)>,
}

/// Thread-safe read-only [`ByteSource`] backed by a SQLite project's artifact
/// (inline `artifact.bytes` or chunked `artifact_chunk`), serving bounded ranges
/// without materializing large binaries in RAM.
pub struct DbArtifactSource {
    digest: String,
    total_len: u64,
    chunk_size: Option<u64>,
    state: Mutex<DbReaderState>,
}

impl DbArtifactSource {
    pub(crate) fn open(path: &Path, meta: &SnapshotMeta) -> Result<Self> {
        ensure!(
            path.symlink_metadata()?.is_file(),
            "expected a regular project file"
        );
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::from_millis(1500))?;
        db.set_limit(Limit::SQLITE_LIMIT_LENGTH, (MAX_ARTIFACT + 4096) as i32)?;
        db.execute_batch("PRAGMA trusted_schema=OFF;")?;
        let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        ensure!(app == super::APPLICATION_ID, "not a Revium project");
        let journal: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        ensure!(journal == "delete", "unsupported journal mode");

        let inline_len: Option<i64> = db
            .query_row(
                "SELECT length(bytes) FROM artifact WHERE digest = ?1",
                [&meta.manifest.artifact],
                |r| r.get(0),
            )
            .context("artifact row is missing")?;

        let chunk_size = if let Some(len) = inline_len {
            ensure!(
                len >= 1 && len as u64 == meta.manifest.size(),
                "artifact length mismatch"
            );
            None
        } else {
            let (size, csize, ccount): (i64, i64, i64) = db
                .query_row(
                    "SELECT size, chunk_size, chunk_count FROM large_artifact WHERE digest = ?1",
                    [&meta.manifest.artifact],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .context("large_artifact metadata missing")?;
            ensure!(
                size >= 1
                    && size as u64 == meta.manifest.size()
                    && (4096..=CHUNK_SIZE as i64).contains(&csize)
                    && ccount == i64::try_from(meta.manifest.size().div_ceil(csize as u64))?,
                "large_artifact metadata mismatch"
            );
            Some(csize as u64)
        };

        Ok(Self {
            digest: meta.manifest.artifact.clone(),
            total_len: meta.manifest.size(),
            chunk_size,
            state: Mutex::new(DbReaderState {
                db,
                cache: VecDeque::with_capacity(LRU_CHUNKS),
            }),
        })
    }

    pub fn is_chunked(&self) -> bool {
        self.chunk_size.is_some()
    }
}

impl ByteSource for DbArtifactSource {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.total_len || buf.is_empty() {
            return Ok(0);
        }
        let max_avail = ((self.total_len - offset) as usize).min(buf.len());
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("artifact reader mutex poisoned"))?;

        if let Some(csize) = self.chunk_size {
            let idx = (offset / csize) as i64;
            let rel = (offset % csize) as usize;
            let chunk = if let Some(pos) = guard.cache.iter().position(|(k, _)| *k == idx) {
                let entry = guard.cache.remove(pos).unwrap();
                guard.cache.push_front(entry);
                &guard.cache[0].1
            } else {
                let data: Vec<u8> = guard
                    .db
                    .query_row(
                        "SELECT data FROM artifact_chunk WHERE digest = ?1 AND idx = ?2",
                        params![&self.digest, idx],
                        |r| r.get(0),
                    )
                    .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
                if guard.cache.len() >= LRU_CHUNKS {
                    guard.cache.pop_back();
                }
                guard.cache.push_front((idx, data));
                &guard.cache[0].1
            };
            if rel >= chunk.len() {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated artifact chunk",
                ));
            }
            let take = max_avail.min(chunk.len() - rel);
            buf[..take].copy_from_slice(&chunk[rel..rel + take]);
            Ok(take)
        } else {
            let take = max_avail.min(CHUNK_SIZE);
            let slice: Vec<u8> = guard
                .db
                .query_row(
                    "SELECT substr(bytes, ?1, ?2) FROM artifact WHERE digest = ?3",
                    params![(offset + 1) as i64, take as i64, &self.digest],
                    |r| r.get(0),
                )
                .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            if slice.is_empty() {
                return Ok(0);
            }
            let n = slice.len().min(take);
            buf[..n].copy_from_slice(&slice[..n]);
            Ok(n)
        }
    }

    fn precomputed_sha256(&self) -> io::Result<Option<String>> {
        Ok(Some(self.digest.clone()))
    }
}
