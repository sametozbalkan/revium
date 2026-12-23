//! Local, versioned SQLite projects. All writes are serialized transactions.
mod cache;
mod chunks;
mod journal;
mod manifest;
pub use cache::{
    CACHE_SCHEMA_MIN, CacheKey, CacheOutcome, MAX_CACHE_ENTRIES, MAX_CACHE_ENTRY,
    MAX_CACHE_TOTAL_BYTES, hash_hex,
};
pub use chunks::{CHUNK_SIZE, DbArtifactSource, stream_digest};
pub use journal::{Action, ExchangeReport, Journal, MAX_EXCHANGE, TypeHistory, WordType};
#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod tests;
use anyhow::{Context, Result, ensure};
pub use manifest::{Load, MAX_ARTIFACT, Manifest};
use revium_core::{ByteSource, SliceSource, Va};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, limits::Limit, params};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const APPLICATION_ID: i64 = 0x52564d31;
pub const SCHEMA: i64 = 5;
fn version(db: &Connection) -> Result<i64> {
    Ok(db.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

pub struct Project(Connection, PathBuf);
pub struct Snapshot {
    pub id: String,
    pub manifest: Manifest,
    pub bytes: Vec<u8>,
}
pub struct SnapshotMeta {
    pub id: String,
    pub manifest: Manifest,
}
pub struct Note {
    pub revision: i64,
    pub va: Va,
    pub text: String,
}

fn connect(path: &Path) -> Result<Connection> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular project file"
    );
    // No CREATE, URI parsing, or implicit migration on existing paths.
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_millis(1500))?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, (MAX_ARTIFACT + 4096) as i32)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=EXTRA;",
    )?;
    Ok(db)
}

/// Stage `bytes` into a sibling temporary file, fsync it, and publish via
/// `persist_noclobber` followed by a Unix parent-directory fsync.
pub fn write_atomic_noclobber(destination: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    ensure!(!destination.try_exists()?, "destination already exists");
    let dir = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::Builder::new()
        .prefix(".revium-stage-")
        .tempfile_in(dir)?;
    temp.as_file_mut().write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.into_temp_path()
        .persist_noclobber(destination)
        .map_err(|e| e.error)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Construct a new file beside its final destination, then publish without replacing anything.
fn publish(path: &Path, fill: impl FnOnce(&mut Connection) -> Result<()>) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::Builder::new()
        .prefix(".revium-stage-")
        .tempfile_in(dir)?
        .into_temp_path();
    {
        let mut db = connect(&temp)?;
        fill(&mut db)?;
    }
    Project::open(&temp)?.verify()?;
    temp.persist_noclobber(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn current(db: &Connection) -> Result<String> {
    Ok(db.query_row(
        "SELECT snapshot FROM event WHERE note IS NULL ORDER BY revision DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?)
}

fn snapshot_meta(db: &Connection, id: String) -> Result<SnapshotMeta> {
    let (artifact, encoded): (String, Vec<u8>) = db
        .query_row(
            "SELECT artifact, manifest FROM snapshot WHERE id = ?",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .context("snapshot is missing")?;
    let manifest = Manifest::decode_meta(&encoded)?;
    ensure!(
        manifest.artifact == artifact && manifest.id()? == id,
        "snapshot identity mismatch"
    );
    Ok(SnapshotMeta { id, manifest })
}

fn snapshot(db: &Connection, id: String) -> Result<Snapshot> {
    let (artifact, encoded, bytes): (String, Vec<u8>, Option<Vec<u8>>) = db
        .query_row(
            "SELECT s.artifact, s.manifest, a.bytes
         FROM snapshot s JOIN artifact a ON s.artifact = a.digest WHERE s.id = ?",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .context("snapshot or its artifact is missing")?;
    let bytes = bytes.context("large chunked artifact requires load_meta + open_source")?;
    let manifest = Manifest::decode(&encoded, &bytes)?;
    ensure!(
        manifest.artifact == artifact && manifest.id()? == id,
        "snapshot identity mismatch"
    );
    Ok(Snapshot {
        id,
        manifest,
        bytes,
    })
}

#[cfg(test)]
fn stage(
    tx: &rusqlite::Transaction<'_>,
    bytes: &[u8],
    manifest: &Manifest,
    id: &str,
) -> Result<()> {
    chunks::stage_source(tx, &SliceSource(bytes), manifest, id)
}

impl Project {
    pub fn open(path: &Path) -> Result<Self> {
        let db = connect(path)?;
        // The first page read also permits SQLite to recover a hot rollback journal.
        let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        ensure!(app == APPLICATION_ID, "not a Revium project");
        let version = version(&db)?;
        ensure!(
            (1..=SCHEMA).contains(&version),
            "unsupported project schema {version}. Expected 1 through {SCHEMA}"
        );
        let journal: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        ensure!(journal == "delete", "unsupported journal mode");
        Ok(Self(db, path.to_path_buf()))
    }

    pub fn schema_version(&self) -> Result<i64> {
        version(&self.0)
    }

    pub fn import(path: &Path, bytes: &[u8], manifest: &Manifest) -> Result<String> {
        manifest.validate(bytes)?;
        Self::import_source(path, &SliceSource(bytes), manifest)
    }

    pub fn import_source(
        path: &Path,
        source: &dyn ByteSource,
        manifest: &Manifest,
    ) -> Result<String> {
        manifest.validate_source(source)?;
        let id = manifest.id()?;
        if path.try_exists()? {
            let mut db = Self::open(path)?;
            let tx =
                db.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure!(
                version(&tx)? >= 2 || !manifest.is_pe(),
                "PE imports need a v2 or newer project. Use upgrade to create a copy"
            );
            // Never silently move on from a damaged visible revision.
            let head_meta = snapshot_meta(&tx, current(&tx)?)?;
            chunks::verify_artifact_in_tx(
                &tx,
                &head_meta.manifest.artifact,
                head_meta.manifest.size(),
            )?;
            chunks::stage_source(&tx, source, manifest, &id)?;
            tx.commit()?;
        } else {
            publish(path, |db| {
                let tx = db.transaction()?;
                tx.execute_batch(include_str!("schema.sql"))?;
                tx.execute_batch(include_str!("journal.sql"))?;
                tx.execute_batch(include_str!("cache.sql"))?;
                chunks::stage_source(&tx, source, manifest, &id)?;
                tx.commit()?;
                Ok(())
            })?;
        }
        Ok(id)
    }

    pub fn load(&self, selected: Option<&str>) -> Result<Snapshot> {
        let id = match selected {
            Some(id) => id.to_owned(),
            None => current(&self.0)?,
        };
        snapshot(&self.0, id)
    }

    pub fn load_meta(&self, selected: Option<&str>) -> Result<SnapshotMeta> {
        let id = match selected {
            Some(id) => id.to_owned(),
            None => current(&self.0)?,
        };
        snapshot_meta(&self.0, id)
    }

    pub fn open_source(&self, meta: &SnapshotMeta) -> Result<DbArtifactSource> {
        DbArtifactSource::open(&self.1, meta)
    }

    pub fn note(&mut self, id: &str, va: Va, text: &str) -> Result<i64> {
        ensure!(
            text.len() <= 4096 && !text.trim().is_empty() && !text.chars().any(char::is_control),
            "note must be a single nonempty line of at most 4096 bytes"
        );
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = current(&tx)?;
        ensure!(head == id, "stale snapshot. Reopen before annotating");
        ensure!(
            snapshot_meta(&tx, head)?.manifest.accepts(va),
            "address is ambiguous or unmapped"
        );
        tx.execute(
            "INSERT INTO event(snapshot,va,note) VALUES (?,?,?)",
            params![id, va.0.to_be_bytes(), text],
        )?;
        let revision = tx.last_insert_rowid();
        tx.commit()?;
        Ok(revision)
    }

    pub fn notes(&self, view: &Snapshot, accept: impl FnMut(Note) -> Result<()>) -> Result<()> {
        let meta = SnapshotMeta {
            id: view.id.clone(),
            manifest: Manifest::decode_meta(&serde_json::to_vec(&view.manifest)?)?,
        };
        self.notes_meta(&meta, accept)
    }

    pub fn notes_meta(
        &self,
        view: &SnapshotMeta,
        mut accept: impl FnMut(Note) -> Result<()>,
    ) -> Result<()> {
        let mut stmt = self.0.prepare(
            "SELECT revision, va, note FROM event
             WHERE snapshot = ? AND note IS NOT NULL ORDER BY revision",
        )?;
        let mut rows = stmt.query([&view.id])?;
        while let Some(row) = rows.next()? {
            let va = Va(u64::from_be_bytes(row.get(1)?));
            let text: String = row.get(2)?;
            ensure!(
                view.manifest.accepts(va)
                    && text.len() <= 4096
                    && !text.trim().is_empty()
                    && !text.chars().any(char::is_control),
                "invalid persisted note"
            );
            accept(Note {
                revision: row.get(0)?,
                va,
                text,
            })?;
        }
        Ok(())
    }

    pub fn history(&self, mut accept: impl FnMut(i64, String) -> Result<()>) -> Result<()> {
        let mut stmt = self
            .0
            .prepare("SELECT revision,snapshot FROM event WHERE note IS NULL ORDER BY revision")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(1)?;
            ensure!(
                id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid snapshot id"
            );
            accept(row.get(0)?, id)?;
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<usize> {
        let tx = self.0.unchecked_transaction()?;
        let integrity: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(integrity == "ok", "project integrity check failed");
        ensure!(
            !tx.prepare("PRAGMA foreign_key_check")?.exists([])?,
            "broken reference"
        );
        current(&tx)?;
        let mut count = 0;
        {
            let mut stmt = tx.prepare("SELECT id FROM snapshot")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let meta = snapshot_meta(&tx, row.get(0)?)?;
                chunks::verify_artifact_in_tx(&tx, &meta.manifest.artifact, meta.manifest.size())?;
                self.notes_meta(&meta, |_| Ok(()))?;
                self.journal_meta(&meta)?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn backup(&self, path: &Path) -> Result<()> {
        self.copy_to(path, false)
    }

    pub fn upgrade(&self, path: &Path) -> Result<()> {
        ensure!(
            version(&self.0)? < SCHEMA,
            "upgrade requires a v1, v2, v3, or v4 project"
        );
        self.verify()?;
        self.copy_to(path, true)
    }

    fn copy_to(&self, path: &Path, upgrade: bool) -> Result<()> {
        ensure!(!path.try_exists()?, "backup destination already exists");
        publish(path, |dest| {
            let backup = rusqlite::backup::Backup::new(&self.0, dest)?;
            // A busy source must not leave a local backup waiting indefinitely.
            let start = std::time::Instant::now();
            loop {
                use rusqlite::backup::StepResult;
                match backup.step(128)? {
                    StepResult::Done => break,
                    StepResult::More => {}
                    _ => std::thread::sleep(Duration::from_millis(5)),
                }
                ensure!(
                    start.elapsed() < Duration::from_secs(60),
                    "backup deadline exceeded"
                );
            }
            drop(backup);
            if upgrade {
                let current_ver = version(dest)?;
                // Allow recreating `artifact` with nullable `bytes` for v5 chunked storage.
                dest.execute_batch("PRAGMA foreign_keys=OFF;")?;
                let tx = dest.transaction()?;
                if current_ver == 1 {
                    tx.execute_batch(include_str!("journal.sql"))?;
                }
                if current_ver < SCHEMA {
                    tx.execute_batch(
                        "DROP TABLE IF EXISTS analysis_cache;
                         DROP TABLE IF EXISTS artifact_chunk;
                         DROP TABLE IF EXISTS large_artifact;
                         CREATE TABLE artifact_v5 (
                           digest TEXT PRIMARY KEY CHECK (length(digest) = 64),
                           bytes BLOB CHECK (bytes IS NULL OR length(bytes) BETWEEN 1 AND 67108864)
                         ) STRICT;
                         INSERT INTO artifact_v5(digest, bytes) SELECT digest, bytes FROM artifact;
                         DROP TABLE artifact;
                         ALTER TABLE artifact_v5 RENAME TO artifact;",
                    )?;
                    tx.execute_batch(include_str!("cache.sql"))?;
                }
                tx.pragma_update(None, "user_version", SCHEMA)?;
                tx.commit()?;
                dest.execute_batch("PRAGMA foreign_keys=ON;")?;
            }
            Ok(())
        })
    }
}
