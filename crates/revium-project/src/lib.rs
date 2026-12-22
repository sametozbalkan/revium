//! Local, versioned SQLite projects. All writes are serialized transactions.
mod journal;
mod manifest;
pub use journal::{Action, ExchangeReport, Journal, MAX_EXCHANGE, TypeHistory, WordType};
#[cfg(test)]
mod tests;
use anyhow::{Context, Result, ensure};
pub use manifest::{Load, MAX_ARTIFACT, Manifest};
use revium_core::Va;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, limits::Limit, params};
use std::{path::Path, time::Duration};

const APPLICATION_ID: i64 = 0x52564d31;
const SCHEMA: i64 = 4;
fn version(db: &Connection) -> Result<i64> {
    Ok(db.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

pub struct Project(Connection);
pub struct Snapshot {
    pub id: String,
    pub manifest: Manifest,
    pub bytes: Vec<u8>,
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

fn snapshot(db: &Connection, id: String) -> Result<Snapshot> {
    let (artifact, encoded, bytes): (String, Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT s.artifact, s.manifest, a.bytes
         FROM snapshot s JOIN artifact a ON s.artifact = a.digest WHERE s.id = ?",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .context("snapshot or its artifact is missing")?;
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

// Deliberately no update or replace of existing data. A digest collision or
// corrupted blob must abort before publishing a new revision.
fn stage(tx: &Transaction<'_>, bytes: &[u8], manifest: &Manifest, id: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO artifact VALUES (?,?) ON CONFLICT(digest) DO NOTHING",
        params![manifest.artifact, bytes],
    )?;
    tx.execute(
        "INSERT INTO snapshot VALUES (?,?,?) ON CONFLICT(id) DO NOTHING",
        params![id, manifest.artifact, serde_json::to_vec(manifest)?],
    )?;
    snapshot(tx, id.to_owned())?;
    tx.execute("INSERT INTO event(snapshot) VALUES (?)", [id])?;
    Ok(())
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
        Ok(Self(db))
    }

    pub fn import(path: &Path, bytes: &[u8], manifest: &Manifest) -> Result<String> {
        manifest.validate(bytes)?;
        let id = manifest.id()?;
        if path.try_exists()? {
            let mut db = Self::open(path)?;
            let tx =
                db.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
            ensure!(
                version(&tx)? >= 2 || !bytes.starts_with(b"MZ"),
                "PE imports need a v2 or newer project. Use upgrade to create a copy"
            );
            // Never silently move on from a damaged visible revision.
            snapshot(&tx, current(&tx)?)?;
            stage(&tx, bytes, manifest, &id)?;
            tx.commit()?;
        } else {
            publish(path, |db| {
                let tx = db.transaction()?;
                tx.execute_batch(include_str!("schema.sql"))?;
                tx.execute_batch(include_str!("journal.sql"))?;
                stage(&tx, bytes, manifest, &id)?;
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
            snapshot(&tx, head)?.manifest.accepts(va),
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

    pub fn notes(&self, view: &Snapshot, mut accept: impl FnMut(Note) -> Result<()>) -> Result<()> {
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
                let view = snapshot(&tx, row.get(0)?)?;
                self.notes(&view, |_| Ok(()))?;
                self.journal(&view)?;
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
            "upgrade requires a v1, v2, or v3 project"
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
                let tx = dest.transaction()?;
                if version(&tx)? == 1 {
                    tx.execute_batch(include_str!("journal.sql"))?;
                }
                tx.pragma_update(None, "user_version", SCHEMA)?;
                tx.commit()?;
            }
            Ok(())
        })
    }
}
