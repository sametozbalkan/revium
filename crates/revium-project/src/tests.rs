use super::*;
use std::{fs, process::Command, thread, time::Instant};

fn example(data: &[u8]) -> Manifest {
    Manifest::new(
        data,
        None,
        vec![Load {
            offset: 0,
            va: 0x4000,
            stored: data.len() as u64,
            mapped: data.len() as u64,
            executable: false,
        }],
    )
}

fn seed(db: &Path) -> Result<String> {
    let id = Project::import(db, b"first", &example(b"first"))?;
    Project::open(db)?.note(&id, Va(0x4001), "preserve this")?;
    Ok(id)
}

fn assert_original(db: &Path, id: &str) -> Result<()> {
    let project = Project::open(db)?;
    assert_eq!(project.verify()?, 1);
    let view = project.load(None)?;
    assert_eq!(view.id, id);
    assert_eq!(view.bytes, b"first");
    let mut notes = Vec::new();
    project.notes(&view, |n| {
        notes.push((n.revision, n.text));
        Ok(())
    })?;
    assert_eq!(notes, [(2, "preserve this".into())]);
    Ok(())
}

#[test]
fn kill_writer_after_page_flush_and_recover() -> Result<()> {
    // Only the test executable has a pause point. Production has no fault-injection flag.
    const ENV: &str = "REVIUM_TEST_R1_SPILL_DIR";
    let data = vec![0x42; 1024 * 1024];
    let manifest = example(&data);
    if let Some(dir) = std::env::var_os(ENV) {
        let dir = Path::new(&dir);
        let mut p = Project::open(&dir.join("case.db"))?;
        p.0.execute_batch("PRAGMA cache_size=-16;")?;
        let tx =
            p.0.transaction_with_behavior(TransactionBehavior::Immediate)?;
        stage(&tx, &data, &manifest, &manifest.id()?)?;
        tx.cache_flush()?;
        fs::write(dir.join("flushed"), b"ready")?;
        thread::sleep(Duration::from_secs(20));
        anyhow::bail!("test child was not stopped");
    }

    let dir = tempfile::tempdir()?;
    let db = dir.path().join("case.db");
    let id = seed(&db)?;
    let old_len = fs::metadata(&db)?.len();
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "tests::kill_writer_after_page_flush_and_recover",
            "--nocapture",
        ])
        .env(ENV, dir.path())
        .spawn()?;
    let start = Instant::now();
    while !dir.path().join("flushed").exists() {
        if let Some(status) = child.try_wait()? {
            anyhow::bail!("writer unexpectedly exited {status}");
        }
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("writer never flushed");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill()?;
    assert!(!child.wait()?.success());
    assert!(fs::metadata(dir.path().join("case.db-journal"))?.len() > 0);
    assert!(fs::metadata(&db)?.len() > old_len);
    assert_original(&db, &id)?;
    let clean = Project::import(&dir.path().join("clean.db"), &data, &manifest)?;
    assert_eq!(Project::import(&db, &data, &manifest)?, clean);
    let recovered = Project::open(&db)?;
    assert_eq!(recovered.verify()?, 2);
    assert_eq!(recovered.load(Some(&id))?.bytes, b"first");
    Ok(())
}

#[test]
fn foreign_files_and_future_schemas_are_untouched() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("other.db");
    fs::write(&db, b"unrelated")?;
    assert!(Project::import(&db, b"abc", &example(b"abc")).is_err());
    assert_eq!(fs::read(&db)?, b"unrelated");
    let db = dir.path().join("future.db");
    seed(&db)?;
    connect(&db)?.execute_batch("PRAGMA user_version=99;")?;
    let before = fs::read(&db)?;
    assert!(Project::import(&db, b"abc", &example(b"abc")).is_err());
    assert_eq!(fs::read(db)?, before);
    Ok(())
}

#[test]
fn backup_is_consistent_and_never_clobbers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("case.db");
    let copy = dir.path().join("copy.db");
    let id = seed(&db)?;
    let p = Project::open(&db)?;
    p.backup(&copy)?;
    assert!(p.backup(&copy).is_err());
    Project::import(&db, b"next", &example(b"next"))?;
    assert_original(&copy, &id)?;
    Ok(())
}

#[test]
fn tampered_artifact_is_detected_before_use_or_backup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("case.db");
    seed(&db)?;
    let p = Project::open(&db)?;
    p.0.execute("UPDATE artifact SET bytes=?", [b"other"])?;
    assert!(p.verify().is_err());
    assert!(p.load(None).is_err());
    let copy = dir.path().join("copy.db");
    assert!(p.backup(&copy).is_err());
    assert!(!copy.exists());
    Ok(())
}

#[test]
fn lock_contention_and_repeated_reopen_do_not_lose_notes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("case.db");
    let id = seed(&db)?;
    {
        let mut first = Project::open(&db)?;
        let mut second = Project::open(&db)?;
        second.0.busy_timeout(Duration::ZERO)?;
        let tx = first
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        assert!(second.note(&id, Va(0x4000), "should not appear").is_err());
        tx.rollback()?;
        assert!(second.note(&id, Va(0x5000), "outside mapping").is_err());
        assert!(second.note(&id, Va(0x4001), "\n").is_err());
    }
    for _ in 0..100 {
        assert_original(&db, &id)?;
    }
    // A leaked writer or handle will prevent the following exclusive open or rename.
    connect(&db)?.execute_batch("BEGIN EXCLUSIVE; ROLLBACK;")?;
    fs::rename(&db, dir.path().join("closed.db"))?;
    Ok(())
}

#[test]
fn reject_invalid_or_mismatched_manifest_before_file_creation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("case.db");
    let mut m = example(b"abc");
    assert!(Project::import(&db, b"abd", &m).is_err());
    m.loads[0].va = u64::MAX;
    assert!(Project::import(&db, b"abc", &m).is_err());
    assert!(!db.exists());
    Ok(())
}
