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
fn fixture() -> Result<(tempfile::TempDir, std::path::PathBuf, String)> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("local.db");
    let id = seed(&path)?;
    Ok((dir, path, id))
}

#[test]
fn stale_writer_is_rejected_across_two_handles() -> anyhow::Result<()> {
    let (_dir, path, id) = fixture()?;
    let mut writer_a = Project::open(&path)?;
    let mut writer_b = Project::open(&path)?;

    let initial = writer_a.journal(&writer_a.load(None)?)?.revision;
    assert_eq!(
        writer_a.edit(
            &id,
            initial,
            Va(0x4001),
            Action::Rename("first".to_string())
        )?,
        initial + 1
    );
    assert!(
        writer_b
            .edit(
                &id,
                initial,
                Va(0x4001),
                Action::Rename("stale".to_string())
            )
            .is_err()
    );

    let journal = writer_b.journal(&writer_b.load(None)?)?;
    assert_eq!(journal.revision, initial + 1);
    assert_eq!(
        journal.labels.get(&0x4001).map(String::as_str),
        Some("first")
    );
    assert_eq!(
        writer_b.edit(
            &id,
            journal.revision,
            Va(0x4001),
            Action::Annotate("note".to_string())
        )?,
        initial + 2
    );
    Ok(())
}

#[test]
fn undo_survives_backup_reopen_and_stops_at_beginning() -> anyhow::Result<()> {
    let (dir, path, id) = fixture()?;
    let mut db = Project::open(&path)?;

    let rev = db.journal(&db.load(None)?)?.revision;
    let rev = db.edit(&id, rev, Va(0x4001), Action::Rename("renamed".to_string()))?;
    let rev = db.edit(&id, rev, Va(0x4001), Action::Annotate("note".to_string()))?;

    let backup = dir.path().join("backup.sqlite");
    db.backup(&backup)?;

    let mut db = Project::open(&backup)?;
    assert_eq!(db.verify()?, 1);

    let journal = db.journal(&db.load(None)?)?;
    assert_eq!(journal.revision, rev);
    assert_eq!(
        journal.labels.get(&0x4001).map(String::as_str),
        Some("renamed")
    );
    assert_eq!(
        journal.fields.get(&0x4001).map(String::as_str),
        Some("note")
    );

    let rev = db.edit(&id, journal.revision, Va(0x4001), Action::Undo)?;
    let journal = db.journal(&db.load(None)?)?;
    assert_eq!(journal.revision, rev);
    assert_eq!(
        journal.labels.get(&0x4001).map(String::as_str),
        Some("renamed")
    );
    assert!(journal.fields.is_empty());

    let rev = db.edit(&id, journal.revision, Va(0x4001), Action::Undo)?;
    let journal = db.journal(&db.load(None)?)?;
    assert_eq!(journal.revision, rev);
    assert!(journal.labels.is_empty());
    assert!(journal.fields.is_empty());

    assert!(
        db.edit(&id, journal.revision, Va(0x4001), Action::Undo)
            .is_err()
    );
    let after = db.journal(&db.load(None)?)?;
    assert_eq!(after.revision, journal.revision);
    assert!(after.labels.is_empty());
    assert!(after.fields.is_empty());
    Ok(())
}

#[test]
fn upgrade_preserves_original_history_even_after_undo() -> Result<()> {
    let (dir, path, id) = fixture()?;
    connect(&path)?.execute_batch("DROP TABLE edit; PRAGMA user_version=1;")?;
    let old = fs::read(&path)?;
    let dest = dir.path().join("v2.db");
    let mut p = Project::open(&path)?;
    assert!(p.edit(&id, 0, Va(0x4001), Action::Select).is_err());
    assert!(p.upgrade(&path).is_err());
    assert!(Project::import(&path, b"MZ", &example(b"MZ")).is_err());
    p.upgrade(&dest)?;
    let mut upgraded = Project::open(&dest)?;
    upgraded.edit(&id, 0, Va(0x4001), Action::Rename("draw".into()))?;
    upgraded.edit(&id, 1, Va(0x4002), Action::Undo)?;
    assert_original(&dest, &id)?;
    assert_eq!(fs::read(&path)?, old);
    Ok(())
}

#[test]
fn exchange_checks_prefix_schema_and_unsupported_fields_atomically() -> Result<()> {
    let (_dir, path, id) = fixture()?;
    let (_other_dir, other, _) = fixture()?;
    let mut db = Project::open(&path)?;
    let mut dst = Project::open(&other)?;
    db.edit(&id, 0, Va(0x4000), Action::Rename("draw".into()))?;
    db.edit(&id, 1, Va(0x4001), Action::Annotate("units unknown".into()))?;
    db.edit(&id, 2, Va(0x4001), Action::Undo)?;
    let bytes = db.journal(&db.load(None)?)?.export()?;
    let mut bad: serde_json::Value = serde_json::from_slice(&bytes)?;
    bad["records"][1]["extra"] = true.into();
    let report = dst.apply_exchange(&id, 0, &serde_json::to_vec(&bad)?)?;
    assert_eq!(
        (
            report.input,
            report.accepted,
            report.rejected,
            report.unsupported
        ),
        (3, 0, 2, 1)
    );
    assert!(report.reasons[0].contains("extra"));
    bad["schema"] = "future".into();
    assert!(
        dst.apply_exchange(&id, 0, &serde_json::to_vec(&bad)?)
            .is_err()
    );
    assert_eq!(dst.apply_exchange(&id, 0, &bytes)?.appended, 3);
    assert_eq!(dst.apply_exchange(&id, 3, &bytes)?.appended, 0);
    let log = dst.journal(&dst.load(None)?)?;
    assert_eq!(log.selection, Some(0x4001));
    assert_eq!(log.export()?, bytes);
    dst.edit(&id, 3, Va(0x4000), Action::Rename("mine".into()))?;
    db.edit(&id, 3, Va(0x4000), Action::Rename("theirs".into()))?;
    let conflict = db.journal(&db.load(None)?)?.export()?;
    assert_eq!(dst.apply_exchange(&id, 4, &conflict)?.rejected, 4);
    assert_eq!(dst.journal(&dst.load(None)?)?.labels[&0x4000], "mine");
    Ok(())
}

#[test]
fn invalid_edits_and_broken_revision_sequence_fail_closed() -> Result<()> {
    let (_dir, path, id) = fixture()?;
    let mut db = Project::open(&path)?;
    assert!(
        db.edit(&id, 0, Va(0x4000), Action::Rename("bad\nname".into()))
            .is_err()
    );
    assert!(db.edit(&id, 0, Va(0x4005), Action::Select).is_err());
    db.edit(&id, 0, Va(0x4001), Action::Select)?;
    db.0.execute_batch("UPDATE edit SET revision=3")?;
    assert!(db.verify().is_err());
    Ok(())
}

#[test]
fn backup_reopen_preserves_conflict_and_undo_restores_proposal() -> Result<()> {
    let (temp, path, id) = fixture()?;
    let mut db = Project::open(&path)?;
    let rev = db.edit(
        &id,
        0,
        Va(0x4000),
        Action::Propose {
            source: "importer".to_owned(),
            ty: WordType::I32,
        },
    )?;
    let rev = db.edit(&id, rev, Va(0x4000), Action::Choose(WordType::U32))?;
    assert_eq!(rev, 2);

    let dest = temp.path().join("backup.sqlite");
    db.backup(&dest)?;

    let mut db = Project::open(&dest)?;
    let snapshot = db.load(None)?;
    let journal = db.journal(&snapshot)?;
    let history = &journal.types[&0x4000];
    assert_eq!(history.chosen, Some(WordType::U32));
    assert_eq!(
        history.proposals,
        vec![("importer".to_owned(), WordType::I32)]
    );
    assert!(history.conflict());
    assert!(db.edit(&id, 0, Va(0x4000), Action::Undo).is_err());

    let rev = db.edit(&id, rev, Va(0x4000), Action::Undo)?;
    assert_eq!(rev, 3);
    let snapshot = db.load(None)?;
    let journal = db.journal(&snapshot)?;
    let history = &journal.types[&0x4000];
    assert_eq!(history.chosen, None);
    assert_eq!(
        history.proposals,
        vec![("importer".to_owned(), WordType::I32)]
    );
    assert!(!history.conflict());
    Ok(())
}

#[test]
fn v2_upgrade_and_typed_exchange_preserve_the_original() -> Result<()> {
    let (dir, path, id) = fixture()?;
    let mut old = Project::open(&path)?;
    old.0.pragma_update(None, "user_version", 2)?;
    old.edit(&id, 0, Va(0x4000), Action::Rename("size".into()))?;
    let before = fs::read(&path)?;
    assert!(
        old.edit(&id, 1, Va(0x4000), Action::Choose(WordType::U32))
            .is_err()
    );
    let dest = dir.path().join("v3.revium");
    old.upgrade(&dest)?;
    let mut db = Project::open(&dest)?;
    let va = Va(0x4000);
    assert!(
        db.edit(&id, 1, Va(0x4002), Action::Choose(WordType::U32))
            .is_err()
    );
    db.edit(
        &id,
        1,
        va,
        Action::Propose {
            source: "external".into(),
            ty: WordType::I32,
        },
    )?;
    db.edit(&id, 2, va, Action::Choose(WordType::U32))?;
    let bytes = db.journal(&db.load(None)?)?.export()?;
    let (_other, other, _) = fixture()?;
    let mut dst = Project::open(&other)?;
    assert_eq!(dst.apply_exchange(&id, 0, &bytes)?.appended, 3);
    let j = dst.journal(&dst.load(None)?)?;
    assert_eq!(j.labels[&va.0], "size");
    assert!(j.types[&va.0].conflict());
    assert_eq!(j.export()?, bytes);
    dst.edit(&id, 3, va, Action::ResetType)?;
    assert!(dst.journal(&dst.load(None)?)?.types[&va.0].chosen.is_none());
    dst.edit(&id, 4, va, Action::Undo)?;
    assert!(dst.journal(&dst.load(None)?)?.types[&va.0].conflict());
    assert_eq!(fs::read(path)?, before);
    Ok(())
}

#[test]
fn v3_upgrade_reversible_type_decisions_and_snapshot_isolation() -> Result<()> {
    let (dir, path, id) = fixture()?;
    let mut old = Project::open(&path)?;
    old.0.pragma_update(None, "user_version", 3)?;
    // v3 still allows word-type edits, but refuses v4 type decisions.
    old.edit(&id, 0, Va(0x4000), Action::Choose(WordType::U32))?;
    let before = fs::read(&path)?;
    assert!(
        old.edit(
            &id,
            1,
            Va(0x4000),
            Action::SetTypeDecision {
                target: "layout:rdi".into(),
                spec: "struct".into(),
            },
        )
        .is_err()
    );

    let dest = dir.path().join("v4.revium");
    old.upgrade(&dest)?;
    assert_eq!(fs::read(&path)?, before);

    // v4 supports reversible decisions, reopen persistence, undo, and revium.edits/3 exchange.
    let mut db = Project::open(&dest)?;
    let root = Va(0x4000);
    db.edit(
        &id,
        1,
        root,
        Action::SetTypeDecision {
            target: "layout:rdi".into(),
            spec: "struct".into(),
        },
    )?;
    db.edit(
        &id,
        2,
        root,
        Action::SetTypeDecision {
            target: "layout:rdi".into(),
            spec: "array<u32>".into(),
        },
    )?;
    drop(db);

    // Reopen and verify persisted choice.
    let mut reopened = Project::open(&dest)?;
    let j = reopened.journal(&reopened.load(None)?)?;
    assert_eq!(j.types[&root.0].chosen, Some(WordType::U32));
    assert_eq!(
        j.decisions_for_root(root.0),
        vec![("layout:rdi".to_owned(), "array<u32>".to_owned())]
    );
    let exported = j.export()?;
    let exported_json: serde_json::Value = serde_json::from_slice(&exported)?;
    assert_eq!(exported_json["schema"], "revium.edits/3");

    // Undo restores the prior decision; reset removes it; undo restores again.
    reopened.edit(&id, 3, root, Action::Undo)?;
    assert_eq!(
        reopened
            .journal(&reopened.load(None)?)?
            .decisions_for_root(root.0),
        vec![("layout:rdi".to_owned(), "struct".to_owned())]
    );
    reopened.edit(
        &id,
        4,
        root,
        Action::ResetTypeDecision {
            target: "layout:rdi".into(),
        },
    )?;
    assert!(
        reopened
            .journal(&reopened.load(None)?)?
            .decisions_for_root(root.0)
            .is_empty()
    );
    reopened.edit(&id, 5, root, Action::Undo)?;
    assert_eq!(
        reopened
            .journal(&reopened.load(None)?)?
            .decisions_for_root(root.0),
        vec![("layout:rdi".to_owned(), "struct".to_owned())]
    );

    // Exchange applies cleanly to matching snapshot and is rejected for a changed binary snapshot.
    let (_same_dir, same_path, _) = fixture()?;
    let mut same = Project::open(&same_path)?;
    assert_eq!(same.apply_exchange(&id, 0, &exported)?.appended, 3);
    assert_eq!(
        same.journal(&same.load(None)?)?.decisions_for_root(root.0),
        vec![("layout:rdi".to_owned(), "array<u32>".to_owned())]
    );

    let changed = b"different binary bytes for snapshot isolation";
    let changed_manifest = Manifest::new(
        changed,
        Some(0x4000),
        vec![Load {
            offset: 0,
            va: 0x4000,
            stored: changed.len() as u64,
            mapped: changed.len() as u64,
            executable: true,
        }],
    );
    let changed_path = dir.path().join("changed.revium");
    let changed_id = Project::import(&changed_path, changed, &changed_manifest)?;
    let mut changed_db = Project::open(&changed_path)?;
    assert_ne!(changed_id, id);
    assert!(
        changed_db
            .apply_exchange(&changed_id, 0, &exported)
            .is_err()
    );
    Ok(())
}
