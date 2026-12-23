//! Unit tests locking R4.18.3 chunked SQLite v5 storage, persistent
//! `analysis_cache`, invalidation axes, corrupt eviction, LRU eviction,
//! and v4 -> v5 upgrade safety.

use super::*;
use sha2::{Digest, Sha256};
use std::{fs, io};

fn sample_manifest(data: &[u8]) -> Manifest {
    Manifest::new(
        data,
        Some(0x4000),
        vec![Load {
            offset: 0,
            va: 0x4000,
            stored: data.len() as u64,
            mapped: data.len() as u64,
            executable: true,
        }],
    )
}

fn base_key(input_sha256: &str) -> CacheKey {
    CacheKey {
        input_sha256: input_sha256.to_owned(),
        debug_sha256: String::new(),
        recipe_hash: hash_hex(b"recipe=elf64|loader=v1"),
        analysis_version: 1,
        schema_version: SCHEMA,
        query_kind: "explain".to_owned(),
        scope: "0x401000".to_owned(),
        flags_hash: hash_hex(b"local=false|effects=false|json=true"),
    }
}

/// Zero-backed virtual `ByteSource` with a handful of patched byte spans.
/// Lets tests exercise >64 MiB chunked SQLite storage without allocating 65+ MiB.
struct SparseSource {
    total: u64,
    patches: Vec<(u64, Vec<u8>)>,
}

impl SparseSource {
    fn new(total: u64, patches: Vec<(u64, Vec<u8>)>) -> Self {
        Self { total, patches }
    }
}

impl ByteSource for SparseSource {
    fn len(&self) -> u64 {
        self.total
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.total || buf.is_empty() {
            return Ok(0);
        }
        let take = ((self.total - offset) as usize).min(buf.len());
        let end = offset + take as u64;
        buf[..take].fill(0);
        for (p_off, data) in &self.patches {
            let p_end = p_off + data.len() as u64;
            let ov_start = offset.max(*p_off);
            let ov_end = end.min(p_end);
            if ov_start < ov_end {
                let dst_start = (ov_start - offset) as usize;
                let src_start = (ov_start - p_off) as usize;
                let n = (ov_end - ov_start) as usize;
                buf[dst_start..dst_start + n].copy_from_slice(&data[src_start..src_start + n]);
            }
        }
        Ok(take)
    }
}

fn sha256_zero_backed(src: &SparseSource) -> String {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut off = 0u64;
    while off < src.total {
        let take = ((src.total - off) as usize).min(buf.len());
        src.read_exact_at(off, &mut buf[..take]).unwrap();
        hasher.update(&buf[..take]);
        off += take as u64;
    }
    format!("{:x}", hasher.finalize())
}

#[test]
fn cache_round_trip_invalidation_and_corrupt_eviction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("cache.db");
    let data = b"\x7fELF-cache-fixture";
    let manifest = sample_manifest(data);
    let id = Project::import(&db_path, data, &manifest)?;

    let mut project = Project::open(&db_path)?;
    assert_eq!(project.schema_version()?, SCHEMA);

    // Record a committed note and an analyst edit that must survive cache faults.
    project.note(&id, Va(0x4000), "keep this note")?;
    let edit_rev = project.edit(&id, 0, Va(0x4000), Action::Rename("keep_fn".into()))?;
    assert_eq!(edit_rev, 1);

    let key = base_key(&manifest.artifact);
    let payload = br#"{"ok":true,"root":"0x401000"}"#;
    assert_eq!(project.cache_get(&key)?, CacheOutcome::Miss);

    project.cache_put(&key, payload)?;
    assert_eq!(
        project.cache_get(&key)?,
        CacheOutcome::Hit(payload.to_vec())
    );

    // Every single cache-key axis must invalidate independently.
    let mut variants = Vec::new();
    {
        let mut k = key.clone();
        k.input_sha256 = hash_hex(b"other-input");
        variants.push(("input_sha256", k));
    }
    {
        let mut k = key.clone();
        k.debug_sha256 = hash_hex(b"debug-twin");
        variants.push(("debug_sha256", k));
    }
    {
        let mut k = key.clone();
        k.recipe_hash = hash_hex(b"recipe=pe32+|loader=v1");
        variants.push(("recipe_hash", k));
    }
    {
        let mut k = key.clone();
        k.analysis_version += 1;
        variants.push(("analysis_version", k));
    }
    {
        let mut k = key.clone();
        k.schema_version += 1;
        variants.push(("schema_version", k));
    }
    {
        let mut k = key.clone();
        k.query_kind = "functions".to_owned();
        variants.push(("query_kind", k));
    }
    {
        let mut k = key.clone();
        k.scope = "0x402000".to_owned();
        variants.push(("scope", k));
    }
    {
        let mut k = key.clone();
        k.flags_hash = hash_hex(b"local=true|effects=false|json=true");
        variants.push(("flags_hash", k));
    }

    for (axis, alt_key) in variants {
        assert_eq!(
            project.cache_get(&alt_key)?,
            CacheOutcome::Miss,
            "changing {axis} should produce Miss"
        );
    }

    // Corrupt payload bytes directly in SQLite; cache_get must return Corrupt and evict.
    project.0.execute(
        "UPDATE analysis_cache SET payload = ?1 WHERE query_kind = 'explain'",
        [b"tampered-payload".as_slice()],
    )?;
    match project.cache_get(&key)? {
        CacheOutcome::Corrupt(reason) => assert!(!reason.is_empty()),
        other => panic!("expected Corrupt, got {other:?}"),
    }
    let remaining: i64 = project
        .0
        .query_row("SELECT COUNT(*) FROM analysis_cache", [], |r| r.get(0))?;
    assert_eq!(remaining, 0, "corrupt row must be evicted");
    assert_eq!(project.cache_get(&key)?, CacheOutcome::Miss);

    // Committed snapshot, note, and edit must remain intact and pass verify().
    assert_eq!(project.verify()?, 1);
    let view = project.load(None)?;
    let mut notes = Vec::new();
    project.notes(&view, |n| {
        notes.push(n.text);
        Ok(())
    })?;
    assert_eq!(notes, vec!["keep this note"]);
    let journal = project.journal(&view)?;
    assert_eq!(journal.revision, 1);
    assert_eq!(
        journal.labels.get(&0x4000).map(String::as_str),
        Some("keep_fn")
    );
    Ok(())
}

#[test]
fn cache_lru_evicts_oldest_entries_deterministically() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("lru.db");
    let data = b"\x7fELF-lru";
    let manifest = sample_manifest(data);
    Project::import(&db_path, data, &manifest)?;

    let mut project = Project::open(&db_path)?;
    let base = base_key(&manifest.artifact);
    let overflow = 8i64;
    let total = MAX_CACHE_ENTRIES + overflow;

    let key_for = |i: i64| {
        let mut k = base.clone();
        k.scope = format!("0x{:x}", 0x400000 + i);
        k
    };

    for i in 0..total {
        let payload = format!("entry-{i}");
        project.cache_put(&key_for(i), payload.as_bytes())?;
    }

    let count: i64 = project
        .0
        .query_row("SELECT COUNT(*) FROM analysis_cache", [], |r| r.get(0))?;
    assert_eq!(count, MAX_CACHE_ENTRIES);

    for i in 0..overflow {
        assert_eq!(
            project.cache_get(&key_for(i))?,
            CacheOutcome::Miss,
            "oldest entry {i} should be evicted"
        );
    }
    for i in overflow..total {
        let expected = format!("entry-{i}").into_bytes();
        assert_eq!(
            project.cache_get(&key_for(i))?,
            CacheOutcome::Hit(expected),
            "newest entry {i} should remain cached"
        );
    }

    // Touching the oldest surviving entry promotes it past the next entry.
    assert!(matches!(
        project.cache_get(&key_for(overflow))?,
        CacheOutcome::Hit(_)
    ));
    project.cache_put(&key_for(total), b"entry-extra")?;
    assert!(matches!(
        project.cache_get(&key_for(overflow))?,
        CacheOutcome::Hit(_)
    ));
    assert_eq!(
        project.cache_get(&key_for(overflow + 1))?,
        CacheOutcome::Miss
    );
    Ok(())
}

#[test]
fn chunked_large_artifact_verify_and_read_across_chunk_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("large.db");

    // 65 MiB + 123 bytes: exceeds 64 MiB inline cap and has a short final chunk.
    let total_len: u64 = 65 * 1024 * 1024 + 123;
    let boundary_off = (CHUNK_SIZE as u64) - 16;
    let boundary_marker: Vec<u8> = (0u8..48)
        .map(|b| b.wrapping_mul(5).wrapping_add(1))
        .collect();
    let tail_off = total_len - 16;
    let tail_marker: Vec<u8> = (0xA0..0xB0).collect();

    let src = SparseSource::new(
        total_len,
        vec![
            (0, b"\x7fELF\x02\x01\x01".to_vec()),
            (boundary_off, boundary_marker.clone()),
            (tail_off, tail_marker.clone()),
        ],
    );
    let digest = sha256_zero_backed(&src);
    let manifest = Manifest::from_parts(
        false,
        digest.clone(),
        total_len,
        Some(0x401000),
        vec![Load {
            offset: 0x1000,
            va: 0x401000,
            stored: 0x1000,
            mapped: 0x1000,
            executable: true,
        }],
    );

    let id = Project::import_source(&db_path, &src, &manifest)?;
    let project = Project::open(&db_path)?;
    assert_eq!(project.schema_version()?, SCHEMA);
    assert_eq!(project.verify()?, 1);

    // Confirm inline bytes are NULL and large_artifact/artifact_chunk rows match.
    let inline_is_null: bool = project.0.query_row(
        "SELECT bytes IS NULL FROM artifact WHERE digest = ?1",
        [&digest],
        |r| r.get(0),
    )?;
    assert!(inline_is_null, ">64 MiB artifact must be stored chunked");

    let expected_chunks = total_len.div_ceil(CHUNK_SIZE as u64) as i64;
    let (stored_size, stored_csize, stored_count): (i64, i64, i64) = project.0.query_row(
        "SELECT size, chunk_size, chunk_count FROM large_artifact WHERE digest = ?1",
        [&digest],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    assert_eq!(stored_size as u64, total_len);
    assert_eq!(stored_csize as usize, CHUNK_SIZE);
    assert_eq!(stored_count, expected_chunks);

    let row_count: i64 = project.0.query_row(
        "SELECT COUNT(*) FROM artifact_chunk WHERE digest = ?1",
        [&digest],
        |r| r.get(0),
    )?;
    assert_eq!(row_count, expected_chunks);

    // Read across the 1-MiB chunk boundary via DbArtifactSource.
    let meta = project.load_meta(Some(&id))?;
    let db_src = project.open_source(&meta)?;
    assert!(db_src.is_chunked());
    assert_eq!(db_src.len(), total_len);
    assert_eq!(db_src.read_range(boundary_off, 48, 4096)?, boundary_marker);
    assert_eq!(db_src.read_range(tail_off, 16, 4096)?, tail_marker);
    assert!(
        project.load(Some(&id)).is_err(),
        "chunked artifact requires open_source"
    );

    // M5: truncating a non-final chunk must be rejected by verify().
    project.0.execute(
        "UPDATE artifact_chunk SET data = substr(data, 1, 512) WHERE digest = ?1 AND idx = 0",
        [&digest],
    )?;
    assert!(
        project.verify().is_err(),
        "truncated non-final chunk must fail verify()"
    );
    Ok(())
}

#[test]
fn v4_project_upgrades_to_v5_without_mutating_source_and_enables_cache() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let v4_path = dir.path().join("legacy_v4.db");
    let v5_path = dir.path().join("upgraded_v5.db");
    let data = b"\x7fELF-upgrade-fixture";
    let manifest = sample_manifest(data);
    let id = Project::import(&v4_path, data, &manifest)?;

    {
        let mut p = Project::open(&v4_path)?;
        p.note(&id, Va(0x4000), "v4 note preserved")?;
        p.edit(&id, 0, Va(0x4000), Action::Rename("v4_entry".into()))?;
        p.edit(
            &id,
            1,
            Va(0x4000),
            Action::SetTypeDecision {
                target: "param:rdi".into(),
                spec: "uint32_t count".into(),
            },
        )?;
        // Downgrade the fixture DB to an authentic v4 schema (no cache/chunk tables).
        p.0.execute_batch(
            "PRAGMA foreign_keys=OFF;
             DROP TABLE analysis_cache;
             DROP TABLE artifact_chunk;
             DROP TABLE large_artifact;
             CREATE TABLE artifact_v4 (
               digest TEXT PRIMARY KEY CHECK (length(digest) = 64),
               bytes BLOB NOT NULL CHECK (length(bytes) BETWEEN 1 AND 67108864)
             ) STRICT;
             INSERT INTO artifact_v4(digest, bytes) SELECT digest, bytes FROM artifact;
             DROP TABLE artifact;
             ALTER TABLE artifact_v4 RENAME TO artifact;
             PRAGMA user_version = 4;
             PRAGMA foreign_keys=ON;",
        )?;
    }

    let v4_bytes_before = fs::read(&v4_path)?;
    let key = base_key(&manifest.artifact);

    {
        let mut v4 = Project::open(&v4_path)?;
        assert_eq!(v4.schema_version()?, 4);
        assert_eq!(v4.cache_get(&key)?, CacheOutcome::Unavailable);
        v4.cache_put(&key, b"ignored")?;
        assert_eq!(fs::read(&v4_path)?, v4_bytes_before);
        v4.upgrade(&v5_path)?;
    }

    assert_eq!(
        fs::read(&v4_path)?,
        v4_bytes_before,
        "upgrade must never mutate the v4 source file"
    );

    let mut v5 = Project::open(&v5_path)?;
    assert_eq!(v5.schema_version()?, SCHEMA);
    assert_eq!(v5.verify()?, 1);

    let view = v5.load(None)?;
    assert_eq!(view.id, id);
    assert_eq!(view.bytes, data);

    let mut notes = Vec::new();
    v5.notes(&view, |n| {
        notes.push(n.text);
        Ok(())
    })?;
    assert_eq!(notes, vec!["v4 note preserved"]);

    let journal = v5.journal(&view)?;
    assert_eq!(journal.revision, 2);
    assert_eq!(
        journal.labels.get(&0x4000).map(String::as_str),
        Some("v4_entry")
    );
    assert_eq!(
        journal.decisions_for_root(0x4000),
        vec![("param:rdi".to_owned(), "uint32_t count".to_owned())]
    );

    // Cache is now active on the upgraded v5 copy.
    assert_eq!(v5.cache_get(&key)?, CacheOutcome::Miss);
    v5.cache_put(&key, b"upgraded-payload")?;
    assert_eq!(
        v5.cache_get(&key)?,
        CacheOutcome::Hit(b"upgraded-payload".to_vec())
    );
    assert!(v5.upgrade(&dir.path().join("nope.db")).is_err());
    Ok(())
}
