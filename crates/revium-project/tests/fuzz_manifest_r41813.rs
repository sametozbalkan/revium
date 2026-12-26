//! Deterministic corpus replay and mutation fuzzer for `revium-project` (R4.18.13).
//!
//! Zero external dependencies beyond existing crate deps. Scales via `REVIUM_FUZZ_ITERS` (default: 256).

use revium_core::Va;
use revium_project::{Action, Load, Manifest, Project};
use std::{
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

fn fuzz_iters() -> usize {
    std::env::var("REVIUM_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(256)
}

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../evaluation/r41813/corpus")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len().min(256) * 2);
    for &b in bytes.iter().take(256) {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    if bytes.len() > 256 {
        s.push_str("...");
    }
    s
}

fn setup_project() -> (
    tempfile::TempDir,
    Project,
    String,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
) {
    let artifact = b"\x7fELF\x02\x01\x01\0hello_revium_fuzz_seed".to_vec();
    let manifest = Manifest::new(
        &artifact,
        Some(0x4000),
        vec![Load {
            offset: 0,
            va: 0x4000,
            stored: artifact.len() as u64,
            mapped: artifact.len() as u64,
            executable: true,
        }],
    );
    let manifest_json = serde_json::to_vec(&manifest).expect("serialize manifest");
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("fuzz.db");
    let id = Project::import(&db, &artifact, &manifest).expect("import seed");
    let mut project = Project::open(&db).expect("open project");
    let rev = project
        .edit(&id, 0, Va(0x4000), Action::Rename("entry".into()))
        .expect("seed edit");
    assert_eq!(rev, 1);
    let snap = project.load(Some(&id)).expect("load snap");
    let export_json = project
        .journal(&snap)
        .expect("load journal")
        .export()
        .expect("export journal");
    (dir, project, id, artifact, manifest_json, export_json)
}

#[test]
fn corpus_replay_rejects_bad_manifest_and_exchange_json() {
    let (_dir, mut project, id, artifact, _manifest_json, _export_json) = setup_project();

    for name in ["json_bad_manifest.json", "json_control_chars.json"] {
        let bytes = fs::read(corpus_dir().join(name)).expect("read corpus json");

        let m_meta = catch_unwind(AssertUnwindSafe(|| Manifest::decode_meta(&bytes)));
        assert!(m_meta.is_ok(), "panic in Manifest::decode_meta on {name}");
        assert!(
            m_meta.unwrap().is_err(),
            "expected Manifest::decode_meta rejection on {name}"
        );

        let m_full = catch_unwind(AssertUnwindSafe(|| Manifest::decode(&bytes, &artifact)));
        assert!(m_full.is_ok(), "panic in Manifest::decode on {name}");
        assert!(
            m_full.unwrap().is_err(),
            "expected Manifest::decode rejection on {name}"
        );

        let ex = catch_unwind(AssertUnwindSafe(|| project.apply_exchange(&id, 1, &bytes)));
        assert!(ex.is_ok(), "panic in Project::apply_exchange on {name}");
        assert!(
            ex.unwrap().is_err(),
            "expected Project::apply_exchange rejection on {name}"
        );
    }
}

#[test]
fn deterministic_mutation_fuzz_manifest_and_exchange() {
    let iters = fuzz_iters();
    let mut rng = XorShift64(0x5245_5649_5052_4f4a);
    let (_dir, mut project, id, artifact, manifest_json, export_json) = setup_project();

    assert!(Manifest::decode(&manifest_json, &artifact).is_ok());
    assert!(Manifest::decode_meta(&manifest_json).is_ok());

    let mut buf = Vec::new();
    for iter in 0..iters {
        buf.clear();
        buf.extend_from_slice(&manifest_json);
        let ops = 1 + rng.next_usize(3);
        for _ in 0..ops {
            if buf.is_empty() {
                break;
            }
            match rng.next_usize(4) {
                0 => {
                    let i = rng.next_usize(buf.len());
                    buf[i] = rng.next_u8();
                }
                1 => {
                    let i = rng.next_usize(buf.len());
                    buf[i] ^= 1u8 << rng.next_usize(8);
                }
                2 => {
                    let new_len = rng.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                _ => {
                    let i = rng.next_usize(buf.len());
                    buf[i] = b'"';
                }
            }
        }
        let r1 = catch_unwind(AssertUnwindSafe(|| Manifest::decode_meta(&buf)));
        let r2 = catch_unwind(AssertUnwindSafe(|| Manifest::decode(&buf, &artifact)));
        if r1.is_err() || r2.is_err() {
            panic!(
                "FUZZ PANIC target=Manifest::decode iter={iter} hex={}",
                hex_encode(&buf)
            );
        }
    }

    for iter in 0..iters {
        buf.clear();
        buf.extend_from_slice(&export_json);
        let ops = 1 + rng.next_usize(3);
        for _ in 0..ops {
            if buf.is_empty() {
                break;
            }
            match rng.next_usize(5) {
                0 => {
                    let i = rng.next_usize(buf.len());
                    buf[i] = rng.next_u8();
                }
                1 => {
                    let i = rng.next_usize(buf.len());
                    buf[i] ^= 1u8 << rng.next_usize(8);
                }
                2 => {
                    let new_len = rng.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                3 => {
                    let i = rng.next_usize(buf.len());
                    buf.insert(i, 0x07);
                }
                _ => {
                    let i = rng.next_usize(buf.len());
                    buf.insert(i, b'[');
                }
            }
        }
        let res = catch_unwind(AssertUnwindSafe(|| project.apply_exchange(&id, 1, &buf)));
        if res.is_err() {
            panic!(
                "FUZZ PANIC target=Project::apply_exchange iter={iter} hex={}",
                hex_encode(&buf)
            );
        }
    }
}
