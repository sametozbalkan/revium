//! Deterministic corpus replay and mutation fuzzer for `revium-view` (R4.18.13).
//!
//! Zero external dependencies beyond existing crate deps. Scales via `REVIUM_FUZZ_ITERS` (default: 256).

use revium_view::{Record, Span, View};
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

fn valid_view() -> View {
    View {
        schema: "revium.view/1".into(),
        snapshot: "a".repeat(64),
        revision: "1".into(),
        root: "0x401000".into(),
        coverage: "1 / 1 modeled, 0 gaps, closed region".into(),
        records: vec![
            Record {
                id: "insn:401000".into(),
                kind: "instruction".into(),
                text: "ret".into(),
                va: "0x401000".into(),
                producer: "native".into(),
                parents: vec![],
                target: None,
                span: Some(Span {
                    file: "0x100".into(),
                    length: 1,
                }),
            },
            Record {
                id: "expr:0".into(),
                kind: "pseudocode".into(),
                text: "return;".into(),
                va: "0x401000".into(),
                producer: "native".into(),
                parents: vec!["insn:401000".into()],
                target: None,
                span: None,
            },
        ],
        providers: vec![],
    }
}

#[test]
fn corpus_replay_rejects_bad_view_json() {
    for name in ["json_bad_view.json", "json_control_chars.json"] {
        let bytes = fs::read(corpus_dir().join(name)).expect("read json corpus");
        let res = catch_unwind(AssertUnwindSafe(|| View::decode(&bytes)));
        assert!(res.is_ok(), "panic decoding {name}");
        assert!(
            res.unwrap().is_err(),
            "expected View::decode to reject {name}"
        );
    }
}

#[test]
fn deterministic_mutation_fuzz_view_decode() {
    let iters = fuzz_iters();
    let mut rng = XorShift64(0x5245_5649_5649_4557);

    let base_bytes = valid_view().encode().expect("encode valid view");
    assert!(View::decode(&base_bytes).is_ok());

    // Structured adversarial mutations targeting every View invariant.
    let adversarial_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "wrong_schema",
            br#"{"schema":"revium.view/99","snapshot":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":"1","root":"0x1","coverage":"","records":[],"providers":[]}"#.to_vec(),
        ),
        (
            "dangling_parent",
            br#"{"schema":"revium.view/1","snapshot":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":"1","root":"0x1","coverage":"","records":[{"id":"r1","kind":"pseudocode","text":"x","va":"0x1","producer":"native","parents":["insn:missing"]}],"providers":[]}"#.to_vec(),
        ),
        (
            "duplicate_id",
            br#"{"schema":"revium.view/1","snapshot":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":"1","root":"0x1","coverage":"","records":[{"id":"r1","kind":"instruction","text":"nop","va":"0x1","producer":"native","parents":[]},{"id":"r1","kind":"instruction","text":"ret","va":"0x2","producer":"native","parents":[]}],"providers":[]}"#.to_vec(),
        ),
        (
            "bad_span_length",
            br#"{"schema":"revium.view/1","snapshot":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":"1","root":"0x1","coverage":"","records":[{"id":"r1","kind":"instruction","text":"nop","va":"0x1","producer":"native","parents":[],"span":{"file":"0x0","length":999}}],"providers":[]}"#.to_vec(),
        ),
        (
            "deep_nesting",
            format!("{}{}", "[".repeat(2048), "]".repeat(2048)).into_bytes(),
        ),
        (
            "huge_records_array",
            format!(
                r#"{{"schema":"revium.view/1","snapshot":"{}","revision":"1","root":"0x1","coverage":"","records":[{}],"providers":[]}}"#,
                "a".repeat(64),
                vec!["null"; 20_001].join(",")
            )
            .into_bytes(),
        ),
        (
            "invalid_utf8",
            vec![0x7b, 0x22, 0xff, 0xfe, 0x22, 0x7d],
        ),
        (
            "unknown_field",
            br#"{"schema":"revium.view/1","snapshot":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":"1","root":"0x1","coverage":"","records":[],"providers":[],"extra":1}"#.to_vec(),
        ),
    ];

    for (case, bytes) in adversarial_cases {
        let res = catch_unwind(AssertUnwindSafe(|| View::decode(&bytes)));
        assert!(res.is_ok(), "panic on adversarial view case {case}");
        assert!(res.unwrap().is_err(), "expected rejection on case {case}");
    }

    let mut buf = Vec::new();
    for iter in 0..iters {
        buf.clear();
        buf.extend_from_slice(&base_bytes);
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
                    buf.insert(i, if rng.next_u8() & 1 == 0 { b'[' } else { b'"' });
                }
                _ => {
                    let i = rng.next_usize(buf.len());
                    buf[i] = 0x00;
                }
            }
        }
        let res = catch_unwind(AssertUnwindSafe(|| View::decode(&buf)));
        if res.is_err() {
            panic!(
                "FUZZ PANIC target=View::decode iter={iter} hex={}",
                hex_encode(&buf)
            );
        }
    }
}
