#![cfg(feature = "extensions")]
//! R4.18.16 Checkpoint 16B integration tests: `summary`, `lookup`, `symbols --json`,
//! `preview` three-digest output, MCP `describe_view.summary`, `list_entities(va, id)`,
//! `C3` PE32+ DLL preservation vs ELF negative control, and `K3` <=3-call path.
#[path = "../../revium-analysis/tests/support/mod.rs"]
mod support;

use revium_view::digest;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn run_ok(root: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_revium"))
        .current_dir(root)
        .args(args)
        .output()
        .expect("run revium");
    assert!(
        out.status.success(),
        "args={args:?}\nstderr={}\nstdout={}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

fn run_fail(root: &Path, args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_revium"))
        .current_dir(root)
        .args(args)
        .output()
        .expect("run revium");
    assert!(
        !out.status.success(),
        "expected failure for args={args:?}\nstdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

fn query_view(root: &Path, view_name: &str, grant: &str, reqs: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .current_dir(root)
        .args([view_name, "query", "--grant", grant])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn query");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for r in reqs {
            writeln!(stdin, "{r}").expect("write request");
        }
    }
    let out = child.wait_with_output().expect("wait query");
    assert!(
        out.status.success(),
        "query stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("json reply"))
        .collect()
}

fn repo_path(rel: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

#[test]
fn cli_summary_lookup_symbols_json_and_preview_three_digests_elf() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let elf_bytes = support::preview::leaf(false);
    let expected_img_sha = digest(&elf_bytes);
    fs::write(root.join("leaf.elf"), &elf_bytes).unwrap();

    // 1. CLI summary --json (raw)
    let sum_raw = run_ok(root, &["leaf.elf", "summary", "--json"]);
    let sum: Value = serde_json::from_str(&sum_raw).unwrap();
    assert_eq!(sum["schema"], "revium.summary/1");
    assert_eq!(sum["image_digest"], expected_img_sha);
    assert_eq!(sum["root_status"], "ready");
    assert!(sum["counts"]["instructions"].as_u64().unwrap() > 0);
    assert_eq!(sum["truncated"]["partial_pseudocode_truncated"], false);

    // Human text summary
    let sum_txt = run_ok(root, &["leaf.elf", "summary"]);
    assert!(sum_txt.contains("Summary 0x"));
    assert!(sum_txt.contains(&expected_img_sha));

    // 2. CLI symbols --json (ELF negative control: no fabricated PE DLL name)
    let sym_raw = run_ok(root, &["leaf.elf", "symbols", "--json"]);
    let sym: Value = serde_json::from_str(&sym_raw).unwrap();
    assert_eq!(sym["format"], "ELF64");
    for imp in sym["imports"].as_array().unwrap() {
        assert!(
            imp["library"].is_null(),
            "ELF import must have null library"
        );
    }

    // 3. CLI lookup --json (direction in/out/both + invalid direction rejected)
    let entry_va = sum["root"].as_str().unwrap();
    let lk_both: Value = serde_json::from_str(&run_ok(
        root,
        &[
            "leaf.elf",
            "lookup",
            "--va",
            entry_va,
            "--direction",
            "both",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(lk_both["schema"], "revium.lookup/1");
    assert_eq!(lk_both["va"], entry_va);
    assert!(
        lk_both["exact_entries"]
            .as_array()
            .unwrap()
            .contains(&json!(entry_va))
    );
    assert!(
        lk_both["containing_owners"]
            .as_array()
            .unwrap()
            .contains(&json!(entry_va))
    );

    let lk_in: Value = serde_json::from_str(&run_ok(
        root,
        &[
            "leaf.elf",
            "lookup",
            "--va",
            entry_va,
            "--direction",
            "in",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(lk_in["xrefs_out"], json!([]));

    let lk_out: Value = serde_json::from_str(&run_ok(
        root,
        &[
            "leaf.elf",
            "lookup",
            "--va",
            entry_va,
            "--direction",
            "out",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(lk_out["xrefs_in"], json!([]));

    run_fail(
        root,
        &[
            "leaf.elf",
            "lookup",
            "--va",
            entry_va,
            "--direction",
            "sideways",
        ],
    );

    // 4. Import into project, verify inspect summary/lookup, prepare & preview 3 digests
    run_ok(root, &["leaf.elf", "import", "p.revium"]);
    let insp_sum: Value =
        serde_json::from_str(&run_ok(root, &["p.revium", "inspect", "summary", "--json"])).unwrap();
    assert_eq!(insp_sum["schema"], "revium.summary/1");
    assert_eq!(insp_sum["image_digest"], expected_img_sha);

    run_ok(root, &["p.revium", "prepare", "v1"]);
    let view_bytes = fs::read(root.join("v1")).unwrap();
    let view_digest = digest(&view_bytes);
    let preview = run_ok(root, &["v1", "preview"]);
    assert!(preview.contains(&format!("View SHA-256 {view_digest}")));
    assert!(preview.contains("Snapshot ID "));
    assert!(preview.contains(&format!("Image SHA-256 {expected_img_sha}")));
    assert!(
        preview
            .trim_end()
            .ends_with(&format!("SHA-256 {view_digest}"))
    );

    // 5. MCP query checks: describe_view + list_entities(va, id) + error handling
    let replies = query_view(
        root,
        "v1",
        &view_digest,
        &[json!({"name": "describe_view", "arguments": {}})],
    );
    let desc = &replies[0];
    assert_eq!(desc["view_id"], view_digest);
    assert_eq!(desc["image_digest"], expected_img_sha);
    assert_ne!(desc["snapshot_id"], desc["image_digest"]);
    assert_eq!(desc["summary"]["root_status"], "ready");

    let snap_id = desc["snapshot_id"].as_str().unwrap().to_owned();
    let insn_id = format!("insn:{}", &entry_va[2..]);
    let q2 = query_view(
        root,
        "v1",
        &view_digest,
        &[
            json!({"name": "list_entities", "arguments": {"view": view_digest, "snapshot": snap_id, "va": entry_va.to_ascii_uppercase()}}),
            json!({"name": "list_entities", "arguments": {"view": view_digest, "snapshot": snap_id, "id": insn_id}}),
            json!({"name": "list_entities", "arguments": {"view": view_digest, "snapshot": snap_id, "va": "not-a-va"}}),
            json!({"name": "list_entities", "arguments": {"view": view_digest, "snapshot": "0".repeat(64), "va": entry_va}}),
            json!({"name": "get_evidence", "arguments": {"view": view_digest, "snapshot": snap_id, "fact": "insn:deadbeef"}}),
        ],
    );
    assert!(
        q2[0]["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == insn_id)
    );
    assert_eq!(q2[1]["records"].as_array().unwrap().len(), 1);
    assert_eq!(q2[1]["records"][0]["id"], insn_id);
    assert_eq!(q2[2]["error"], "INVALID_ARGUMENTS");
    assert_eq!(q2[3]["error"], "OUT_OF_SCOPE");
    assert_eq!(q2[4]["error"], "OUT_OF_SCOPE");
}

#[test]
fn c3_pe32_preserves_testdll_and_unresolved_indirect_calls() {
    let fixture = repo_path("target/r41812-fixtures/r6_imports_unresolved.exe");
    if !fixture.exists() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let fixture_str = fixture.to_str().unwrap();

    // symbols --json preserves TESTDLL.dll
    let sym: Value =
        serde_json::from_str(&run_ok(root, &[fixture_str, "symbols", "--json"])).unwrap();
    assert_eq!(sym["format"], "PE32+");
    assert!(
        sym["imports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["library"] == "TESTDLL.dll")
    );

    // summary --json preserves TESTDLL.dll and unresolved indirect call
    let sum: Value = serde_json::from_str(&run_ok(
        root,
        &[fixture_str, "summary", "--start", "0x140001000", "--json"],
    ))
    .unwrap();
    assert!(
        sum["assumptions"]["imported_calls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["library"] == "TESTDLL.dll")
    );
    assert!(
        !sum["assumptions"]["unresolved_indirect_calls"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected unresolved indirect call site in C3 summary"
    );

    // Prepared view exposes TESTDLL.dll and unresolved indirect call in describe_view.summary
    run_ok(root, &[fixture_str, "import", "c3.revium"]);
    run_ok(
        root,
        &["c3.revium", "prepare", "c3v", "--start", "0x140001000"],
    );
    let view_bytes = fs::read(root.join("c3v")).unwrap();
    let grant = digest(&view_bytes);
    let replies = query_view(
        root,
        "c3v",
        &grant,
        &[json!({"name": "describe_view", "arguments": {}})],
    );
    let desc = &replies[0];
    assert!(
        desc["summary"]["assumptions"]["imported_call_libs"]
            .as_array()
            .unwrap()
            .contains(&json!("TESTDLL.dll"))
    );
    assert!(
        !desc["summary"]["assumptions"]["unresolved_indirect_calls"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn k3_minigzip_reaches_abi_diag_and_instruction_in_three_mcp_calls() {
    let fixture = repo_path("target/r410/minigzip");
    if !fixture.exists() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let fixture_str = fixture.to_str().unwrap();

    run_ok(root, &[fixture_str, "import", "mg.revium"]);
    run_ok(
        root,
        &["mg.revium", "prepare", "k3v", "--start", "0x4046c0"],
    );
    let view_bytes = fs::read(root.join("k3v")).unwrap();
    let grant = digest(&view_bytes);

    // Call 1: describe_view
    let r1 = query_view(
        root,
        "k3v",
        &grant,
        &[json!({"name": "describe_view", "arguments": {}})],
    );
    let desc = &r1[0];
    let snap = desc["snapshot_id"].as_str().unwrap().to_owned();
    let abi_diag = desc["summary"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "diag:abi")
        .expect("diag:abi present in describe_view.summary");
    assert_eq!(abi_diag["va"], "0x404760");
    assert_eq!(abi_diag["insn_id"], "insn:404760");
    assert!(abi_diag["span"]["file"].is_u64());
    assert!(abi_diag["span"]["length"].is_u64());

    // Calls 2 & 3: reopen diag:abi and insn:404760 directly (no pagination!)
    let r23 = query_view(
        root,
        "k3v",
        &grant,
        &[
            json!({"name": "get_evidence", "arguments": {"view": grant, "snapshot": snap, "fact": "diag:abi"}}),
            json!({"name": "get_evidence", "arguments": {"view": grant, "snapshot": snap, "fact": "insn:404760"}}),
        ],
    );
    assert_eq!(r23[0]["records"][0]["va"], "0x404760");
    assert_eq!(r23[1]["records"][0]["id"], "insn:404760");
    assert!(r23[1]["records"][0]["span"]["file"].is_string());
    assert!(r23[1]["records"][0]["span"]["length"].is_u64());
}

#[test]
fn m2_lookup_merges_xrefs_and_owners_across_entry_and_non_entry_functions() {
    // Build a minimal ELF64 with two separate functions (entry + exported fn_b)
    // that both jump into a shared cold block (`cold_va`).
    const BASE: u64 = 0x40_0000;
    const TEXT_OFF: usize = 0x1000;
    const TEXT_VA: u64 = BASE + 0x1000;
    const TEXT_SZ: usize = 0x1000;
    const SYMTAB_OFF: usize = 0x2000;
    const STRTAB_OFF: usize = 0x2100;
    const SHOFF: usize = 0x2200;

    let mut b = vec![0u8; SHOFF + 5 * 64];
    let put16 =
        |buf: &mut [u8], at: usize, v: u16| buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |buf: &mut [u8], at: usize, v: u32| buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |buf: &mut [u8], at: usize, v: u64| buf[at..at + 8].copy_from_slice(&v.to_le_bytes());

    let entry_va = TEXT_VA;
    let fn_b_va = TEXT_VA + 0x20;
    let cold_va = TEXT_VA + 0x40;

    // entry @ +0x00: jmp cold_va
    let mut code = vec![0x90u8; 0x60];
    code[0] = 0xe9;
    let d1 = (cold_va as i128 - (entry_va + 5) as i128) as i32;
    code[1..5].copy_from_slice(&d1.to_le_bytes());
    // fn_b @ +0x20: jmp cold_va
    code[0x20] = 0xe9;
    let d2 = (cold_va as i128 - (fn_b_va + 5) as i128) as i32;
    code[0x21..0x25].copy_from_slice(&d2.to_le_bytes());
    // cold @ +0x40: xor eax, eax; ret
    code[0x40..0x43].copy_from_slice(&[0x31, 0xc0, 0xc3]);

    // ELF header
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, entry_va);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, SHOFF as u64);
    for (at, v) in [(52, 64), (54, 56), (56, 1), (58, 64), (60, 5), (62, 4)] {
        put16(&mut b, at, v);
    }
    // PT_LOAD
    put32(&mut b, 64, 1);
    put32(&mut b, 68, 5);
    put64(&mut b, 72, TEXT_OFF as u64);
    put64(&mut b, 80, TEXT_VA);
    put64(&mut b, 88, TEXT_VA);
    put64(&mut b, 96, TEXT_SZ as u64);
    put64(&mut b, 104, TEXT_SZ as u64);
    put64(&mut b, 112, 0x1000);
    b[TEXT_OFF..TEXT_OFF + code.len()].copy_from_slice(&code);

    // .strtab: "\0fn_a\0fn_b\0"
    let strs = b"\0fn_a\0fn_b\0";
    b[STRTAB_OFF..STRTAB_OFF + strs.len()].copy_from_slice(strs);
    // .symtab: NULL, fn_a (STT_FUNC), fn_b (STT_FUNC)
    let sym1 = SYMTAB_OFF + 24;
    put32(&mut b, sym1, 1);
    b[sym1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    put16(&mut b, sym1 + 6, 1); // .text
    put64(&mut b, sym1 + 8, entry_va);
    put64(&mut b, sym1 + 16, 5);
    let sym2 = SYMTAB_OFF + 48;
    put32(&mut b, sym2, 6);
    b[sym2 + 4] = 0x12;
    put16(&mut b, sym2 + 6, 1);
    put64(&mut b, sym2 + 8, fn_b_va);
    put64(&mut b, sym2 + 16, 5);

    // Section headers: 0=NULL, 1=.text, 2=.symtab, 3=.strtab, 4=.shstrtab
    let sh1 = SHOFF + 64;
    put32(&mut b, sh1 + 4, 1);
    put64(&mut b, sh1 + 8, 6);
    put64(&mut b, sh1 + 16, TEXT_VA);
    put64(&mut b, sh1 + 24, TEXT_OFF as u64);
    put64(&mut b, sh1 + 32, TEXT_SZ as u64);

    let sh2 = SHOFF + 128;
    put32(&mut b, sh2 + 4, 2); // SHT_SYMTAB
    put64(&mut b, sh2 + 24, SYMTAB_OFF as u64);
    put64(&mut b, sh2 + 32, 72);
    put32(&mut b, sh2 + 40, 3); // link -> .strtab
    put32(&mut b, sh2 + 44, 1); // first global
    put64(&mut b, sh2 + 56, 24);

    let sh3 = SHOFF + 192;
    put32(&mut b, sh3 + 4, 3); // SHT_STRTAB
    put64(&mut b, sh3 + 24, STRTAB_OFF as u64);
    put64(&mut b, sh3 + 32, strs.len() as u64);

    let sh4 = SHOFF + 256;
    put32(&mut b, sh4 + 4, 3); // .shstrtab

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("shared_cold.elf"), &b).unwrap();

    let lk: Value = serde_json::from_str(&run_ok(
        root,
        &[
            "shared_cold.elf",
            "lookup",
            "--va",
            &format!("{cold_va:#x}"),
            "--direction",
            "in",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(lk["xrefs_out"], json!([]));
    let xrefs_in = lk["xrefs_in"].as_array().unwrap();
    assert!(
        xrefs_in.len() >= 2,
        "expected >= 2 incoming xrefs from entry and fn_b, got {xrefs_in:?}"
    );
    let owners = lk["containing_owners"].as_array().unwrap();
    assert!(
        owners.contains(&json!(format!("{entry_va:#x}")))
            && owners.contains(&json!(format!("{fn_b_va:#x}"))),
        "expected both owners in containing_owners, got {owners:?}"
    );
}

#[test]
fn m3_indirect_unrelocated_call_and_jmp_not_misclassified() {
    // ELF64 with:
    //   0x401000: call rax   (unresolved indirect call -> MUST appear in unresolved_indirect_calls)
    //   0x401002: jmp rbx    (unresolved indirect jump, NOT a call -> MUST NOT appear in unresolved_indirect_calls)
    // No imports -> imported_calls MUST be empty!
    const BASE: u64 = 0x40_0000;
    const TEXT_OFF: usize = 0x1000;
    const TEXT_VA: u64 = BASE + 0x1000;
    const TEXT_SZ: usize = 0x1000;
    const SHOFF: usize = 0x2000;

    let mut b = vec![0u8; SHOFF + 3 * 64];
    let put16 =
        |buf: &mut [u8], at: usize, v: u16| buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |buf: &mut [u8], at: usize, v: u32| buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |buf: &mut [u8], at: usize, v: u64| buf[at..at + 8].copy_from_slice(&v.to_le_bytes());

    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, SHOFF as u64);
    for (at, v) in [(52, 64), (54, 56), (56, 1), (58, 64), (60, 3), (62, 2)] {
        put16(&mut b, at, v);
    }
    put32(&mut b, 64, 1);
    put32(&mut b, 68, 5);
    put64(&mut b, 72, TEXT_OFF as u64);
    put64(&mut b, 80, TEXT_VA);
    put64(&mut b, 88, TEXT_VA);
    put64(&mut b, 96, TEXT_SZ as u64);
    put64(&mut b, 104, TEXT_SZ as u64);
    put64(&mut b, 112, 0x1000);
    // call rax (ff d0); jmp rbx (ff e3)
    b[TEXT_OFF..TEXT_OFF + 4].copy_from_slice(&[0xff, 0xd0, 0xff, 0xe3]);

    let sh1 = SHOFF + 64;
    put32(&mut b, sh1 + 4, 1);
    put64(&mut b, sh1 + 8, 6);
    put64(&mut b, sh1 + 16, TEXT_VA);
    put64(&mut b, sh1 + 24, TEXT_OFF as u64);
    put64(&mut b, sh1 + 32, TEXT_SZ as u64);
    put32(&mut b, SHOFF + 128 + 4, 3);

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("ind.elf"), &b).unwrap();

    let sum: Value =
        serde_json::from_str(&run_ok(root, &["ind.elf", "summary", "--json"])).unwrap();
    assert_eq!(sum["assumptions"]["imported_calls"], json!([]));
    let unres = sum["assumptions"]["unresolved_indirect_calls"]
        .as_array()
        .unwrap();
    assert_eq!(unres, &vec![json!(format!("{TEXT_VA:#x}"))]);
}
