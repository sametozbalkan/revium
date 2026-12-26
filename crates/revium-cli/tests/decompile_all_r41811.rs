//! End-to-end integration tests for R4.18.11 CLI `decompile-all`, worker limits,
//! and batched SQLite v5 `analysis_cache` reuse.

use revium_analysis::semantics::ANALYSIS_VERSION;
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const ELF_BASE: u64 = 0x40_0000;
const ELF_RODATA_OFF: usize = 0x1000;
const ELF_RODATA_VA: u64 = ELF_BASE + 0x1000;
const ELF_TEXT_OFF: usize = 0x2000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x2000;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_revium"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "command failed: {args:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn ok_json(args: &[&str]) -> Value {
    let text = ok(args);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}\noutput: {text}"))
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn build_elf64(rodata: &[u8], code: &[u8]) -> Vec<u8> {
    assert!(rodata.len() <= 0x200);
    assert!(code.len() <= 0x200);
    let shoff = 0x3600usize;
    let mut b = vec![0u8; shoff + 4 * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, ELF_TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [(52, 64), (54, 56), (56, 2), (58, 64), (60, 4), (62, 3)] {
        put16(&mut b, at, v);
    }
    let ro_sz = rodata.len().max(16) as u64;
    for (i, fl, off, va, sz) in [
        (0usize, 4u32, ELF_RODATA_OFF as u64, ELF_RODATA_VA, ro_sz),
        (1usize, 5u32, ELF_TEXT_OFF as u64, ELF_TEXT_VA, 0x200),
    ] {
        let at = 64 + i * 56;
        put32(&mut b, at, 1);
        put32(&mut b, at + 4, fl);
        put64(&mut b, at + 8, off);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, va);
        put64(&mut b, at + 32, sz);
        put64(&mut b, at + 40, sz);
        put64(&mut b, at + 48, 0x1000);
    }
    let shstr = shoff + 3 * 64;
    let names = b"\0.rodata\0.text\0.shstrtab\0";
    b[shstr..shstr + names.len()].copy_from_slice(names);
    for (idx, name, ty, flags, va, off, sz) in [
        (
            1usize,
            1u32,
            1u32,
            2u64,
            ELF_RODATA_VA,
            ELF_RODATA_OFF as u64,
            ro_sz,
        ),
        (
            2usize,
            9u32,
            1u32,
            6u64,
            ELF_TEXT_VA,
            ELF_TEXT_OFF as u64,
            0x200,
        ),
        (
            3usize,
            15u32,
            3u32,
            0u64,
            0u64,
            shstr as u64,
            names.len() as u64,
        ),
    ] {
        let at = shoff + idx * 64;
        put32(&mut b, at, name);
        put32(&mut b, at + 4, ty);
        put64(&mut b, at + 8, flags);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, off);
        put64(&mut b, at + 32, sz);
        put64(&mut b, at + 48, 1);
    }
    b[ELF_RODATA_OFF..ELF_RODATA_OFF + rodata.len()].copy_from_slice(rodata);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);
    b
}

struct FixtureLayout {
    bytes: Vec<u8>,
    va_arith: u64,
    va_branch: u64,
    va_partial: u64,
    va_rodata: u64,
}

/// Build a small synthetic ELF64 fixture with:
/// - `arith(edi)`: `mov eax, edi; add eax, <imm>; ret` (Ready)
/// - `branch(edi)`: `test edi, edi; jz +3; mov eax, 1; ret; xor eax, eax; ret` (Ready, 3 blocks)
/// - `partial()`: `cpuid; ret` (Partial)
fn make_fixture(arith_imm: u8) -> FixtureLayout {
    let mut code = Vec::new();
    let va_arith = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[
        0x89, 0xf8, // mov eax, edi
        0x83, 0xc0, arith_imm, // add eax, arith_imm
        0xc3,      // ret
        0x90, 0x90, // pad
    ]);

    let va_branch = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[
        0x85, 0xff, // test edi, edi
        0x74, 0x06, // jz zero_blk (+6)
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // ret
        0x31, 0xc0, // zero_blk: xor eax, eax
        0xc3, // ret
        0x90, 0x90, 0x90, // pad
    ]);

    let va_partial = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[
        0x0f, 0xa2, // cpuid
        0xc3, // ret
    ]);

    let rodata = b"hello_r41811\0\0\0\0";
    let bytes = build_elf64(rodata, &code);
    FixtureLayout {
        bytes,
        va_arith,
        va_branch,
        va_partial,
        va_rodata: ELF_RODATA_VA,
    }
}

fn parse_snapshot_id(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("Snapshot "))
        .expect("missing Snapshot line")
        .trim()
        .to_owned()
}

fn norm_nl(s: &str) -> String {
    s.replace("\r\n", "\n")
}

#[test]
fn decompile_all_matches_isolated_modes_and_order_parity() {
    let dir = tempfile::tempdir().unwrap();
    let fx = make_fixture(5);
    let bin = dir.path().join("fx.elf");
    fs::write(&bin, &fx.bytes).unwrap();

    let starts_fwd = format!(
        "{:#x},{:#x},{:#x}",
        fx.va_arith, fx.va_branch, fx.va_partial
    );
    let starts_rev = format!(
        "{:#x},{:#x},{:#x}",
        fx.va_partial, fx.va_branch, fx.va_arith
    );

    // c-like --partial forward vs reverse & vs isolated
    let fwd = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts",
        &starts_fwd,
        "--mode",
        "c-like",
        "--partial",
    ]);
    let rev = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts",
        &starts_rev,
        "--mode",
        "c-like",
        "--partial",
    ]);
    assert_eq!(fwd["schema"], "revium.decompile_all/1");
    assert_eq!(fwd["analysis_version"], ANALYSIS_VERSION);
    assert_eq!(fwd["mode"], "c-like");
    assert_eq!(fwd["selection"], "explicit");
    assert_eq!(fwd["summary"]["requested"], 3);
    assert_eq!(fwd["summary"]["processed"], 3);
    assert_eq!(fwd["summary"]["ready"], 2);
    assert_eq!(fwd["summary"]["partial"], 1);
    assert_eq!(fwd["summary"]["truncated"], false);
    assert_eq!(fwd["settings"]["cache_used"], false);
    assert!(
        fwd["metrics"]["total_wall_ms"].as_u64().unwrap()
            >= fwd["metrics"]["first_result_ms"].as_u64().unwrap()
    );

    let f_entries = fwd["entries"].as_array().unwrap();
    let r_entries = rev["entries"].as_array().unwrap();
    for (fi, va) in [fx.va_arith, fx.va_branch, fx.va_partial]
        .iter()
        .enumerate()
    {
        let fe = &f_entries[fi];
        let re = &r_entries[2 - fi];
        let va_hex = format!("{va:#x}");
        assert_eq!(fe["va"], va_hex);
        assert_eq!(re["va"], va_hex);
        for key in [
            "status",
            "text",
            "rows",
            "partial_reason",
            "partial_text",
            "partial_rows",
            "diagnostics",
            "data_refs",
            "error",
        ] {
            assert_eq!(fe[key], re[key], "fwd/rev mismatch on {key} at {va_hex}");
        }
        let iso = ok(&[
            arg(&bin),
            "pseudocode",
            "--start",
            &va_hex,
            "--c-like",
            "--partial",
        ]);
        assert_eq!(
            norm_nl(fe["text"].as_str().unwrap()),
            norm_nl(&iso),
            "c-like parity mismatch at {va_hex}"
        );
    }

    // c-valid parity (Ready has source+rows, Partial fails closed with text=null)
    let cv = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts",
        &starts_fwd,
        "--mode",
        "c-valid",
    ]);
    for (i, va) in [fx.va_arith, fx.va_branch, fx.va_partial]
        .iter()
        .enumerate()
    {
        let va_hex = format!("{va:#x}");
        let e = &cv["entries"][i];
        let iso = ok_json(&[
            arg(&bin),
            "pseudocode",
            "--start",
            &va_hex,
            "--c-valid",
            "--json",
        ]);
        assert_eq!(e["status"], iso["status"]);
        if iso["status"] == "partial" {
            assert!(e["text"].is_null(), "c-valid partial must fail closed");
            assert!(e["rows"].is_null());
            assert_eq!(e["partial_reason"], iso["partial"]);
        } else {
            assert_eq!(e["text"], iso["source"]);
            assert!(e["partial_reason"].is_null());
            assert!(e["partial_text"].is_null());
            assert!(e["partial_rows"].is_null());
        }
    }

    // ssa parity
    let ssa = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts",
        &starts_fwd,
        "--mode",
        "ssa",
    ]);
    for (i, va) in [fx.va_arith, fx.va_branch, fx.va_partial]
        .iter()
        .enumerate()
    {
        let va_hex = format!("{va:#x}");
        let iso = ok(&[arg(&bin), "pseudocode", "--start", &va_hex, "--ssa"]);
        assert_eq!(
            norm_nl(ssa["entries"][i]["text"].as_str().unwrap()),
            norm_nl(&iso)
        );
    }

    // explain parity
    let exp = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts",
        &starts_fwd,
        "--mode",
        "explain",
    ]);
    for (i, va) in [fx.va_arith, fx.va_branch, fx.va_partial]
        .iter()
        .enumerate()
    {
        let va_hex = format!("{va:#x}");
        let iso = ok_json(&[arg(&bin), "explain", "--start", &va_hex, "--json"]);
        let e = &exp["entries"][i];
        assert!(e["text"].is_null());
        assert!(e["rows"].is_null());
        let exp_status = if iso["flow"].get("Ready").is_some() {
            "ready"
        } else {
            "partial"
        };
        assert_eq!(e["status"], exp_status);
        assert_eq!(e["diagnostics"], iso["diagnostics"]);
    }

    // --no-shared-summaries reports shared_summaries=false and zero summary_hits
    let unshared = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts",
        &starts_fwd,
        "--no-shared-summaries",
    ]);
    assert_eq!(unshared["settings"]["shared_summaries"], false);
    assert_eq!(unshared["metrics"]["summary_hits"], 0);

    // Non-JSON text mode works cleanly
    let plain = ok(&[arg(&bin), "decompile-all", "--starts", &starts_fwd]);
    assert!(plain.contains("Batch ELF64"));
    assert!(plain.contains(&format!("{:#x}", fx.va_arith)));
}

#[test]
fn starts_file_errors_truncation_discovery_and_cli_rejections() {
    let dir = tempfile::tempdir().unwrap();
    let fx = make_fixture(7);
    let bin = dir.path().join("fx.elf");
    fs::write(&bin, &fx.bytes).unwrap();

    // --starts-file with comments, blanks, hex, decimal, commas, duplicates, unmapped, non-exec
    let sf = dir.path().join("starts.txt");
    let unmapped = 0xdead_beefu64;
    fs::write(
        &sf,
        format!(
            "# comment line\n\n{:#x}, {}\n{:#x}\n{:#x} # trailing comment\n{:#x}\n",
            fx.va_arith, fx.va_branch, unmapped, fx.va_rodata, fx.va_arith
        ),
    )
    .unwrap();

    let doc = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts-file",
        arg(&sf),
    ]);
    assert_eq!(doc["summary"]["requested"], 5);
    assert_eq!(doc["summary"]["processed"], 5);
    assert_eq!(doc["summary"]["ready"], 3);
    assert_eq!(doc["summary"]["error"], 2);
    assert_eq!(doc["entries"][2]["status"], "error");
    assert!(doc["entries"][2]["text"].is_null());
    assert!(
        !doc["entries"][2]["error"]
            .as_str()
            .unwrap()
            .trim()
            .is_empty()
    );
    assert_eq!(doc["entries"][3]["status"], "error");
    assert_eq!(doc["entries"][4]["status"], "ready");
    assert_eq!(doc["entries"][0]["text"], doc["entries"][4]["text"]);

    // Auto-discovery matches functions --json
    let fn_doc = ok_json(&[arg(&bin), "functions", "--json"]);
    let mut expected_vas: Vec<String> = fn_doc["rows"]
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.parse::<u64>().unwrap())
        .collect::<Vec<_>>()
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|v| format!("{v:#x}"))
        .collect();
    expected_vas.sort_by_key(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap());
    let disc = ok_json(&[arg(&bin), "decompile-all", "--json"]);
    assert_eq!(disc["selection"], "discovered");
    let got_vas: Vec<&str> = disc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["va"].as_str().unwrap())
        .collect();
    assert_eq!(got_vas, expected_vas);

    // --max-entries truncation
    let me = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts-file",
        arg(&sf),
        "--max-entries",
        "2",
    ]);
    assert_eq!(me["summary"]["requested"], 5);
    assert_eq!(me["summary"]["processed"], 2);
    assert_eq!(me["summary"]["truncated"], true);

    // --max-output-bytes truncation (tiny cap still emits complete valid JSON)
    let ob = ok_json(&[
        arg(&bin),
        "decompile-all",
        "--json",
        "--starts-file",
        arg(&sf),
        "--max-output-bytes",
        "128",
    ]);
    assert_eq!(ob["summary"]["requested"], 5);
    assert_eq!(ob["summary"]["truncated"], true);
    assert!(ob["summary"]["processed"].as_u64().unwrap() < 5);

    // Invalid --starts-file cases
    let empty_sf = dir.path().join("empty.txt");
    fs::write(&empty_sf, "# only comments\n\n").unwrap();
    assert!(
        !run(&[
            arg(&bin),
            "decompile-all",
            "--json",
            "--starts-file",
            arg(&empty_sf)
        ])
        .status
        .success()
    );

    let bad_sf = dir.path().join("bad.txt");
    fs::write(&bad_sf, "0x402000\nnot_a_va\n").unwrap();
    assert!(
        !run(&[
            arg(&bin),
            "decompile-all",
            "--json",
            "--starts-file",
            arg(&bad_sf)
        ])
        .status
        .success()
    );

    // Invalid CLI flags & conflicts
    let s0 = format!("{:#x}", fx.va_arith);
    for bad_args in [
        vec![
            "decompile-all",
            "--json",
            "--starts",
            &s0,
            "--starts-file",
            arg(&sf),
        ],
        vec!["decompile-all", "--json", "--mode", "c-valid", "--partial"],
        vec!["decompile-all", "--json", "--mode", "ssa", "--partial"],
        vec!["decompile-all", "--json", "--mode", "explain", "--partial"],
        vec!["decompile-all", "--json", "--max-blocks", "0"],
        vec!["decompile-all", "--json", "--max-insns", "0"],
        vec!["decompile-all", "--json", "--max-entries", "0"],
        vec!["decompile-all", "--json", "--max-output-bytes", "0"],
        vec!["decompile-all", "--json", "--timeout-ms", "600001"],
    ] {
        let mut full = vec![arg(&bin)];
        full.extend(bad_args);
        assert!(
            !run(&full).status.success(),
            "expected failure for {full:?}"
        );
    }
}

#[test]
fn project_cache_cold_warm_mixed_overlay_mutation_and_budget_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let fx1 = make_fixture(5);
    let fx2 = make_fixture(99);
    let bin1 = dir.path().join("fx1.elf");
    let bin2 = dir.path().join("fx2.elf");
    let proj = dir.path().join("proj.revium");
    fs::write(&bin1, &fx1.bytes).unwrap();
    fs::write(&bin2, &fx2.bytes).unwrap();

    let snap1 = parse_snapshot_id(&ok(&[arg(&bin1), "import", arg(&proj)]));
    let starts_two = format!("{:#x},{:#x}", fx1.va_arith, fx1.va_partial);
    let starts_three = format!(
        "{:#x},{:#x},{:#x}",
        fx1.va_arith, fx1.va_branch, fx1.va_partial
    );
    let branch_va = format!("{:#x}", fx1.va_branch);
    let arith_va = format!("{:#x}", fx1.va_arith);

    // Budgeted run must NOT pollute default-budget run
    let budgeted = ok_json(&[
        arg(&proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &branch_va,
        "--max-blocks",
        "1",
        "--max-insns",
        "2",
    ]);
    assert_eq!(budgeted["entries"][0]["status"], "partial");

    // Cold run for 2 starts (arith + partial)
    let cold = ok_json(&[
        arg(&proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &starts_two,
    ]);
    assert_eq!(cold["settings"]["cache_used"], true);
    assert_eq!(cold["metrics"]["cache_hits"], 0);
    assert_eq!(cold["metrics"]["cache_misses"], 2);
    assert_eq!(cold["entries"][0]["cache"], "miss");
    assert_eq!(cold["entries"][1]["cache"], "miss");

    // Warm run for same 2 starts
    let warm = ok_json(&[
        arg(&proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &starts_two,
    ]);
    assert_eq!(warm["metrics"]["cache_hits"], 2);
    assert_eq!(warm["metrics"]["cache_misses"], 0);
    assert_eq!(warm["entries"][0]["cache"], "hit");
    assert_eq!(warm["entries"][1]["cache"], "hit");
    assert_eq!(warm["entries"][0]["text"], cold["entries"][0]["text"]);
    assert_eq!(warm["entries"][1]["text"], cold["entries"][1]["text"]);

    // Mixed hit+miss run (arith=hit, branch=miss & Ready despite earlier budgeted run, partial=hit)
    let mixed = ok_json(&[
        arg(&proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &starts_three,
    ]);
    assert_eq!(mixed["metrics"]["cache_hits"], 2);
    assert_eq!(mixed["metrics"]["cache_misses"], 1);
    assert_eq!(mixed["entries"][0]["cache"], "hit");
    assert_eq!(mixed["entries"][1]["cache"], "miss");
    assert_eq!(
        mixed["entries"][1]["status"], "ready",
        "budgeted run polluted default cache!"
    );
    assert_eq!(mixed["entries"][2]["cache"], "hit");

    // --no-cache bypasses reads/writes and reports cache="bypass"
    let bypass = ok_json(&[
        arg(&proj),
        "inspect",
        "--no-cache",
        "decompile-all",
        "--json",
        "--starts",
        &starts_two,
    ]);
    assert_eq!(bypass["settings"]["cache_used"], false);
    assert_eq!(bypass["metrics"]["cache_hits"], 0);
    assert_eq!(bypass["metrics"]["cache_misses"], 0);
    assert_eq!(bypass["entries"][0]["cache"], "bypass");
    assert_eq!(bypass["entries"][1]["cache"], "bypass");
    assert_eq!(bypass["entries"][0]["text"], cold["entries"][0]["text"]);

    // Analyst rename overlay reflected immediately on warm inspect
    ok(&[
        arg(&proj),
        "edit",
        &snap1,
        "0",
        &arith_va,
        "rename",
        "my_renamed_arith",
    ]);
    let renamed = ok_json(&[
        arg(&proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &arith_va,
    ]);
    assert_eq!(renamed["metrics"]["cache_hits"], 1);
    let iso_ren = ok(&[
        arg(&proj),
        "inspect",
        "pseudocode",
        "--start",
        &arith_va,
        "--c-like",
    ]);
    assert!(
        renamed["entries"][0]["text"]
            .as_str()
            .unwrap()
            .contains("my_renamed_arith")
    );
    assert_eq!(
        norm_nl(renamed["entries"][0]["text"].as_str().unwrap()),
        norm_nl(&iso_ren)
    );

    // Mutated binary import invalidates cache at identical VA
    let _snap2 = parse_snapshot_id(&ok(&[arg(&bin2), "import", arg(&proj)]));
    let mutated = ok_json(&[
        arg(&proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &arith_va,
    ]);
    let raw_mut = ok_json(&[arg(&bin2), "decompile-all", "--json", "--starts", &arith_va]);
    assert_eq!(mutated["metrics"]["cache_misses"], 1);
    assert_eq!(mutated["entries"][0]["text"], raw_mut["entries"][0]["text"]);
    assert_ne!(mutated["entries"][0]["text"], cold["entries"][0]["text"]);
}

#[test]
fn project_truncation_large_starts_file_and_duplicate_vas() {
    let dir = tempfile::tempdir().unwrap();
    let fx = make_fixture(11);
    let bin = dir.path().join("fx.elf");
    let proj = dir.path().join("proj.revium");
    fs::write(&bin, &fx.bytes).unwrap();
    ok(&[arg(&bin), "import", arg(&proj)]);

    let starts_three = format!(
        "{:#x},{:#x},{:#x}",
        fx.va_arith, fx.va_branch, fx.va_partial
    );
    let va_a = format!("{:#x}", fx.va_arith);
    let va_b = format!("{:#x}", fx.va_branch);

    // M4: Project-mode --max-output-bytes truncation emits valid JSON without reply-budget failure
    let proj_trunc = ok_json(&[
        arg(&proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &starts_three,
        "--max-output-bytes",
        "128",
    ]);
    assert_eq!(proj_trunc["schema"], "revium.decompile_all/1");
    assert_eq!(proj_trunc["summary"]["requested"], 3);
    assert_eq!(proj_trunc["summary"]["truncated"], true);
    assert!(proj_trunc["summary"]["processed"].as_u64().unwrap() < 3);

    let bypass_trunc = ok_json(&[
        arg(&proj),
        "inspect",
        "--no-cache",
        "decompile-all",
        "--json",
        "--starts",
        &starts_three,
        "--max-output-bytes",
        "128",
    ]);
    assert_eq!(bypass_trunc["schema"], "revium.decompile_all/1");
    assert_eq!(bypass_trunc["settings"]["cache_used"], false);
    assert_eq!(bypass_trunc["summary"]["requested"], 3);
    assert_eq!(bypass_trunc["summary"]["truncated"], true);
    assert!(bypass_trunc["summary"]["processed"].as_u64().unwrap() < 3);

    // M5: Large valid --starts-file (>100,000 VAs / >1 MiB) with --max-entries 3
    let big_sf = dir.path().join("big_starts.txt");
    let total_vas: usize = 130_000;
    let mut content = String::with_capacity(total_vas * 10);
    for i in 0..total_vas {
        let va = match i % 3 {
            0 => fx.va_arith,
            1 => fx.va_branch,
            _ => fx.va_partial,
        };
        content.push_str(&format!("{va:#x}\n"));
    }
    assert!(
        content.len() > 1024 * 1024,
        "fixture file must exceed 1 MiB"
    );
    fs::write(&big_sf, &content).unwrap();

    for mode_args in [
        vec![arg(&bin), "decompile-all", "--json"],
        vec![arg(&proj), "inspect", "decompile-all", "--json"],
        vec![
            arg(&proj),
            "inspect",
            "--no-cache",
            "decompile-all",
            "--json",
        ],
    ] {
        let mut args = mode_args;
        args.extend(["--starts-file", arg(&big_sf), "--max-entries", "3"]);
        let doc = ok_json(&args);
        assert_eq!(doc["summary"]["requested"], total_vas);
        assert_eq!(doc["summary"]["processed"], 3);
        assert_eq!(doc["summary"]["truncated"], true);
        assert_eq!(doc["entries"][0]["va"], format!("{:#x}", fx.va_arith));
        assert_eq!(doc["entries"][1]["va"], format!("{:#x}", fx.va_branch));
        assert_eq!(doc["entries"][2]["va"], format!("{:#x}", fx.va_partial));
    }

    // Duplicate VAs (--starts A,A) in a fresh project: cold, warm, and mixed A,B,A
    let dup_proj = dir.path().join("dup.revium");
    ok(&[arg(&bin), "import", arg(&dup_proj)]);
    let dup_aa = format!("{va_a},{va_a}");
    let dup_aba = format!("{va_a},{va_b},{va_a}");

    let cold_aa = ok_json(&[
        arg(&dup_proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &dup_aa,
    ]);
    assert_eq!(cold_aa["summary"]["requested"], 2);
    assert_eq!(cold_aa["summary"]["processed"], 2);
    assert_eq!(cold_aa["metrics"]["cache_hits"], 0);
    assert_eq!(cold_aa["metrics"]["cache_misses"], 2);
    assert_eq!(cold_aa["entries"][0]["cache"], "miss");
    assert_eq!(cold_aa["entries"][1]["cache"], "miss");
    assert_eq!(cold_aa["entries"][0]["text"], cold_aa["entries"][1]["text"]);

    let warm_aa = ok_json(&[
        arg(&dup_proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &dup_aa,
    ]);
    assert_eq!(warm_aa["metrics"]["cache_hits"], 2);
    assert_eq!(warm_aa["metrics"]["cache_misses"], 0);
    assert_eq!(warm_aa["entries"][0]["cache"], "hit");
    assert_eq!(warm_aa["entries"][1]["cache"], "hit");
    assert_eq!(warm_aa["entries"][0]["text"], cold_aa["entries"][0]["text"]);
    assert_eq!(warm_aa["entries"][1]["text"], cold_aa["entries"][1]["text"]);

    let mixed_aba = ok_json(&[
        arg(&dup_proj),
        "inspect",
        "decompile-all",
        "--json",
        "--starts",
        &dup_aba,
    ]);
    assert_eq!(mixed_aba["metrics"]["cache_hits"], 2);
    assert_eq!(mixed_aba["metrics"]["cache_misses"], 1);
    assert_eq!(mixed_aba["entries"][0]["cache"], "hit");
    assert_eq!(mixed_aba["entries"][1]["cache"], "miss");
    assert_eq!(mixed_aba["entries"][2]["cache"], "hit");
    assert_eq!(
        mixed_aba["entries"][0]["text"],
        mixed_aba["entries"][2]["text"]
    );
}
