//! End-to-end pure-Rust CLI, SQLite v5 cache, budget isolation, partial listing,
//! and live stdio MCP parity tests for R4.18.7.
use revium_analysis::semantics::ANALYSIS_VERSION;
use revium_project::{CacheKey, Project, SCHEMA, hash_hex};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const ELF_BASE: u64 = 0x40_0000;
const ELF_TEXT_OFF: usize = 0x1000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x1000;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_revium"))
        .args(args)
        .output()
        .unwrap()
}

fn ok_full(args: &[&str]) -> (String, String) {
    let out = run(args);
    assert!(
        out.status.success(),
        "command failed: {args:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn ok(args: &[&str]) -> String {
    ok_full(args).0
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

/// Build a minimal ELF64 executable containing `code` at `ELF_TEXT_VA`.
fn build_elf64(code: &[u8]) -> Vec<u8> {
    assert!(code.len() <= 0x800);
    let shoff = 0x2200usize;
    let mut b = vec![0u8; shoff + 3 * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, ELF_TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [(52, 64), (54, 56), (56, 1), (58, 64), (60, 3), (62, 2)] {
        put16(&mut b, at, v);
    }
    let at = 64;
    put32(&mut b, at, 1);
    put32(&mut b, at + 4, 5);
    put64(&mut b, at + 8, ELF_TEXT_OFF as u64);
    put64(&mut b, at + 16, ELF_TEXT_VA);
    put64(&mut b, at + 24, ELF_TEXT_VA);
    put64(&mut b, at + 32, 0x800);
    put64(&mut b, at + 40, 0x800);
    put64(&mut b, at + 48, 0x1000);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    let shstr = b"\0.text\0.shstrtab\0";
    b[0x2000..0x2000 + shstr.len()].copy_from_slice(shstr);
    for (i, (name, ty, fl, va, off, sz)) in [
        (
            1u32,
            1u32,
            6u64,
            ELF_TEXT_VA,
            ELF_TEXT_OFF as u64,
            code.len() as u64,
        ),
        (7, 3, 0, 0, 0x2000, shstr.len() as u64),
    ]
    .into_iter()
    .enumerate()
    {
        let sat = shoff + (i + 1) * 64;
        put32(&mut b, sat, name);
        put32(&mut b, sat + 4, ty);
        put64(&mut b, sat + 8, fl);
        put64(&mut b, sat + 16, va);
        put64(&mut b, sat + 24, off);
        put64(&mut b, sat + 32, sz);
        put64(&mut b, sat + 48, 8);
    }
    b
}

/// 7-block reducible CFG (chained diamonds) for `--max-blocks 4` isolation testing.
fn seven_block_code() -> Vec<u8> {
    vec![
        // B0 (0..6): eax = edi; if eax == esi goto B2 (11) else B1 (6)
        0x89, 0xf8, // mov eax, edi
        0x39, 0xf0, // cmp eax, esi
        0x74, 0x05, // je +5 -> 11 (B2)
        // B1 (6..11): eax += 1; jmp B3 (14)
        0x83, 0xc0, 0x01, // add eax, 1
        0xeb, 0x03, // jmp +3 -> 14 (B3)
        // B2 (11..14): eax += 2
        0x83, 0xc0, 0x02, // add eax, 2
        // B3 (14..18): if eax == esi goto B5 (23) else B4 (18)
        0x39, 0xf0, // cmp eax, esi
        0x74, 0x05, // je +5 -> 23 (B5)
        // B4 (18..23): eax ^= 3; jmp B6 (26)
        0x83, 0xf0, 0x03, // xor eax, 3
        0xeb, 0x03, // jmp +3 -> 26 (B6)
        // B5 (23..26): eax ^= 5
        0x83, 0xf0, 0x05, // xor eax, 5
        // B6 (26..27): ret
        0xc3,
    ]
}

fn parse_linked_rows(text: &str) -> Vec<String> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end();
        let Some((lhs, rhs)) = trimmed.split_once("  ") else {
            continue;
        };
        let lhs_ok = lhs.split(',').all(|part| part.trim().starts_with("0x"));
        if lhs_ok && !rhs.trim().is_empty() {
            rows.push(rhs.trim().to_owned());
        }
    }
    rows
}

#[test]
fn sqlite_v5_cache_version_17_stale_16_miss_and_no_cache_parity() {
    assert_eq!(SCHEMA, 5);
    assert_eq!(ANALYSIS_VERSION, 23);

    let dir = tempfile::tempdir().unwrap();
    let code = [0x89, 0xf8, 0xc3]; // mov eax, edi; ret
    let fixture = dir.path().join("cache_r4187.elf");
    let db = dir.path().join("cache_r4187.revium");
    fs::write(&fixture, build_elf64(&code)).unwrap();

    ok(&[arg(&fixture), "import", arg(&db)]);
    let va_hex = format!("{ELF_TEXT_VA:#x}");

    // Seed a stale analysis_version = 16 entry matching the exact default explain key.
    {
        let mut proj = Project::open(&db).unwrap();
        let meta = proj.load_meta(None).unwrap();
        let recipe_hash =
            hash_hex(format!("recipe={}|loader=v1", meta.manifest.recipe_str()).as_bytes());
        let flags_hash = hash_hex(b"local=false|effects=false|json=true");
        let stale_key = CacheKey {
            input_sha256: meta.manifest.artifact.clone(),
            debug_sha256: String::new(),
            recipe_hash,
            analysis_version: 16,
            schema_version: SCHEMA,
            query_kind: "explain".into(),
            scope: va_hex.clone(),
            flags_hash,
        };
        proj.cache_put(&stale_key, br#"{"stale":true}"#).unwrap();
    }

    let (cold_out, cold_err) = ok_full(&[
        "--stats",
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &va_hex,
        "--json",
    ]);
    assert!(
        cold_err.contains("cache=miss"),
        "expected stale version 16 to miss:\n{cold_err}"
    );
    assert!(!cold_out.contains("\"stale\""));

    let (warm_out, warm_err) = ok_full(&[
        "--stats",
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &va_hex,
        "--json",
    ]);
    assert!(warm_err.contains("cache=hit"), "expected hit:\n{warm_err}");

    let (nc_out, nc_err) = ok_full(&[
        "--stats",
        arg(&db),
        "inspect",
        "--no-cache",
        "explain",
        "--start",
        &va_hex,
        "--json",
    ]);
    assert!(
        nc_err.contains("cache=bypass"),
        "expected bypass:\n{nc_err}"
    );
    assert_eq!(warm_out, nc_out);
    assert_eq!(cold_out, nc_out);
}

#[test]
fn explain_max_blocks_budget_is_isolated_from_default_cache() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("budget_r4187.elf");
    let db = dir.path().join("budget_r4187.revium");
    fs::write(&fixture, build_elf64(&seven_block_code())).unwrap();

    ok(&[arg(&fixture), "import", arg(&db)]);
    let va_hex = format!("{ELF_TEXT_VA:#x}");

    let limited: Value = serde_json::from_str(&ok(&[
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &va_hex,
        "--max-blocks",
        "4",
        "--json",
    ]))
    .unwrap();
    assert!(
        limited["flow"].get("Partial").is_some(),
        "expected --max-blocks 4 to return Partial: {}",
        limited["flow"]
    );
    let sites = limited["partial_pseudocode"]["unresolved_sites"]
        .as_array()
        .expect("expected unresolved_sites");
    assert!(
        sites.iter().any(|s| s["kind"] == "region_budget"),
        "expected region_budget barrier: {sites:?}"
    );

    // Default run immediately after MUST be Ready (no cache pollution from --max-blocks 4).
    let default_rep: Value = serde_json::from_str(&ok(&[
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &va_hex,
        "--json",
    ]))
    .unwrap();
    assert!(
        default_rep["flow"].get("Ready").is_some(),
        "default explain must be Ready (no cache pollution): {}",
        default_rep["flow"]
    );
    assert!(default_rep.get("partial_pseudocode").is_none());

    // S5: explicit default budget (--max-blocks 512) shares default cache key.
    let (def_out, def_err) = ok_full(&[
        "--stats",
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &va_hex,
        "--max-blocks",
        "512",
        "--json",
    ]);
    assert!(
        def_err.contains("cache=hit"),
        "expected --max-blocks 512 to hit default cache key:\n{def_err}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&def_out).unwrap(),
        default_rep
    );
}

#[test]
fn cached_cancelled_report_is_evicted_and_recomputed() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("cancel_cache_r4187.elf");
    let db = dir.path().join("cancel_cache_r4187.revium");
    fs::write(&fixture, build_elf64(&[0x89, 0xf8, 0xc3])).unwrap();

    ok(&[arg(&fixture), "import", arg(&db)]);
    let va_hex = format!("{ELF_TEXT_VA:#x}");

    // Seed a valid-shape cancelled Report into the default cache key.
    let mut rep: Value = serde_json::from_str(&ok(&[
        arg(&db),
        "inspect",
        "--no-cache",
        "explain",
        "--start",
        &va_hex,
        "--json",
    ]))
    .unwrap();
    rep["flow"] = serde_json::json!({"Partial": "analysis cancelled"});
    let cancelled_bytes = serde_json::to_vec(&rep).unwrap();
    {
        let mut proj = Project::open(&db).unwrap();
        let meta = proj.load_meta(None).unwrap();
        let recipe_hash =
            hash_hex(format!("recipe={}|loader=v1", meta.manifest.recipe_str()).as_bytes());
        let flags_hash = hash_hex(b"local=false|effects=false|json=true");
        let key = CacheKey {
            input_sha256: meta.manifest.artifact.clone(),
            debug_sha256: String::new(),
            recipe_hash,
            analysis_version: ANALYSIS_VERSION,
            schema_version: SCHEMA,
            query_kind: "explain".into(),
            scope: va_hex.clone(),
            flags_hash,
        };
        proj.cache_put(&key, &cancelled_bytes).unwrap();
    }

    let (out, err) = ok_full(&[
        "--stats",
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &va_hex,
        "--json",
    ]);
    assert!(
        err.contains("cache=corrupt"),
        "expected cached cancelled report to be rejected as corrupt:\n{err}"
    );
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert!(
        parsed["flow"].get("Ready").is_some(),
        "expected fresh Ready report after evicting cancelled cache entry: {}",
        parsed["flow"]
    );
}

#[test]
fn pseudocode_partial_vs_clike_on_partial_function() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("partial_cli.elf");
    // mov eax, edi; cpuid; ret
    fs::write(&fixture, build_elf64(&[0x89, 0xf8, 0x0f, 0xa2, 0xc3])).unwrap();
    let va_hex = format!("{ELF_TEXT_VA:#x}");

    let with_partial = ok(&[arg(&fixture), "pseudocode", "--start", &va_hex, "--partial"]);
    assert!(with_partial.contains("Partial analysis"), "{with_partial}");
    assert!(
        with_partial.contains("Partial block listing"),
        "{with_partial}"
    );
    assert!(
        !with_partial.contains("C-like pseudocode") && !with_partial.contains("uint32_t sub_"),
        "{with_partial}"
    );
    assert!(
        !parse_linked_rows(&with_partial).is_empty(),
        "expected source-linked rows in --partial output:\n{with_partial}"
    );

    let with_clike = ok(&[arg(&fixture), "pseudocode", "--start", &va_hex, "--c-like"]);
    assert!(with_clike.contains("Partial analysis"), "{with_clike}");
    assert!(
        !with_clike.contains("Partial block listing"),
        "plain --c-like must not emit partial block listing:\n{with_clike}"
    );
    assert!(
        !with_clike.contains("C-like pseudocode") && !with_clike.contains("uint32_t sub_"),
        "{with_clike}"
    );
}

#[cfg(feature = "extensions")]
#[test]
fn mcp_ready_and_partial_pseudocode_parity_r4187() {
    use revium_view::digest;
    use serde_json::json;
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let dir = tempfile::tempdir().unwrap();

    // 1. Ready function parity
    let ready_elf = dir.path().join("mcp_ready.elf");
    let ready_db = dir.path().join("mcp_ready.revium");
    let ready_view = dir.path().join("mcp_ready.view");
    fs::write(&ready_elf, build_elf64(&[0x89, 0xf8, 0xc3])).unwrap();
    let ready_snap = ok(&[arg(&ready_elf), "import", arg(&ready_db)])
        .lines()
        .find_map(|l| l.trim().strip_prefix("Snapshot "))
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .to_owned();
    let va_hex = format!("{ELF_TEXT_VA:#x}");

    let cli_ready = parse_linked_rows(&ok(&[
        arg(&ready_db),
        "inspect",
        "pseudocode",
        "--start",
        &va_hex,
        "--c-like",
    ]));
    assert!(!cli_ready.is_empty());

    ok(&[
        arg(&ready_db),
        "prepare",
        arg(&ready_view),
        "--start",
        &va_hex,
        "--c-like",
    ]);
    let grant = digest(&fs::read(&ready_view).unwrap());

    let call_mcp = |view: &Path, grant: &str, snap: &str, reps: &[&str]| -> Vec<Value> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
            .args([arg(view), "mcp", "--grant", grant, "--ttl", "60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut rpc = |msg: Value, stdin: &mut std::process::ChildStdin| -> Value {
            writeln!(stdin, "{msg}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            assert!(stdout.read_line(&mut line).unwrap() > 0);
            serde_json::from_str(&line).unwrap()
        };
        rpc(
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"r4187","version":"1"}}}),
            &mut stdin,
        );
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        stdin.flush().unwrap();
        let desc = rpc(
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"describe_view","arguments":{}}}),
            &mut stdin,
        );
        let view_id = desc["result"]["structuredContent"]["view"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut replies = Vec::new();
        for (i, rep) in reps.iter().enumerate() {
            replies.push(rpc(
                json!({"jsonrpc":"2.0","id":3 + i,"method":"tools/call","params":{"name":"get_listing","arguments":{"view":view_id,"snapshot":snap,"representation":rep,"limit":100}}}),
                &mut stdin,
            )["result"]
                .clone());
        }
        drop(stdin);
        assert!(child.wait().unwrap().success());
        replies
    };

    let ready_replies = call_mcp(&ready_view, &grant, &ready_snap, &["pseudocode"]);
    assert_ne!(ready_replies[0]["isError"], true);
    let mcp_ready: Vec<String> = ready_replies[0]["structuredContent"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["text"].as_str().map(|t| t.trim().to_owned()))
        .collect();
    assert_eq!(mcp_ready, cli_ready);

    // 2. Partial function: pseudocode -> UNSUPPORTED, partial_pseudocode matches CLI --partial
    let partial_elf = dir.path().join("mcp_partial.elf");
    let partial_db = dir.path().join("mcp_partial.revium");
    let partial_view = dir.path().join("mcp_partial.view");
    fs::write(&partial_elf, build_elf64(&[0x89, 0xf8, 0x0f, 0xa2, 0xc3])).unwrap();
    let partial_snap = ok(&[arg(&partial_elf), "import", arg(&partial_db)])
        .lines()
        .find_map(|l| l.trim().strip_prefix("Snapshot "))
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .to_owned();

    let cli_partial_text = ok(&[
        arg(&partial_db),
        "inspect",
        "pseudocode",
        "--start",
        &va_hex,
        "--partial",
    ]);
    let cli_partial = parse_linked_rows(&cli_partial_text);
    assert!(!cli_partial.is_empty(), "{cli_partial_text}");

    ok(&[
        arg(&partial_db),
        "prepare",
        arg(&partial_view),
        "--start",
        &va_hex,
        "--c-like",
    ]);
    let p_grant = digest(&fs::read(&partial_view).unwrap());

    let replies = call_mcp(
        &partial_view,
        &p_grant,
        &partial_snap,
        &["pseudocode", "partial_pseudocode"],
    );
    assert_eq!(replies[0]["isError"], true);
    assert!(
        replies[0].to_string().contains("UNSUPPORTED"),
        "expected UNSUPPORTED on Partial pseudocode request: {}",
        replies[0]
    );
    assert_ne!(replies[1]["isError"], true, "{}", replies[1]);
    let recs = replies[1]["structuredContent"]["records"]
        .as_array()
        .unwrap();
    let mcp_partial: Vec<String> = recs
        .iter()
        .map(|r| {
            assert_eq!(r["kind"], "partial_pseudocode");
            assert!(
                !r["parents"].as_array().unwrap().is_empty(),
                "missing parents: {r}"
            );
            r["text"].as_str().unwrap().trim().to_owned()
        })
        .collect();
    assert_eq!(mcp_partial, cli_partial);
}

#[cfg(feature = "extensions")]
#[test]
fn large_partial_view_reserves_partial_pseudocode_under_20k_cap() {
    use revium_analysis::semantics::{
        AnalystOverlay, Flow, FlowDiagnostics, PartialBarrierKind, PartialPseudocode, PartialRow,
        PartialRowKind, PartialRowScope, Report, Span, UnresolvedSite,
    };
    use revium_analysis::structure::{Edge, Kind, Line, Structure};
    use revium_view::View;
    use std::collections::{BTreeMap, BTreeSet};

    let base = 0x40_1000u64;
    let mut lines = BTreeMap::new();
    let mut edges = Vec::new();
    for i in 0..10_500u64 {
        let va = base + i;
        lines.insert(
            va,
            Line {
                va,
                file: i,
                bytes: vec![0x90],
                text: "nop".into(),
                owners: BTreeSet::from([base]),
            },
        );
        edges.push(Edge {
            from: va,
            to: Some(base + ((i + 1) % 10_500)),
            kind: Kind::Next,
        });
    }
    let graph: Structure = serde_json::from_value(serde_json::json!({
        "root": base,
        "functions": {},
        "lines": lines,
        "blocks": [],
        "data": {},
        "edges": edges,
        "gaps": {},
        "symbols": "synthetic",
        "boundaries": {}
    }))
    .unwrap();
    let rows: Vec<PartialRow> = (0..16usize)
        .map(|i| PartialRow {
            indent: usize::from(i > 0),
            text: format!("/* row {i} */"),
            origins: vec![Span {
                va: base + i as u64,
                file: i as u64,
                len: 1,
            }],
            kind: if i == 0 {
                PartialRowKind::BlockHeader
            } else {
                PartialRowKind::Barrier
            },
            scope: PartialRowScope::Root,
        })
        .collect();
    let report = Report {
        graph,
        traces: BTreeMap::new(),
        flow: Flow::Partial("opaque instruction".into()),
        diagnostics: Some(FlowDiagnostics {
            resolved_by: None,
            first: None,
            summary: None,
            abi: None,
        }),
        data_refs: Vec::new(),
        stack_memory: None,
        partial_pseudocode: Some(PartialPseudocode {
            entry: base,
            total_blocks: 1,
            modeled_blocks: 0,
            total_instructions: 10_500,
            modeled_instructions: 0,
            truncated: false,
            unresolved_sites: vec![UnresolvedSite {
                va: Some(base),
                kind: PartialBarrierKind::OpaqueInstruction,
                reason: "opaque".into(),
            }],
            rows,
        }),
    };
    let view = View::project_c_like_with_overlay(
        &report,
        "a".repeat(64),
        1,
        false,
        &AnalystOverlay::default(),
    )
    .unwrap();
    assert!(
        view.records.len() <= 20_000,
        "view exceeded 20k record cap: {}",
        view.records.len()
    );
    let partial_count = view
        .records
        .iter()
        .filter(|r| r.kind == "partial_pseudocode")
        .count();
    assert_eq!(
        partial_count, 16,
        "expected all 16 partial_pseudocode records preserved under 20k cap"
    );
    let encoded = view.encode().unwrap();
    View::decode(&encoded).unwrap();
}
