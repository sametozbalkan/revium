//! End-to-end CLI, batch, SQLite v5 cache, and live stdio MCP tests for R4.18.12
//! ("Selected function first").
use revium_analysis::semantics::ANALYSIS_VERSION;
use revium_core::Va;
use revium_project::{Action, CacheKey, Project, SCHEMA, hash_hex};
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

fn ok_json(args: &[&str]) -> Value {
    serde_json::from_str(&ok(args)).unwrap()
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn norm_nl(s: &str) -> String {
    s.replace("\r\n", "\n")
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

/// Build a minimal ELF64 executable containing up to 0x2800 bytes of `.text`.
fn build_elf64_wide(code: &[u8], entry: u64) -> Vec<u8> {
    assert!(code.len() <= 0x2800);
    let shstr_off = 0x4000usize;
    let shoff = 0x4200usize;
    let mut b = vec![0u8; shoff + 3 * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, entry);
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
    put64(&mut b, at + 32, 0x2800);
    put64(&mut b, at + 40, 0x2800);
    put64(&mut b, at + 48, 0x1000);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    let shstr = b"\0.text\0.shstrtab\0";
    b[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
    for (i, (name, ty, fl, va, off, sz)) in [
        (
            1u32,
            1u32,
            6u64,
            ELF_TEXT_VA,
            ELF_TEXT_OFF as u64,
            code.len() as u64,
        ),
        (7, 3, 0, 0, shstr_off as u64, shstr.len() as u64),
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

/// Lower-address large callee (>260 partial rows) followed by a higher-address
/// caller (`root_va`) that calls the callee and hits `cpuid`.
/// Also includes a tiny Ready function (`ready_va`) for additive-field parity.
fn build_caller_above_large_callee() -> (Vec<u8>, u64, u64) {
    let mut code = Vec::new();

    // Large callee at offset 0 (ELF_TEXT_VA): 90 chained conditional blocks (~350+ partial rows).
    for _ in 0..90 {
        code.extend_from_slice(&[
            0x83, 0xc0, 0x01, // add eax, 1
            0x39, 0xf0, // cmp eax, esi
            0x74, 0x03, // je +3 (skip next add)
            0x83, 0xc0, 0x02, // add eax, 2
        ]);
    }
    code.extend_from_slice(&[0x0f, 0xa2, 0xc3]); // cpuid; ret

    // Caller at higher VA: calls lower-address callee, hits cpuid, returns.
    while code.len() % 16 != 0 {
        code.push(0x90);
    }
    let root_off = code.len();
    let root_va = ELF_TEXT_VA + root_off as u64;
    let rel_callee = (0i64 - (root_off as i64 + 5)) as i32;
    code.push(0xe8); // call rel32 -> ELF_TEXT_VA
    code.extend_from_slice(&rel_callee.to_le_bytes());
    code.extend_from_slice(&[0x89, 0xf8]); // mov eax, edi
    code.extend_from_slice(&[0x0f, 0xa2]); // cpuid (root-owned opaque stop)
    code.push(0xc3); // ret

    // Tiny Ready function after root.
    while code.len() % 16 != 0 {
        code.push(0x90);
    }
    let ready_va = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0x89, 0xf8, 0xc3]); // mov eax, edi; ret

    (build_elf64_wide(&code, root_va), root_va, ready_va)
}

#[test]
fn cli_and_batch_partial_notice_and_root_first_ordering() {
    assert_eq!(ANALYSIS_VERSION, 22);

    let dir = tempfile::tempdir().unwrap();
    let (elf_bytes, root_va, ready_va) = build_caller_above_large_callee();
    let elf = dir.path().join("caller_above_callee.elf");
    fs::write(&elf, elf_bytes).unwrap();

    let root_hex = format!("{root_va:#x}");
    let ready_hex = format!("{ready_va:#x}");
    let entry_header = format!("block_{root_va:x}:");

    let cli_text = ok(&[
        arg(&elf),
        "pseudocode",
        "--start",
        &root_hex,
        "--c-like",
        "--partial",
    ]);
    let (_, partial_body) = cli_text
        .split_once("Partial block listing")
        .expect("expected Partial block listing header");
    let lines: Vec<&str> = partial_body
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(!lines.is_empty(), "{cli_text}");

    let header_pos = lines
        .iter()
        .position(|l| l.contains(&entry_header))
        .unwrap_or_else(|| panic!("missing root entry header {entry_header} in:\n{partial_body}"));
    assert!(
        header_pos < 25,
        "root entry header must appear in first 25 partial rows (got {header_pos}):\n{partial_body}"
    );

    let notice_line = lines
        .iter()
        .find(|l| l.contains("truncated"))
        .unwrap_or_else(|| panic!("expected truncation notice in:\n{partial_body}"));
    assert!(
        notice_line.starts_with("- "),
        "notice line must use '-' instead of forged root VA: {notice_line:?}"
    );
    assert!(
        !notice_line.contains(&root_hex),
        "notice line must never forge root VA: {notice_line:?}"
    );

    let batch = ok_json(&[
        arg(&elf),
        "decompile-all",
        "--json",
        "--starts",
        &format!("{root_hex},{ready_hex}"),
        "--mode",
        "c-like",
        "--partial",
    ]);
    assert_eq!(batch["analysis_version"], ANALYSIS_VERSION);

    let partial_entry = &batch["entries"][0];
    assert_eq!(partial_entry["va"], root_hex);
    assert_eq!(partial_entry["status"], "partial");
    assert_eq!(
        norm_nl(partial_entry["partial_text"].as_str().unwrap()),
        norm_nl(
            partial_body
                .trim_start_matches(['\r', '\n'])
                .trim_end_matches('\n')
        )
    );
    let prows = partial_entry["partial_rows"]
        .as_array()
        .expect("expected partial_rows");
    assert!(
        prows
            .iter()
            .take(25)
            .any(|r| r["text"].as_str().is_some_and(|t| t == entry_header)),
        "root entry header missing from first 25 batch partial_rows"
    );
    let notice_row = prows
        .iter()
        .find(|r| r["kind"] == "notice")
        .unwrap_or_else(|| panic!("expected kind=notice row in batch partial_rows: {prows:?}"));
    assert_eq!(notice_row["scope"], "notice");
    assert_eq!(notice_row["origins"], serde_json::json!([]));

    // Ready entry rows must NOT gain kind/scope keys.
    let ready_entry = &batch["entries"][1];
    assert_eq!(ready_entry["status"], "ready");
    for r in ready_entry["rows"].as_array().unwrap() {
        assert!(r.get("kind").is_none(), "Ready row should omit kind: {r}");
        assert!(r.get("scope").is_none(), "Ready row should omit scope: {r}");
    }
}

#[test]
fn stale_v20_cache_misses_under_v21_while_preserving_edits_and_views() {
    #[cfg(feature = "extensions")]
    use revium_view::{Session, View, digest};

    assert_eq!(SCHEMA, 5);
    assert_eq!(ANALYSIS_VERSION, 22);

    let dir = tempfile::tempdir().unwrap();
    let (elf_bytes, root_va, _ready_va) = build_caller_above_large_callee();
    let elf = dir.path().join("cache_v21.elf");
    let db = dir.path().join("cache_v21.revium");
    fs::write(&elf, elf_bytes).unwrap();

    let import_out = ok(&[arg(&elf), "import", arg(&db)]);
    let snap = import_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Snapshot "))
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .to_owned();
    let root_hex = format!("{root_va:#x}");

    // Save analyst rename & annotation and seed a stale analysis_version = 20 cache row.
    {
        let mut proj = Project::open(&db).unwrap();
        let meta = proj.load_meta(None).unwrap();
        let rev = proj.journal_meta(&meta).unwrap().revision;
        proj.edit(&snap, rev, Va(root_va), Action::Rename("caller_fn".into()))
            .unwrap();
        let rev2 = proj.journal_meta(&meta).unwrap().revision;
        proj.edit(
            &snap,
            rev2,
            Va(root_va),
            Action::Annotate("kept note".into()),
        )
        .unwrap();

        let recipe_hash =
            hash_hex(format!("recipe={}|loader=v1", meta.manifest.recipe_str()).as_bytes());
        let flags_hash = hash_hex(b"local=false|effects=false|json=true");
        let stale_key = CacheKey {
            input_sha256: meta.manifest.artifact.clone(),
            debug_sha256: String::new(),
            recipe_hash,
            analysis_version: 20,
            schema_version: SCHEMA,
            query_kind: "explain".into(),
            scope: root_hex.clone(),
            flags_hash,
        };
        proj.cache_put(&stale_key, br#"{"stale_v20":true}"#)
            .unwrap();
    }

    // Prepare a granted view before cache recomputation to verify immutable views survive.
    #[cfg(feature = "extensions")]
    let (view_bytes, view_digest) = {
        let view_path = dir.path().join("prior.view");
        ok(&[
            arg(&db),
            "prepare",
            arg(&view_path),
            "--start",
            &root_hex,
            "--c-like",
        ]);
        let bytes = fs::read(&view_path).unwrap();
        let d = digest(&bytes);
        (bytes, d)
    };

    // Cold v21 run MUST miss the stale v20 cache row.
    let (cold_out, cold_err) = ok_full(&[
        "--stats",
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &root_hex,
        "--json",
    ]);
    assert!(
        cold_err.contains("cache=miss"),
        "expected miss:\n{cold_err}"
    );
    let cold_doc: Value = serde_json::from_str(&cold_out).unwrap();
    assert!(cold_doc.get("stale_v20").is_none());
    assert_eq!(cold_doc["partial_pseudocode"]["entry"], root_va);

    // Warm v21 run MUST hit and match exactly.
    let (warm_out, warm_err) = ok_full(&[
        "--stats",
        arg(&db),
        "inspect",
        "explain",
        "--start",
        &root_hex,
        "--json",
    ]);
    assert!(warm_err.contains("cache=hit"), "expected hit:\n{warm_err}");
    assert_eq!(warm_out, cold_out);

    // Verify analyst edits & journal remain preserved.
    let proj = Project::open(&db).unwrap();
    let meta = proj.load_meta(None).unwrap();
    let journal = proj.journal_meta(&meta).unwrap();
    assert_eq!(
        journal.labels.get(&root_va).map(String::as_str),
        Some("caller_fn")
    );
    assert_eq!(
        journal.fields.get(&root_va).map(String::as_str),
        Some("kept note")
    );

    // Verify previously granted view remains decodable and grant-valid.
    #[cfg(feature = "extensions")]
    {
        View::decode(&view_bytes).unwrap();
        Session::open(&view_bytes, &view_digest, 60).unwrap();
    }
}

#[cfg(feature = "extensions")]
#[test]
fn mcp_live_stdio_partial_notice_diagnostics_and_cross_page_parents() {
    use revium_view::digest;
    use serde_json::json;
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let dir = tempfile::tempdir().unwrap();
    let (elf_bytes, root_va, _ready_va) = build_caller_above_large_callee();
    let elf = dir.path().join("mcp_r41812.elf");
    let db = dir.path().join("mcp_r41812.revium");
    let view_path = dir.path().join("mcp_r41812.view");
    fs::write(&elf, elf_bytes).unwrap();

    let snap = ok(&[arg(&elf), "import", arg(&db)])
        .lines()
        .find_map(|l| l.trim().strip_prefix("Snapshot "))
        .and_then(|s| s.split_whitespace().next())
        .unwrap()
        .to_owned();
    let root_hex = format!("{root_va:#x}");
    let entry_header = format!("block_{root_va:x}:");

    ok(&[
        arg(&db),
        "prepare",
        arg(&view_path),
        "--start",
        &root_hex,
        "--c-like",
    ]);
    let grant = digest(&fs::read(&view_path).unwrap());

    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .args([arg(&view_path), "mcp", "--grant", &grant, "--ttl", "60"])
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
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"r41812","version":"1"}}}),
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
    )["result"]["structuredContent"]
        .clone();
    let view_id = desc["view"].as_str().unwrap().to_owned();
    assert!(
        desc["coverage"].as_str().unwrap().contains("(truncated)"),
        "expected (truncated) in coverage: {}",
        desc["coverage"]
    );

    // Walk all pages of partial_pseudocode with limit=100 and verify every parent resolves.
    let mut cursor = Value::Null;
    let mut next_id = 3u64;
    let mut pages = 0usize;
    let mut all_partial = Vec::new();
    loop {
        let mut args = json!({"view": view_id, "snapshot": snap, "representation": "partial_pseudocode", "limit": 100});
        if !cursor.is_null() {
            args["cursor"] = cursor;
        }
        let reply = rpc(
            json!({"jsonrpc":"2.0","id":next_id,"method":"tools/call","params":{"name":"get_listing","arguments":args}}),
            &mut stdin,
        )["result"]
            .clone();
        next_id += 1;
        assert_ne!(reply["isError"], true, "{reply}");
        let page = &reply["structuredContent"];
        pages += 1;
        for r in page["records"].as_array().unwrap() {
            assert_eq!(r["kind"], "partial_pseudocode");
            let parents = r["parents"].as_array().unwrap();
            assert!(!parents.is_empty(), "partial row missing parents: {r}");
            // Resolve first parent of each row across pages.
            let p = parents[0].as_str().unwrap();
            let ev = rpc(
                json!({"jsonrpc":"2.0","id":next_id,"method":"tools/call","params":{"name":"get_evidence","arguments":{"view":view_id,"snapshot":snap,"fact":p}}}),
                &mut stdin,
            )["result"]
                .clone();
            next_id += 1;
            assert_ne!(ev["isError"], true, "failed to resolve parent {p}: {ev}");
            all_partial.push(r.clone());
        }
        if !page["truncated"].as_bool().unwrap() {
            break;
        }
        cursor = page["next_cursor"].clone();
    }
    assert!(pages >= 2, "expected multiple pages, got {pages}");
    assert!(
        all_partial
            .iter()
            .take(25)
            .any(|r| r["text"].as_str().is_some_and(|t| t.trim() == entry_header)),
        "root entry header missing from first 25 MCP partial_pseudocode rows"
    );

    // Notices must be separated as partial_notice with empty va & parents.
    let notices = rpc(
        json!({"jsonrpc":"2.0","id":next_id,"method":"tools/call","params":{"name":"list_entities","arguments":{"view":view_id,"snapshot":snap,"kind":"partial_notice"}}}),
        &mut stdin,
    )["result"]["structuredContent"]["records"]
        .clone();
    next_id += 1;
    let nrecs = notices.as_array().unwrap();
    assert!(!nrecs.is_empty(), "expected partial_notice record");
    for n in nrecs {
        assert_eq!(n["va"], "");
        assert_eq!(n["parents"], json!([]));
    }

    // Diagnostics must be projected separately as kind="diagnostic".
    let diags = rpc(
        json!({"jsonrpc":"2.0","id":next_id,"method":"tools/call","params":{"name":"list_entities","arguments":{"view":view_id,"snapshot":snap,"kind":"diagnostic"}}}),
        &mut stdin,
    )["result"]["structuredContent"]["records"]
        .clone();
    next_id += 1;
    assert!(
        !diags.as_array().unwrap().is_empty(),
        "expected diagnostic records"
    );

    // Negative test: wrong snapshot must return OUT_OF_SCOPE.
    let denied = rpc(
        json!({"jsonrpc":"2.0","id":next_id,"method":"tools/call","params":{"name":"get_listing","arguments":{"view":view_id,"snapshot":"0".repeat(64),"representation":"partial_pseudocode"}}}),
        &mut stdin,
    )["result"]
        .clone();
    assert_eq!(denied["isError"], true);
    assert!(denied.to_string().contains("OUT_OF_SCOPE"), "{denied}");

    drop(stdin);
    assert!(child.wait().unwrap().success());
}
