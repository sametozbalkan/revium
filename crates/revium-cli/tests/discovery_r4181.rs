use revium_analysis::{Image, functions::DiscoveryBudget, structure::ExpansionBudget};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const CODE_FILE: usize = 0x1000;
const CODE_VA: u64 = 0x401000;
const META_FILE: usize = 0x4000;
const META_VA: u64 = 0x404000;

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
        "command failed: {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn put32(b: &mut [u8], at: usize, value: u32) {
    b[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, value: u64) {
    b[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn delta(b: &mut [u8], at: usize, target: u64, base: u64) {
    let offset = i32::try_from(target as i64 - base as i64).unwrap();
    b[at..at + 4].copy_from_slice(&offset.to_le_bytes());
}

fn phdr(b: &mut [u8], index: usize, kind: u32, flags: u32, file: usize, va: u64, len: u64) {
    let at = 64 + index * 56;
    put32(b, at, kind);
    put32(b, at + 4, flags);
    put64(b, at + 8, file as u64);
    put64(b, at + 16, va);
    put64(b, at + 32, len);
    put64(b, at + 40, len);
    put64(b, at + 48, 1);
}

/// Builds a stripped ELF64 with `fn_count` valid functions described by `PT_GNU_EH_FRAME`
/// plus one duplicate FDE row for the entry point (`duplicate_starts >= 1`).
fn build_eh_frame_elf(fn_count: usize) -> Vec<u8> {
    assert!((2..=700).contains(&fn_count));
    let fde_rows = fn_count + 1;
    let hdr_len = 12 + fde_rows * 8;
    let cie_off = (hdr_len + 0x3f) & !0x3f;
    let fde_base = cie_off + 20;
    let meta_len = (fde_base + fde_rows * 20 + 0xff) & !0xff;
    let code_len = 0x3000usize;
    let mut b = vec![0u8; META_FILE + meta_len];

    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]); // ET_EXEC, EM_X86_64.
    put32(&mut b, 20, 1);
    put64(&mut b, 24, CODE_VA);
    put64(&mut b, 32, 64);
    b[52..58].copy_from_slice(&[64, 0, 56, 0, 3, 0]);

    // PT_LOAD (RX), PT_LOAD (R), PT_GNU_EH_FRAME (R).
    phdr(&mut b, 0, 1, 5, CODE_FILE, CODE_VA, code_len as u64);
    phdr(&mut b, 1, 1, 4, META_FILE, META_VA, meta_len as u64);
    phdr(
        &mut b,
        2,
        0x6474_e550,
        4,
        META_FILE,
        META_VA,
        hdr_len as u64,
    );

    // Function 0 calls function 1 (at +16), then returns.
    b[CODE_FILE..CODE_FILE + 6].copy_from_slice(&[0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]);
    for i in 1..fn_count {
        b[CODE_FILE + i * 16] = 0xc3;
    }

    let meta = &mut b[META_FILE..];
    meta[..4].copy_from_slice(&[1, 0x1b, 0x03, 0x3b]);
    delta(meta, 4, META_VA + cie_off as u64, META_VA + 4);
    put32(meta, 8, fde_rows as u32);
    meta[cie_off..cie_off + 20].copy_from_slice(&[
        16, 0, 0, 0, // CIE length.
        0, 0, 0, 0, // CIE ID.
        1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0, 0, 0,
    ]);

    let entries = std::iter::once((CODE_VA, 6u32)).chain(
        (0..fn_count).map(|i| (CODE_VA + (i as u64) * 16, if i == 0 { 6u32 } else { 1u32 })),
    );
    for (row, (start, len)) in entries.enumerate() {
        let fde = fde_base + row * 20;
        delta(meta, 12 + 8 * row, start, META_VA);
        delta(meta, 16 + 8 * row, META_VA + fde as u64, META_VA);
        put32(meta, fde, 16);
        put32(meta, fde + 4, (fde + 4 - cie_off) as u32);
        delta(meta, fde + 8, start, META_VA + (fde + 8) as u64);
        put32(meta, fde + 12, len);
    }
    b
}

/// Builds a stripped ELF64 with a chain of `chain_len` functions, each containing
/// `nops` NOP instructions followed by a direct `call` to the next function and `ret`.
fn build_call_chain_elf(chain_len: usize, nops: usize) -> Vec<u8> {
    let stride = 0x40usize;
    let code_len = 0x1000usize;
    let mut b = vec![0u8; CODE_FILE + code_len];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, CODE_VA);
    put64(&mut b, 32, 64);
    b[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
    phdr(&mut b, 0, 1, 5, CODE_FILE, CODE_VA, code_len as u64);

    for i in 0..chain_len {
        let off = CODE_FILE + i * stride;
        for j in 0..nops {
            b[off + j] = 0x90; // nop
        }
        let mut cur = off + nops;
        if i + 1 < chain_len {
            let next_fn = CODE_FILE + (i + 1) * stride;
            let rel = i32::try_from(next_fn as i64 - (cur + 5) as i64).unwrap();
            b[cur] = 0xe8;
            b[cur + 1..cur + 5].copy_from_slice(&rel.to_le_bytes());
            cur += 5;
        }
        b[cur] = 0xc3; // ret
    }
    b
}

#[test]
fn cli_functions_paginates_cleanly_beyond_512_with_metadata_and_dedup() {
    const FN_COUNT: usize = 560;
    let dir = tempfile::tempdir().unwrap();
    let elf_path = dir.path().join("many_eh.elf");
    fs::write(&elf_path, build_eh_frame_elf(FN_COUNT)).unwrap();

    let full: Value = serde_json::from_str(&ok(&[arg(&elf_path), "functions", "--json"])).unwrap();
    assert_eq!(full["total"], FN_COUNT);
    assert_eq!(full["truncated"], false);
    assert!(full["duplicate_starts"].as_u64().unwrap() >= 1);
    let expected_vas: Vec<u64> = full["rows"]
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.parse::<u64>().unwrap())
        .collect();
    assert_eq!(expected_vas.len(), FN_COUNT);
    assert!(expected_vas.len() > 512);
    assert!(
        full["rows"][format!("{CODE_VA}")]["unwind_end"]
            .as_u64()
            .is_some()
    );

    let mut seen = Vec::new();
    let mut after: Option<u64> = None;
    let mut pages = 0usize;
    loop {
        let after_str = after.map(|v| format!("{v:#x}"));
        let mut args = vec![arg(&elf_path), "functions", "--json", "--limit", "200"];
        if let Some(ref cursor) = after_str {
            args.push("--after");
            args.push(cursor);
        }
        let page: Value = serde_json::from_str(&ok(&args)).unwrap();
        assert_eq!(page["total"], FN_COUNT);
        assert_eq!(page["truncated"], false);
        assert!(page["duplicate_starts"].as_u64().unwrap() >= 1);
        pages += 1;
        let rows = page["rows"].as_object().unwrap();
        assert!(rows.len() <= 200);
        for (k, v) in rows {
            let va = k.parse::<u64>().unwrap();
            if let Some(cursor) = after {
                assert!(va > cursor, "page cursor not strictly increasing");
            }
            assert!(v["unwind_end"].as_u64().is_some());
            seen.push(va);
        }
        match page["next_after"].as_u64() {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert!(pages >= 3);
    assert_eq!(seen, expected_vas);

    // Filter by evidence kind.
    let filtered: Value = serde_json::from_str(&ok(&[
        arg(&elf_path),
        "functions",
        "--json",
        "--evidence",
        "ELF unwind start",
    ]))
    .unwrap();
    assert_eq!(filtered["total"], FN_COUNT);
    assert_eq!(filtered["rows"].as_object().unwrap().len(), FN_COUNT);

    // Metadata-only discovery skips the entry direct call walk.
    let no_calls: Value =
        serde_json::from_str(&ok(&[arg(&elf_path), "functions", "--json", "--no-calls"])).unwrap();
    assert_eq!(no_calls["total"], FN_COUNT);
    let callee_key = format!("{}", CODE_VA + 16);
    assert!(
        no_calls["rows"][&callee_key]["calls"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !full["rows"][&callee_key]["calls"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn cli_structure_explicit_expansion_budgets_and_local_mode() {
    let dir = tempfile::tempdir().unwrap();
    let elf_path = dir.path().join("chain.elf");
    fs::write(&elf_path, build_call_chain_elf(5, 10)).unwrap();

    // Tight expansion budget falls back to local_only == true.
    let tight: Value = serde_json::from_str(&ok(&[
        arg(&elf_path),
        "structure",
        "--json",
        "--max-lines",
        "20",
    ]))
    .unwrap();
    assert_eq!(tight["local_only"], true);

    // Ultra-tight budget cannot even fit the local function and fails closed.
    let fail = run(&[arg(&elf_path), "structure", "--json", "--max-lines", "2"]);
    assert!(
        !fail.status.success(),
        "expected non-zero exit for --max-lines 2"
    );

    // Explicit --local mode sets local_only == true.
    let local: Value =
        serde_json::from_str(&ok(&[arg(&elf_path), "structure", "--json", "--local"])).unwrap();
    assert_eq!(local["local_only"], true);

    // Sufficient expansion budget expands all 5 functions in the chain.
    let wide: Value = serde_json::from_str(&ok(&[
        arg(&elf_path),
        "structure",
        "--json",
        "--max-lines",
        "256",
    ]))
    .unwrap();
    assert_ne!(wide.get("local_only").and_then(Value::as_bool), Some(true));
    assert!(wide["lines"].as_object().unwrap().len() >= 55);
}

#[cfg(feature = "extensions")]
#[test]
fn project_prepare_functions_and_mcp_pagination() {
    use revium_view::digest;
    use serde_json::json;
    use std::{
        collections::BTreeSet,
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    const FN_COUNT: usize = 560;
    let dir = tempfile::tempdir().unwrap();
    let elf_path = dir.path().join("many_eh.elf");
    let db_path = dir.path().join("project.revium");
    let default_before = dir.path().join("default_before.view");
    let default_after = dir.path().join("default_after.view");
    let fn_view = dir.path().join("functions.view");

    fs::write(&elf_path, build_eh_frame_elf(FN_COUNT)).unwrap();
    ok(&[arg(&elf_path), "import", arg(&db_path)]);

    let inspect_page: Value = serde_json::from_str(&ok(&[
        arg(&db_path),
        "inspect",
        "functions",
        "--limit",
        "100",
        "--json",
    ]))
    .unwrap();
    assert_eq!(inspect_page["total"], FN_COUNT);
    assert_eq!(inspect_page["rows"].as_object().unwrap().len(), 100);
    assert!(inspect_page["next_after"].as_u64().is_some());

    ok(&[arg(&db_path), "prepare", arg(&default_before)]);
    let digest_before = digest(&fs::read(&default_before).unwrap());

    ok(&[
        arg(&db_path),
        "prepare",
        arg(&fn_view),
        "--functions",
        "--limit",
        "150",
    ]);
    let fn_bytes = fs::read(&fn_view).unwrap();
    let fn_grant = digest(&fn_bytes);
    assert_ne!(fn_grant, digest_before);

    ok(&[arg(&db_path), "prepare", arg(&default_after)]);
    assert_eq!(digest(&fs::read(&default_after).unwrap()), digest_before);

    let preview = ok(&[arg(&fn_view), "preview"]);
    assert!(preview.contains(&format!("SHA-256 {fn_grant}")));

    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .args([arg(&fn_view), "mcp", "--grant", &fn_grant])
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

    let init = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "discovery-r4181-test", "version": "1"}
            }
        }),
        &mut stdin,
    );
    assert_eq!(init["id"], 1);
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    let desc = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "describe_view", "arguments": {}}
        }),
        &mut stdin,
    );
    assert_ne!(desc["result"]["isError"], true);
    let snap = desc["result"]["structuredContent"]["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut ids = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut req_id = 3;
    let mut pages = 0usize;
    loop {
        let mut arguments = json!({
            "view": fn_grant,
            "snapshot": snap,
            "kind": "catalog_candidate",
            "limit": 50
        });
        if let Some(ref c) = cursor {
            arguments["cursor"] = json!(c);
        }
        let resp = rpc(
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": "list_entities", "arguments": arguments}
            }),
            &mut stdin,
        );
        req_id += 1;
        pages += 1;
        assert_ne!(resp["result"]["isError"], true);
        let content = &resp["result"]["structuredContent"];
        for rec in content["records"].as_array().unwrap() {
            let id = rec["id"].as_str().unwrap().to_owned();
            assert!(id.starts_with("catalog_fn:"));
            assert_eq!(rec["parents"], json!(["catalog:summary"]));
            assert!(ids.insert(id), "duplicate MCP candidate id");
        }
        match content["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert!(pages >= 3);
    assert_eq!(ids.len(), 150);

    let summary_ev = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": "get_evidence",
                "arguments": {"view": fn_grant, "snapshot": snap, "fact": "catalog:summary"}
            }
        }),
        &mut stdin,
    );
    assert_ne!(summary_ev["result"]["isError"], true);
    let summary_text = summary_ev["result"]["structuredContent"]["records"][0]["text"]
        .as_str()
        .unwrap();
    assert!(summary_text.contains("showing=150"));
    assert!(summary_text.contains(&format!("total={FN_COUNT}")));

    let sample_id = ids.iter().next().unwrap().clone();
    let sample_ev = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": req_id + 1,
            "method": "tools/call",
            "params": {
                "name": "get_evidence",
                "arguments": {"view": fn_grant, "snapshot": snap, "fact": sample_id}
            }
        }),
        &mut stdin,
    );
    assert_ne!(sample_ev["result"]["isError"], true);
    let rec = &sample_ev["result"]["structuredContent"]["records"][0];
    assert_eq!(rec["id"], sample_id);
    assert_eq!(rec["parents"], json!(["catalog:summary"]));

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn cancellable_discovery_and_structure_stop_immediately() {
    let bytes = build_eh_frame_elf(560);
    let image = Image::parse(&bytes).unwrap();

    let fn_err = image
        .functions_with_budget_cancellable(None, DiscoveryBudget::default(), &|| true)
        .unwrap_err();
    assert!(
        fn_err.to_string().contains("cancelled"),
        "unexpected discovery error: {fn_err}"
    );

    let st_err = image
        .structure_with_budget(None, ExpansionBudget::default(), &|| true)
        .unwrap_err();
    assert!(
        st_err.to_string().contains("cancelled"),
        "unexpected structure error: {st_err}"
    );
}
