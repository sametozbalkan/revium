//! End-to-end pure-Rust CLI, SQLite v5 cache, and live stdio MCP tests for R4.18.6.
use revium_analysis::semantics::{ANALYSIS_VERSION, Report};
use revium_project::{CacheKey, Project, SCHEMA, hash_hex};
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

const PE_BASE: u64 = 0x1_4000_0000;
const PE_TEXT_RVA: u32 = 0x1000;
const PE_TEXT_VA: u64 = PE_BASE + PE_TEXT_RVA as u64;
const PE_TEXT_OFF: usize = 0x400;
const PE_RDATA_RVA: u32 = 0x2000;
const PE_RDATA_VA: u64 = PE_BASE + PE_RDATA_RVA as u64;
const PE_RDATA_OFF: usize = 0x800;
const PE_DATA_RVA: u32 = 0x3000;
const PE_DATA_VA: u64 = PE_BASE + PE_DATA_RVA as u64;
const PE_DATA_OFF: usize = 0xc00;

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
fn patch_rel32(code: &mut [u8], disp_at: usize, next_va: u64, target_va: u64) {
    let rel = i32::try_from(target_va as i64 - next_va as i64).unwrap();
    code[disp_at..disp_at + 4].copy_from_slice(&rel.to_le_bytes());
}

fn build_elf64_multi(rodata: &[u8], code: &[u8]) -> Vec<u8> {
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
    b[ELF_RODATA_OFF..ELF_RODATA_OFF + rodata.len()].copy_from_slice(rodata);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    let shstr = b"\0.rodata\0.text\0.shstrtab\0";
    b[0x3480..0x3480 + shstr.len()].copy_from_slice(shstr);
    for (i, (name, ty, fl, va, off, sz)) in [
        (
            1u32,
            1u32,
            2u64,
            ELF_RODATA_VA,
            ELF_RODATA_OFF as u64,
            ro_sz,
        ),
        (9, 1, 6, ELF_TEXT_VA, ELF_TEXT_OFF as u64, code.len() as u64),
        (15, 3, 0, 0, 0x3480, shstr.len() as u64),
    ]
    .into_iter()
    .enumerate()
    {
        let at = shoff + (i + 1) * 64;
        put32(&mut b, at, name);
        put32(&mut b, at + 4, ty);
        put64(&mut b, at + 8, fl);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, off);
        put64(&mut b, at + 32, sz);
        put64(&mut b, at + 48, 8);
    }
    b
}

fn build_pe32_multi(rdata: &[u8], code: &[u8], imports: &[&str]) -> Vec<u8> {
    assert!(rdata.len() <= 0x80);
    assert!(code.len() <= 0x400);
    let has_imp = !imports.is_empty();
    let nsec = if has_imp { 3u16 } else { 2u16 };
    let mut b = vec![0u8; if has_imp { 0xe00 } else { 0xc00 }];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    for (at, v) in [(0x84, 0x8664), (0x86, nsec), (0x94, 0xf0), (0x96, 0x22)] {
        put16(&mut b, at, v);
    }
    let opt = 0x98;
    put16(&mut b, opt, 0x020b);
    put32(&mut b, opt + 4, 0x400);
    put32(&mut b, opt + 16, PE_TEXT_RVA);
    put32(&mut b, opt + 20, PE_TEXT_RVA);
    put64(&mut b, opt + 24, PE_BASE);
    put32(&mut b, opt + 32, 0x1000);
    put32(&mut b, opt + 36, 0x200);
    put16(&mut b, opt + 40, 6);
    put16(&mut b, opt + 48, 6);
    put32(&mut b, opt + 56, 0x4000);
    put32(&mut b, opt + 60, 0x400);
    put16(&mut b, opt + 68, 3);
    put32(&mut b, opt + 108, 16);
    b[PE_TEXT_OFF..PE_TEXT_OFF + code.len()].copy_from_slice(code);
    b[PE_RDATA_OFF..PE_RDATA_OFF + rdata.len()].copy_from_slice(rdata);

    if has_imp {
        let imp_rva = PE_RDATA_RVA + 0x100;
        let imp_off = PE_RDATA_OFF + 0x100;
        let ilt_rva = PE_RDATA_RVA + 0x140;
        let ilt_off = PE_RDATA_OFF + 0x140;
        let dll_rva = PE_RDATA_RVA + 0x180;
        let dll_off = PE_RDATA_OFF + 0x180;
        let mut str_rva = PE_RDATA_RVA + 0x1a0;
        let mut str_off = PE_RDATA_OFF + 0x1a0;
        b[dll_off..dll_off + 12].copy_from_slice(b"libmath.dll\0");
        put32(&mut b, imp_off, ilt_rva);
        put32(&mut b, imp_off + 12, dll_rva);
        put32(&mut b, imp_off + 16, PE_DATA_RVA);
        for (i, &name) in imports.iter().enumerate() {
            put64(&mut b, ilt_off + i * 8, str_rva as u64);
            put64(&mut b, PE_DATA_OFF + i * 8, str_rva as u64);
            put16(&mut b, str_off, 0);
            b[str_off + 2..str_off + 2 + name.len()].copy_from_slice(name.as_bytes());
            let advance = (2 + name.len() + 2) & !1;
            str_rva += advance as u32;
            str_off += advance;
        }
        put32(&mut b, opt + 120, imp_rva);
        put32(&mut b, opt + 124, 40);
        put32(&mut b, opt + 208, PE_DATA_RVA);
        put32(&mut b, opt + 212, ((imports.len() + 1) * 8) as u32);
    }

    let mut sec_specs = vec![
        (
            &b".text\0\0\0"[..],
            0x400u32,
            PE_TEXT_RVA,
            0x400u32,
            PE_TEXT_OFF as u32,
            0x6000_0020u32,
        ),
        (
            &b".rdata\0\0"[..],
            0x400u32,
            PE_RDATA_RVA,
            0x400u32,
            PE_RDATA_OFF as u32,
            0x4000_0040u32,
        ),
    ];
    if has_imp {
        sec_specs.push((
            &b".data\0\0\0"[..],
            0x200u32,
            PE_DATA_RVA,
            0x200u32,
            PE_DATA_OFF as u32,
            0xc000_0040u32,
        ));
    }
    for (i, (name, vsize, rva, raw_sz, foff, chars)) in sec_specs.into_iter().enumerate() {
        let at = 0x188 + i * 40;
        b[at..at + 8].copy_from_slice(name);
        put32(&mut b, at + 8, vsize);
        put32(&mut b, at + 12, rva);
        put32(&mut b, at + 16, raw_sz);
        put32(&mut b, at + 20, foff);
        put32(&mut b, at + 36, chars);
    }
    b
}

#[cfg(feature = "extensions")]
fn parse_clike_rows(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if !trimmed.starts_with("0x") {
                return None;
            }
            let sep = trimmed.find("  ")?;
            let text = trimmed[sep..].trim();
            (!text.is_empty()).then(|| text.to_owned())
        })
        .collect()
}

#[test]
fn cli_elf64_float64_xmm_slots_cvtt_ucomi_and_avx_partial() {
    let dir = tempfile::tempdir().unwrap();
    let mut rodata = [0u8; 16];
    rodata[0..8].copy_from_slice(&1.5_f64.to_le_bytes());

    let mut code = Vec::new();
    // +0x00: addsd xmm0, [rip + 1.5]; ret
    let fn_ro_add = ELF_TEXT_VA + code.len() as u64;
    let disp_at = code.len() + 4;
    code.extend_from_slice(&[0xf2, 0x0f, 0x58, 0x05, 0, 0, 0, 0, 0xc3]);
    patch_rel32(&mut code, disp_at, fn_ro_add + 8, ELF_RODATA_VA);

    // +0x09: cvttsd2si eax, xmm0; ret
    let fn_cvtt = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0xf2, 0x0f, 0x2c, 0xc0, 0xc3]);

    // +0x0e: ucomisd xmm0, xmm1; jb +3; xor eax, eax; ret; mov eax, 1; ret
    let fn_ucomi_jb = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[
        0x66, 0x0f, 0x2e, 0xc1, 0x72, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
    ]);

    // +0x1d: vaddsd xmm0, xmm0, xmm1; ret (AVX -> MUST stay Partial)
    let fn_avx = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0xc5, 0xfb, 0x58, 0xc1, 0xc3]);

    let bytes = build_elf64_multi(&rodata, &code);
    let path = dir.path().join("r4186_elf.elf");
    fs::write(&path, &bytes).unwrap();

    // 1. Float64 + XMM slot 143..=158 + 1.5 constant
    let va = format!("{fn_ro_add:#x}");
    let raw = ok(&[arg(&path), "explain", "--start", &va, "--json"]);
    serde_json::from_str::<Report>(&raw)
        .unwrap()
        .verify_sources(&bytes)
        .unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let body = doc["flow"]["Ready"]["nodes"][0]["body"]
        .as_array()
        .expect("expected Flow::Ready for f64_rodata_add");
    assert!(
        body.iter().any(|a| {
            a["output"]["ty"] == "Float64"
                && a["output"]["slot"]
                    .as_u64()
                    .is_some_and(|s| (143..=158).contains(&s))
        }),
        "expected Float64 in XMM slot 143..=158: {body:?}"
    );
    let c_ro = ok(&[arg(&path), "pseudocode", "--start", &va, "--c-like"]);
    assert!(c_ro.contains("1.5"), "{c_ro}");

    // 2. cvttsd2si32 helper
    let va = format!("{fn_cvtt:#x}");
    let c_cvtt = ok(&[arg(&path), "pseudocode", "--start", &va, "--c-like"]);
    assert!(
        c_cvtt.contains("cvttsd2si32("),
        "expected cvttsd2si32 helper:\n{c_cvtt}"
    );
    assert!(!c_cvtt.contains("(int32_t)"), "{c_cvtt}");

    // 3. unordered-aware ucomisd jb
    let va = format!("{fn_ucomi_jb:#x}");
    let c_jb = ok(&[arg(&path), "pseudocode", "--start", &va, "--c-like"]);
    let lower = c_jb.to_ascii_lowercase();
    assert!(
        lower.contains("is_unordered")
            || lower.contains("isnan")
            || lower.contains("unordered")
            || lower.contains(">="),
        "expected unordered-aware ucomisd jb:\n{c_jb}"
    );

    // 4. AVX vaddsd MUST stay Partial
    let va = format!("{fn_avx:#x}");
    let avx_doc: Value =
        serde_json::from_str(&ok(&[arg(&path), "explain", "--start", &va, "--json"])).unwrap();
    assert!(avx_doc["flow"].get("Partial").is_some(), "{avx_doc}");
}

#[test]
fn cli_pe32_win64_sse_and_mixed_positional_fp_args() {
    let dir = tempfile::tempdir().unwrap();
    let mut rdata = [0u8; 16];
    rdata[0..8].copy_from_slice(&1.5_f64.to_le_bytes());

    let mut code = Vec::new();
    // +0x00: mulsd xmm0, [rip + 1.5]; ret
    let fn_mul = PE_TEXT_VA + code.len() as u64;
    let disp_at = code.len() + 4;
    code.extend_from_slice(&[0xf2, 0x0f, 0x59, 0x05, 0, 0, 0, 0, 0xc3]);
    patch_rel32(&mut code, disp_at, fn_mul + 8, PE_RDATA_VA);

    // +0x09: cvttsd2si eax, xmm0; ret
    let fn_cvtt = PE_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0xf2, 0x0f, 0x2c, 0xc0, 0xc3]);

    // +0x0e: win64 mixed positional args: rcx(0), xmm1(1), r8(2), xmm3(3) => fp_args == 0x0a
    let fn_mixed = PE_TEXT_VA + code.len() as u64;
    let call_disp = code.len() + 21;
    code.extend_from_slice(&[
        0x48, 0x83, 0xec, 0x28, 0x83, 0xc1, 0x01, 0xf2, 0x0f, 0x58, 0xc9, 0x41, 0x83, 0xc0, 0x02,
        0xf2, 0x0f, 0x58, 0xdb, 0xff, 0x15, 0, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ]);
    patch_rel32(&mut code, call_disp, fn_mixed + 25, PE_DATA_VA);

    let bytes = build_pe32_multi(&rdata, &code, &["mixed_cb"]);
    let path = dir.path().join("r4186_pe.exe");
    fs::write(&path, &bytes).unwrap();

    let va = format!("{fn_mul:#x}");
    let mul_c = ok(&[arg(&path), "pseudocode", "--start", &va, "--c-like"]);
    assert!(mul_c.contains("1.5"), "{mul_c}");

    let va = format!("{fn_cvtt:#x}");
    let cvtt_c = ok(&[arg(&path), "pseudocode", "--start", &va, "--c-like"]);
    assert!(cvtt_c.contains("cvttsd2si32("), "{cvtt_c}");

    let va = format!("{fn_mixed:#x}");
    let raw = ok(&[arg(&path), "explain", "--start", &va, "--json"]);
    serde_json::from_str::<Report>(&raw)
        .unwrap()
        .verify_sources(&bytes)
        .unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();
    let call = doc["flow"]["Ready"]["nodes"][0]["body"]
        .as_array()
        .expect("expected Flow::Ready for win64_mixed_args")
        .iter()
        .find_map(|a| a["expr"].get("AbiCall"))
        .expect("expected AbiCall");
    assert_eq!(call["fp_args"], 0x0a, "{call}");
    assert_eq!(
        call["xmm_clobbered_mask"].as_u64().unwrap() & 0x003f,
        0x003f
    );
}

#[test]
fn sqlite_v5_cache_version_16_stale_15_miss_and_no_cache_parity() {
    assert_eq!(SCHEMA, 5);
    assert_eq!(ANALYSIS_VERSION, 16);

    let dir = tempfile::tempdir().unwrap();
    let rodata = [0u8; 16];
    let code = [0xf2, 0x0f, 0x2c, 0xc0, 0xc3]; // cvttsd2si eax, xmm0; ret
    let fixture = dir.path().join("cache_r4186.elf");
    let db = dir.path().join("cache_r4186.revium");
    fs::write(&fixture, build_elf64_multi(&rodata, &code)).unwrap();

    ok(&[arg(&fixture), "import", arg(&db)]);
    let va_hex = format!("{ELF_TEXT_VA:#x}");

    // Seed a stale `analysis_version = 15` row matching the exact CLI query key
    // before the first `inspect` call so we prove version 15 never satisfies version 16.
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
            analysis_version: 15,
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
        "expected stale version 15 to miss, got stderr:\n{cold_err}"
    );
    assert!(!cold_out.contains("\"stale\""), "stale v15 payload served!");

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

    let (nocache_out, nocache_err) = ok_full(&[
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
        nocache_err.contains("cache=bypass"),
        "expected bypass:\n{nocache_err}"
    );
    assert_eq!(warm_out, nocache_out, "warm reopen must match --no-cache");
    assert_eq!(cold_out, nocache_out);
}

#[cfg(feature = "extensions")]
#[test]
fn mcp_prepare_and_pseudocode_parity_r4186() {
    use revium_view::digest;
    use serde_json::json;
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let dir = tempfile::tempdir().unwrap();
    let rodata = [0u8; 16];
    let code = [0xf2, 0x0f, 0x2c, 0xc0, 0xc3]; // cvttsd2si eax, xmm0; ret
    let fixture = dir.path().join("mcp_r4186.elf");
    let db = dir.path().join("mcp_r4186.revium");
    let view_path = dir.path().join("mcp_r4186.view");
    fs::write(&fixture, build_elf64_multi(&rodata, &code)).unwrap();

    let imp_out = ok(&[arg(&fixture), "import", arg(&db)]);
    let snap = imp_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Snapshot "))
        .and_then(|rest| rest.split_whitespace().next())
        .expect("missing Snapshot id")
        .to_owned();
    let va_hex = format!("{ELF_TEXT_VA:#x}");

    let cli_c = ok(&[
        arg(&db),
        "inspect",
        "pseudocode",
        "--start",
        &va_hex,
        "--c-like",
    ]);
    let cli_rows = parse_clike_rows(&cli_c);
    assert!(
        !cli_rows.is_empty(),
        "CLI --c-like returned no rows:\n{cli_c}"
    );

    ok(&[
        arg(&db),
        "prepare",
        arg(&view_path),
        "--start",
        &va_hex,
        "--c-like",
    ]);
    let grant = digest(&fs::read(&view_path).unwrap());
    assert!(ok(&[arg(&view_path), "preview"]).contains(&format!("SHA-256 {grant}")));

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

    let init = rpc(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"semantics-r4186","version":"1"}}}),
        &mut stdin,
    );
    assert_eq!(init["id"], 1);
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
    assert_ne!(desc["result"]["isError"], true);
    let sc = &desc["result"]["structuredContent"];
    assert_eq!(sc["snapshot"], snap);
    let view_id = sc["view"].as_str().unwrap().to_owned();

    let list = rpc(
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_listing","arguments":{"view":view_id,"snapshot":snap,"representation":"pseudocode","limit":50}}}),
        &mut stdin,
    );
    assert_ne!(list["result"]["isError"], true);
    let mcp_rows: Vec<String> = list["result"]["structuredContent"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["text"].as_str().map(|t| t.trim().to_owned()))
        .collect();
    assert_eq!(
        mcp_rows, cli_rows,
        "MCP pseudocode must match CLI --c-like row-for-row"
    );

    drop(stdin);
    assert!(child.wait().unwrap().success());
}
