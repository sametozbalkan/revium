//! End-to-end tests for R4.18.10 `--c-valid` (self-contained C99 emission,
//! GCC `-std=c99` syntax/compile/runtime verification, overlay sanitization,
//! `Flow::Partial` fail-closed contract, and live stdio MCP parity).
use revium_analysis::semantics::ANALYSIS_VERSION;
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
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
    put32(&mut b, shstr + 16, 3);
    let strtab = b"\0.rodata\0.text\0.shstrtab\0";
    let str_off = 0x3400usize;
    b[str_off..str_off + strtab.len()].copy_from_slice(strtab);
    put64(&mut b, shstr + 24, str_off as u64);
    put64(&mut b, shstr + 32, strtab.len() as u64);

    let sro = shoff + 64;
    put32(&mut b, sro, 1);
    put32(&mut b, sro + 4, 1);
    put64(&mut b, sro + 8, 2);
    put64(&mut b, sro + 16, ELF_RODATA_VA);
    put64(&mut b, sro + 24, ELF_RODATA_OFF as u64);
    put64(&mut b, sro + 32, ro_sz);

    let stext = shoff + 2 * 64;
    put32(&mut b, stext, 9);
    put32(&mut b, stext + 4, 1);
    put64(&mut b, stext + 8, 6);
    put64(&mut b, stext + 16, ELF_TEXT_VA);
    put64(&mut b, stext + 24, ELF_TEXT_OFF as u64);
    put64(&mut b, stext + 32, 0x200);

    b[ELF_RODATA_OFF..ELF_RODATA_OFF + rodata.len()].copy_from_slice(rodata);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);
    b
}

fn find_gcc() -> Option<&'static str> {
    if Command::new("gcc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        Some("gcc")
    } else {
        None
    }
}

fn check_gcc_c99(source: &str, label: &str) {
    let Some(gcc) = find_gcc() else {
        eprintln!("skipping GCC check for {label}: gcc not on PATH");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let obj = dir.path().join("out.o");

    // 1. -fsyntax-only -Wall -Wextra
    let mut child = Command::new(gcc)
        .args([
            "-x",
            "c",
            "-std=c99",
            "-fsyntax-only",
            "-Wall",
            "-Wextra",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "gcc -std=c99 -fsyntax-only failed for {label}:\nstderr: {}\nsource:\n{source}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. -c -Wall -Wextra
    let mut child = Command::new(gcc)
        .args([
            "-x",
            "c",
            "-std=c99",
            "-c",
            "-Wall",
            "-Wextra",
            "-o",
            arg(&obj),
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "gcc -std=c99 -c failed for {label}:\nstderr: {}\nsource:\n{source}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn compile_and_run_c99(emitted: &str, harness: &str, label: &str) {
    let Some(gcc) = find_gcc() else {
        eprintln!("skipping GCC runtime check for {label}: gcc not on PATH");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let c_path = dir.path().join("test.c");
    let exe_path = dir
        .path()
        .join(if cfg!(windows) { "test.exe" } else { "test" });
    let combined = format!("{emitted}\n{harness}\n");
    fs::write(&c_path, &combined).unwrap();

    let comp = Command::new(gcc)
        .args([
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-o",
            arg(&exe_path),
            arg(&c_path),
            "-lm",
        ])
        .output()
        .unwrap();
    assert!(
        comp.status.success(),
        "gcc link failed for {label}:\nstderr: {}\nsource:\n{combined}",
        String::from_utf8_lossy(&comp.stderr)
    );
    let run_out = Command::new(&exe_path).output().unwrap();
    assert!(
        run_out.status.success(),
        "compiled C99 harness failed for {label}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}

#[test]
fn c_valid_flag_conflicts_and_requires() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id.elf");
    fs::write(&path, build_elf64(&[], &[0x89, 0xf8, 0xc3])).unwrap();

    for conflict in ["--ssa", "--c-like", "--partial"] {
        let out = run(&[arg(&path), "pseudocode", "--c-valid", conflict]);
        assert!(
            !out.status.success(),
            "expected conflict between --c-valid and {conflict}"
        );
    }
    let out = run(&[
        arg(&path),
        "pseudocode",
        "--c-valid",
        "--dependencies",
        "0x402000",
    ]);
    assert!(
        !out.status.success(),
        "expected conflict with --dependencies"
    );
    let out = run(&[arg(&path), "pseudocode", "--json"]);
    assert!(
        !out.status.success(),
        "expected --json to require --c-valid"
    );
}

#[test]
fn c_valid_ready_shapes_compile_and_execute_c99() {
    let dir = tempfile::tempdir().unwrap();
    let va = format!("{ELF_TEXT_VA:#x}");

    // 1. Positional gap parameter + arithmetic: mov eax, edi; add eax, edx; ret
    let gap_path = dir.path().join("gap.elf");
    fs::write(&gap_path, build_elf64(&[], &[0x89, 0xf8, 0x01, 0xd0, 0xc3])).unwrap();
    let gap_src = ok(&[arg(&gap_path), "pseudocode", "--start", &va, "--c-valid"]);
    assert!(
        gap_src.contains("uint32_t sub_402000(uint32_t arg1, uint32_t arg2, uint32_t arg3)"),
        "{gap_src}"
    );
    check_gcc_c99(&gap_src, "gap_param");
    compile_and_run_c99(
        &gap_src,
        r#"
int main(void) {
    if (sub_402000(10u, 999u, 32u) != 42u) return 1;
    if (sub_402000(0xffffffffu, 0u, 5u) != 4u) return 2;
    return 0;
}
"#,
        "gap_param",
    );

    // 2. Post-test sum loop: mov eax, edi; xor ecx, ecx; loop: add eax, ecx; add ecx, 1; cmp ecx, esi; jne loop; ret
    let loop_path = dir.path().join("loop.elf");
    fs::write(
        &loop_path,
        build_elf64(
            &[],
            &[
                0x89, 0xf8, 0x31, 0xc9, 0x01, 0xc8, 0x83, 0xc1, 0x01, 0x39, 0xf1, 0x75, 0xf7, 0xc3,
            ],
        ),
    )
    .unwrap();
    let loop_src = ok(&[arg(&loop_path), "pseudocode", "--start", &va, "--c-valid"]);
    assert!(!loop_src.contains("phi("), "{loop_src}");
    check_gcc_c99(&loop_src, "sum_loop");
    compile_and_run_c99(
        &loop_src,
        r#"
int main(void) {
    /* 100 + (0 + 1 + 2 + 3 + 4) = 110 */
    if (sub_402000(100u, 5u) != 110u) return 1;
    return 0;
}
"#,
        "sum_loop",
    );

    // 3. Struct R/W: mov eax, [rdi+0x4]; add eax, esi; mov [rdi+0x8], eax; ret
    let rw_path = dir.path().join("struct_rw.elf");
    fs::write(
        &rw_path,
        build_elf64(&[], &[0x8b, 0x47, 0x04, 0x01, 0xf0, 0x89, 0x47, 0x08, 0xc3]),
    )
    .unwrap();
    let rw_src = ok(&[arg(&rw_path), "pseudocode", "--start", &va, "--c-valid"]);
    check_gcc_c99(&rw_src, "struct_rw");
    compile_and_run_c99(
        &rw_src,
        r#"
int main(void) {
    uint32_t s[4] = {0u, 15u, 0u, 0u};
    uint32_t r = sub_402000((uintptr_t)s, 27u);
    if (r != 42u || s[2] != 42u) return 1;
    return 0;
}
"#,
        "struct_rw",
    );

    // 4. Switch chain: cmp ecx,1 / je c1 / cmp ecx,2 / je c2 / mov eax,99 / ret / c1: mov eax,10 / ret / c2: mov eax,20 / ret
    let sw_path = dir.path().join("switch.elf");
    fs::write(
        &sw_path,
        build_elf64(
            &[],
            &[
                0x81, 0xf9, 1, 0, 0, 0, 0x74, 14, 0x81, 0xf9, 2, 0, 0, 0, 0x74, 12, 0xb8, 99, 0, 0,
                0, 0xc3, 0xb8, 10, 0, 0, 0, 0xc3, 0xb8, 20, 0, 0, 0, 0xc3,
            ],
        ),
    )
    .unwrap();
    let sw_src = ok(&[arg(&sw_path), "pseudocode", "--start", &va, "--c-valid"]);
    check_gcc_c99(&sw_src, "switch_chain");
    compile_and_run_c99(
        &sw_src,
        r#"
int main(void) {
    if (sub_402000(0u, 0u, 0u, 1u) != 10u) return 1;
    if (sub_402000(0u, 0u, 0u, 2u) != 20u) return 2;
    if (sub_402000(0u, 0u, 0u, 7u) != 99u) return 3;
    return 0;
}
"#,
        "switch_chain",
    );

    // 5. Floating-point NaN-safe conversion + JSON output check: cvttsd2si eax, xmm0; ret
    let fp_path = dir.path().join("fp.elf");
    fs::write(&fp_path, build_elf64(&[], &[0xf2, 0x0f, 0x2c, 0xc0, 0xc3])).unwrap();
    let fp_json: Value = serde_json::from_str(&ok(&[
        arg(&fp_path),
        "pseudocode",
        "--start",
        &va,
        "--c-valid",
        "--json",
    ]))
    .unwrap();
    assert_eq!(fp_json["status"], "ready");
    assert_eq!(fp_json["analysis_version"], ANALYSIS_VERSION);
    assert!(fp_json["partial"].is_null());
    let fp_src = fp_json["source"].as_str().unwrap();
    check_gcc_c99(fp_src, "fp_cvtt");
    compile_and_run_c99(
        fp_src,
        r#"
int main(void) {
    if (sub_402000(42.9) != 42u) return 1;
    if (sub_402000(-7.8) != (uint32_t)(int32_t)-7) return 2;
    if (sub_402000(nan("")) != 0x80000000u) return 3;
    return 0;
}
"#,
        "fp_cvtt",
    );

    // 6. ELF64 stack canary: mov rax, fs:[0x28]; mov [rsp-8], rax; xor rax, rax; ret
    let canary_path = dir.path().join("canary.elf");
    fs::write(
        &canary_path,
        build_elf64(
            &[],
            &[
                0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00, // mov rax, fs:[0x28]
                0x48, 0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], rax
                0x31, 0xc0, // xor eax, eax
                0xc3, // ret
            ],
        ),
    )
    .unwrap();
    let canary_src = ok(&[arg(&canary_path), "pseudocode", "--start", &va, "--c-valid"]);
    assert!(!canary_src.contains("fs:["), "{canary_src}");
    assert!(
        canary_src.contains("revium_read_stack_canary"),
        "{canary_src}"
    );
    assert!(canary_src.contains("revium_stack["), "{canary_src}");
    check_gcc_c99(&canary_src, "stack_canary");

    // 7. Stack store + reload: mov [rsp-8], edi; mov eax, [rsp-8]; add eax, 1; ret
    let stk_path = dir.path().join("stk.elf");
    fs::write(
        &stk_path,
        build_elf64(
            &[],
            &[
                0x89, 0x7c, 0x24, 0xf8, // mov [rsp-8], edi
                0x8b, 0x44, 0x24, 0xf8, // mov eax, [rsp-8]
                0x83, 0xc0, 0x01, // add eax, 1
                0xc3, // ret
            ],
        ),
    )
    .unwrap();
    let stk_src = ok(&[arg(&stk_path), "pseudocode", "--start", &va, "--c-valid"]);
    check_gcc_c99(&stk_src, "stack_reload");
    compile_and_run_c99(
        &stk_src,
        r#"
int main(void) {
    if (sub_402000(41u) != 42u) return 1;
    return 0;
}
"#,
        "stack_reload",
    );
}

#[test]
fn c_valid_partial_fails_closed_cli_and_json() {
    let dir = tempfile::tempdir().unwrap();
    // syscall; ret -> Flow::Partial
    let path = dir.path().join("partial.elf");
    fs::write(&path, build_elf64(&[], &[0x0f, 0x05, 0xc3])).unwrap();
    let va = format!("{ELF_TEXT_VA:#x}");

    let plain = run(&[arg(&path), "pseudocode", "--start", &va, "--c-valid"]);
    assert!(
        !plain.status.success(),
        "plain --c-valid must exit non-zero on Partial"
    );
    let stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(
        !stdout.contains("sub_402000("),
        "must not emit fake C99: {stdout}"
    );

    let json_out: Value = serde_json::from_str(&ok(&[
        arg(&path),
        "pseudocode",
        "--start",
        &va,
        "--c-valid",
        "--json",
    ]))
    .unwrap();
    assert_eq!(json_out["status"], "partial");
    assert_eq!(json_out["analysis_version"], ANALYSIS_VERSION);
    assert!(json_out["signature"].is_null());
    assert!(json_out["source"].is_null());
    assert_eq!(json_out["rows"], serde_json::json!([]));
    assert_eq!(json_out["helpers"], serde_json::json!([]));
    assert_eq!(json_out["callees"], serde_json::json!([]));
    assert!(json_out["partial"].is_string());
}

#[test]
fn c_valid_project_overlay_sanitizes_without_mutating_journal() {
    let dir = tempfile::tempdir().unwrap();
    // caller: call +5 (callee); ret | callee: mov eax, edi; ret
    let code = [
        0xe8, 0x01, 0x00, 0x00, 0x00, // call ELF_TEXT_VA + 6
        0xc3, // ret
        0x89, 0xf8, // mov eax, edi
        0xc3, // ret
    ];
    let fixture = dir.path().join("call.elf");
    let db = dir.path().join("proj.revium");
    fs::write(&fixture, build_elf64(&[], &code)).unwrap();
    ok(&[arg(&fixture), "import", arg(&db)]);

    let show = ok(&[arg(&db), "show"]);
    let snap = show
        .lines()
        .find_map(|l| l.strip_prefix("Snapshot ").map(str::trim))
        .unwrap()
        .to_owned();
    let root_hex = format!("{ELF_TEXT_VA:#x}");
    let callee_hex = format!("{:#x}", ELF_TEXT_VA + 6);

    ok(&[
        arg(&db),
        "edit",
        &snap,
        "0",
        &root_hex,
        "rename",
        "bad-name",
    ]);
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "1",
        &callee_hex,
        "rename",
        "register",
    ]);

    let src = ok(&[arg(&db), "inspect", "pseudocode", "--c-valid"]);
    assert!(src.contains("bad_name("), "{src}");
    if src.contains("register_ov") {
        // When call lowering emits a callee call, verify it is sanitized too.
        check_gcc_c99(&src, "overlay_call");
    } else {
        check_gcc_c99(&src, "overlay_root");
    }
    // Stored journal records remain unmutated!
    let verify = ok(&[arg(&db), "verify"]);
    assert!(verify.contains("Verified"), "{verify}");
    let replay = ok(&[arg(&db), "replay"]);
    assert!(replay.contains("Replay matched"), "{replay}");
}

#[cfg(feature = "extensions")]
#[test]
fn mcp_prepare_c_valid_ready_parity_and_partial_unsupported() {
    use revium_view::{View, digest};
    use serde_json::json;
    use std::io::{BufRead, BufReader};

    let call_mcp = |view_path: &Path, grant: &str, snap: &str| -> Value {
        let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
            .args([arg(view_path), "mcp", "--grant", grant, "--ttl", "60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let msgs = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_listing","arguments":{"view":grant,"snapshot":snap,"representation":"c_valid","limit":100}}}),
        ];
        for m in msgs {
            writeln!(stdin, "{m}").unwrap();
        }
        stdin.flush().unwrap();
        drop(stdin);
        let mut resp = Value::Null;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v["id"] == 2
            {
                resp = v;
                break;
            }
            line.clear();
        }
        let _ = child.wait();
        resp
    };

    let dir = tempfile::tempdir().unwrap();
    let va = format!("{ELF_TEXT_VA:#x}");

    // 1. Ready function: parity with CLI --c-valid --json rows[].text
    let ready_elf = dir.path().join("ready.elf");
    let ready_db = dir.path().join("ready.revium");
    let ready_view = dir.path().join("ready.view");
    fs::write(
        &ready_elf,
        build_elf64(&[], &[0x89, 0xf8, 0x83, 0xc0, 0x05, 0xc3]),
    )
    .unwrap();
    ok(&[arg(&ready_elf), "import", arg(&ready_db)]);
    ok(&[
        arg(&ready_db),
        "prepare",
        arg(&ready_view),
        "--start",
        &va,
        "--c-valid",
    ]);

    let cli_json: Value = serde_json::from_str(&ok(&[
        arg(&ready_db),
        "inspect",
        "pseudocode",
        "--start",
        &va,
        "--c-valid",
        "--json",
    ]))
    .unwrap();
    let view_bytes = fs::read(&ready_view).unwrap();
    let grant = digest(&view_bytes);
    let view = View::decode(&view_bytes).unwrap();
    let reply = call_mcp(&ready_view, &grant, &view.snapshot);
    let recs = reply["result"]["structuredContent"]["records"]
        .as_array()
        .unwrap();
    let cli_rows = cli_json["rows"].as_array().unwrap();
    assert_eq!(recs.len(), cli_rows.len(), "{reply}");
    for (r, cr) in recs.iter().zip(cli_rows) {
        assert_eq!(r["kind"], "c_valid");
        assert_eq!(r["text"], cr["text"]);
        assert!(!r["parents"].as_array().unwrap().is_empty());
    }

    // 2. Partial function: get_listing("c_valid") returns UNSUPPORTED
    let part_elf = dir.path().join("partial.elf");
    let part_db = dir.path().join("partial.revium");
    let part_view = dir.path().join("partial.view");
    fs::write(&part_elf, build_elf64(&[], &[0x0f, 0x05, 0xc3])).unwrap();
    ok(&[arg(&part_elf), "import", arg(&part_db)]);
    ok(&[
        arg(&part_db),
        "prepare",
        arg(&part_view),
        "--start",
        &va,
        "--c-valid",
    ]);
    let p_bytes = fs::read(&part_view).unwrap();
    let p_grant = digest(&p_bytes);
    let p_view = View::decode(&p_bytes).unwrap();
    let p_reply = call_mcp(&part_view, &p_grant, &p_view.snapshot);
    assert!(
        p_reply.to_string().contains("UNSUPPORTED"),
        "expected UNSUPPORTED on Partial c_valid: {p_reply}"
    );
}

#[cfg(feature = "extensions")]
fn build_elf64_large(code: &[u8]) -> Vec<u8> {
    let text_sz = (code.len() + 0xfff) & !0xfff;
    let text_sz = text_sz.max(0x1000);
    let shoff = ELF_TEXT_OFF + text_sz + 0x200;
    let str_off = ELF_TEXT_OFF + text_sz;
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
    for (i, fl, off, va, sz) in [
        (0usize, 4u32, ELF_RODATA_OFF as u64, ELF_RODATA_VA, 16u64),
        (
            1usize,
            5u32,
            ELF_TEXT_OFF as u64,
            ELF_TEXT_VA,
            text_sz as u64,
        ),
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
    put32(&mut b, shstr + 16, 3);
    let strtab = b"\0.rodata\0.text\0.shstrtab\0";
    b[str_off..str_off + strtab.len()].copy_from_slice(strtab);
    put64(&mut b, shstr + 24, str_off as u64);
    put64(&mut b, shstr + 32, strtab.len() as u64);

    let sro = shoff + 64;
    put32(&mut b, sro, 1);
    put32(&mut b, sro + 4, 1);
    put64(&mut b, sro + 8, 2);
    put64(&mut b, sro + 16, ELF_RODATA_VA);
    put64(&mut b, sro + 24, ELF_RODATA_OFF as u64);
    put64(&mut b, sro + 32, 16);

    let stext = shoff + 2 * 64;
    put32(&mut b, stext, 9);
    put32(&mut b, stext + 4, 1);
    put64(&mut b, stext + 8, 6);
    put64(&mut b, stext + 16, ELF_TEXT_VA);
    put64(&mut b, stext + 24, ELF_TEXT_OFF as u64);
    put64(&mut b, stext + 32, text_sz as u64);

    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);
    b
}

#[cfg(feature = "extensions")]
#[test]
fn m13_s3_project_c_valid_caps_parents_and_omits_default_pseudocode() {
    use revium_analysis::Image;
    use revium_analysis::semantics::{AnalystOverlay, Flow};
    use revium_view::View;

    // 900 dead `mov eax, imm32` instructions + `ret` so closing `}` accumulates
    // 900+ absorbed origins that would exceed the 12,000-byte record cap without M13.
    let mut code = Vec::with_capacity(900 * 5 + 1);
    for i in 0..900u32 {
        code.push(0xb8);
        code.extend_from_slice(&i.to_le_bytes());
    }
    code.push(0xc3);
    let elf = build_elf64_large(&code);
    let report = Image::parse(&elf).unwrap().explain(None).unwrap();
    assert!(matches!(report.flow, Flow::Ready(_)), "{:?}", report.flow);

    let snap = "a".repeat(64);
    let view =
        View::project_c_valid_with_overlay(&report, snap, 0, false, &AnalystOverlay::default())
            .unwrap();
    // S3: no default `pseudocode` rows emitted alongside `c_valid`.
    assert!(
        !view.records.iter().any(|r| r.kind == "pseudocode"),
        "expected default pseudocode rows to be omitted"
    );
    // M13: view encodes cleanly and closing `}` record is preserved with bounded parents.
    let encoded = view.encode().unwrap();
    let decoded = View::decode(&encoded).unwrap();
    let c_rows: Vec<_> = decoded
        .records
        .iter()
        .filter(|r| r.kind == "c_valid")
        .collect();
    assert!(
        c_rows.iter().any(|r| r.text == "}"),
        "closing brace dropped!"
    );
    for r in c_rows {
        assert!(!r.parents.is_empty());
        assert!(r.parents.len() <= 256);
    }
}
