#[path = "../../revium-analysis/tests/support/mod.rs"]
pub mod support;

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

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

fn patch_call(code: &mut [u8], site: usize, target: usize) {
    let next = site + 5;
    let rel = (target as i64 - next as i64) as i32;
    code[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
}

fn write_fixture(dir: &Path, name: &str, pe: bool, code: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, support::preview::arithmetic(pe, code)).unwrap();
    path
}

/// Two sequential if/else diamonds joined back together, returning `(arg1 == 0 ? 10 : 20) + (arg2 == 0 ? 1 : 2)`.
fn sequential_diamonds(pe: bool) -> Vec<u8> {
    let mut c = Vec::new();
    // Diamond 1: test arg1, arg1; je else1; mov r10d, 10; jmp join1; else1: mov r10d, 20; join1:
    c.extend_from_slice(if pe {
        &[0x85, 0xc9] // test ecx, ecx
    } else {
        &[0x85, 0xff] // test edi, edi
    });
    c.extend_from_slice(&[0x74, 0x08]); // je +8 -> else1
    c.extend_from_slice(&[0x41, 0xba, 10, 0, 0, 0]); // mov r10d, 10
    c.extend_from_slice(&[0xeb, 0x06]); // jmp +6 -> join1
    c.extend_from_slice(&[0x41, 0xba, 20, 0, 0, 0]); // else1: mov r10d, 20
    // Diamond 2: test arg2, arg2; je else2; mov eax, 1; jmp join2; else2: mov eax, 2; join2:
    c.extend_from_slice(if pe {
        &[0x85, 0xd2] // test edx, edx
    } else {
        &[0x85, 0xf6] // test esi, esi
    });
    c.extend_from_slice(&[0x74, 0x07]); // je +7 -> else2
    c.extend_from_slice(&[0xb8, 1, 0, 0, 0]); // mov eax, 1
    c.extend_from_slice(&[0xeb, 0x05]); // jmp +5 -> join2
    c.extend_from_slice(&[0xb8, 2, 0, 0, 0]); // else2: mov eax, 2
    // join2: add eax, r10d; ret
    c.extend_from_slice(&[0x44, 0x01, 0xd0, 0xc3]);
    c
}

/// Shared leaf callee invoked twice from root (exercises R4.18 CallSummary bridge).
fn shared_callee(pe: bool) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(if pe {
        &[0xb9, 0x01, 0x00, 0x00, 0x00]
    } else {
        &[0xbf, 0x01, 0x00, 0x00, 0x00]
    });
    let call1 = c.len();
    c.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    c.extend_from_slice(&[0x41, 0x89, 0xc2]); // mov r10d, eax
    c.extend_from_slice(if pe {
        &[0xb9, 0x02, 0x00, 0x00, 0x00]
    } else {
        &[0xbf, 0x02, 0x00, 0x00, 0x00]
    });
    let call2 = c.len();
    c.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    c.extend_from_slice(&[0x44, 0x01, 0xd0, 0xc3]); // add eax, r10d; ret

    let leaf = c.len();
    c.extend_from_slice(if pe { &[0x89, 0xc8] } else { &[0x89, 0xf8] }); // mov eax, ecx/edi
    c.extend_from_slice(&[0x83, 0xc0, 0x07, 0xc3]); // add eax, 7; ret
    patch_call(&mut c, call1, leaf);
    patch_call(&mut c, call2, leaf);
    c
}

/// Real-world x86-64 idioms: endbr64, cmp dword [arg1+0x18], 0x1c4f, sar, movsxd.
fn real_world_ops(pe: bool) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa]); // endbr64
    c.extend_from_slice(if pe {
        &[0x81, 0x79, 0x18, 0x4f, 0x1c, 0x00, 0x00] // cmp dword [rcx+0x18], 0x1c4f
    } else {
        &[0x81, 0x7f, 0x18, 0x4f, 0x1c, 0x00, 0x00] // cmp dword [rdi+0x18], 0x1c4f
    });
    c.extend_from_slice(&[0x74, 0x07]); // je equal (+7)
    // not equal: movsxd rax, arg2; ret
    c.extend_from_slice(if pe {
        &[0x48, 0x63, 0xc2] // movsxd rax, edx
    } else {
        &[0x48, 0x63, 0xc6] // movsxd rax, esi
    });
    c.extend_from_slice(&[0xc1, 0xf8, 0x02, 0xc3]); // sar eax, 2; ret
    // equal: mov eax, 1; ret
    c.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    c
}

fn parse_snapshot_and_root(db: &Path) -> (String, u64) {
    let show = ok(&[arg(db), "show"]);
    let snap = show
        .lines()
        .find_map(|l| l.strip_prefix("Snapshot "))
        .expect("missing Snapshot line")
        .trim()
        .to_owned();
    let explain: serde_json::Value =
        serde_json::from_str(&ok(&[arg(db), "inspect", "explain", "--json"])).unwrap();
    let root = explain["graph"]["root"].as_u64().unwrap();
    (snap, root)
}

#[test]
fn r418_cli_simplification_structuring_and_bridges() {
    let dir = tempfile::tempdir().unwrap();
    for pe in [false, true] {
        let tag = if pe { "pe" } else { "elf" };
        let mov_arg1 = if pe {
            [0x89, 0xc8] // mov eax, ecx
        } else {
            [0x89, 0xf8] // mov eax, edi
        };
        let add_arg2 = if pe {
            [0x01, 0xd0] // add eax, edx
        } else {
            [0x01, 0xf0] // add eax, esi
        };

        // 1. ZeroExtend high-bit guard: positive (mask already cleared high bits) and contrary (0x100 set).
        let mut zpos_code = mov_arg1.to_vec();
        zpos_code.extend_from_slice(&[0x25, 0xff, 0, 0, 0, 0x0f, 0xb6, 0xc0, 0x83, 0xc0, 3, 0xc3]);
        let zpos = write_fixture(dir.path(), &format!("zpos_{tag}.bin"), pe, &zpos_code);
        let c_out = ok(&[arg(&zpos), "pseudocode", "--c-like"]);
        assert_eq!(c_out.matches("& 0xffu").count(), 1, "{c_out}");

        let mut zneg_code = mov_arg1.to_vec();
        zneg_code.extend_from_slice(&[0x0d, 0, 1, 0, 0, 0x0f, 0xb6, 0xc0, 0xc3]);
        let zneg = write_fixture(dir.path(), &format!("zneg_{tag}.bin"), pe, &zneg_code);
        let c_out = ok(&[arg(&zneg), "pseudocode", "--c-like"]);
        assert!(c_out.contains("& 0xffu"), "high-bit mask dropped:\n{c_out}");

        // 2. Shift-overflow contrary: shl 20; shl 16 must NOT wrap to << 4u.
        let mut shf_code = mov_arg1.to_vec();
        shf_code.extend_from_slice(&[0xc1, 0xe0, 20, 0xc1, 0xe0, 16]);
        shf_code.extend_from_slice(&add_arg2);
        shf_code.push(0xc3);
        let shf = write_fixture(dir.path(), &format!("shf_{tag}.bin"), pe, &shf_code);
        let c_out = ok(&[arg(&shf), "pseudocode", "--c-like"]);
        assert!(
            !c_out.contains("<< 4u"),
            "shift overflow wrapped mod 32:\n{c_out}"
        );

        // 3. Sequential diamonds structure cleanly with two `if`s and no `goto`/`phi`.
        let seq = write_fixture(
            dir.path(),
            &format!("seq_{tag}.bin"),
            pe,
            &sequential_diamonds(pe),
        );
        let seq_c = ok(&[arg(&seq), "pseudocode", "--c-like"]);
        let seq_ssa = ok(&[arg(&seq), "pseudocode", "--ssa"]);
        assert!(seq_c.matches("if (").count() >= 2, "{seq_c}");
        assert!(!seq_c.contains("goto"), "unexpected goto:\n{seq_c}");
        assert!(!seq_c.contains("phi("), "unexpected phi:\n{seq_c}");
        assert!(seq_ssa.contains("phi("), "expected raw SSA phi:\n{seq_ssa}");

        // 4. Shared-callee CallSummary bridge upgrades caller to Flow::Ready.
        let bridge = write_fixture(
            dir.path(),
            &format!("bridge_{tag}.bin"),
            pe,
            &shared_callee(pe),
        );
        let explain: serde_json::Value =
            serde_json::from_str(&ok(&[arg(&bridge), "explain", "--json"])).unwrap();
        assert!(explain["flow"].get("Ready").is_some(), "{explain}");
        let bridge_c = ok(&[arg(&bridge), "pseudocode", "--c-like"]);
        assert!(bridge_c.contains("return "), "{bridge_c}");

        // 5. Unresolved indirect call stays Flow::Partial.
        let mut ind_code = if pe {
            vec![0xb9, 0x03, 0x00, 0x00, 0x00]
        } else {
            vec![0xbf, 0x03, 0x00, 0x00, 0x00]
        };
        ind_code.extend_from_slice(&[0xff, 0xd0, 0x83, 0xc0, 0x01, 0xc3]);
        let ind = write_fixture(dir.path(), &format!("ind_{tag}.bin"), pe, &ind_code);
        let explain: serde_json::Value =
            serde_json::from_str(&ok(&[arg(&ind), "explain", "--json"])).unwrap();
        assert!(explain["flow"].get("Partial").is_some(), "{explain}");

        // 6. Real-world ops: endbr64, cmp dword [arg1+0x18], 0x1c4f, sar, movsxd.
        let rw = write_fixture(
            dir.path(),
            &format!("rw_{tag}.bin"),
            pe,
            &real_world_ops(pe),
        );
        let explain: serde_json::Value =
            serde_json::from_str(&ok(&[arg(&rw), "explain", "--json"])).unwrap();
        assert!(explain["flow"].get("Ready").is_some(), "{explain}");
        let rw_c = ok(&[arg(&rw), "pseudocode", "--c-like"]);
        assert!(
            rw_c.contains("7247u") || rw_c.contains("0x1c4f"),
            "missing 0x1c4f/7247u compare:\n{rw_c}"
        );
        assert!(rw_c.contains("sar32("), "missing sar32:\n{rw_c}");
    }
}

#[test]
fn r418_project_overlay_reopen_and_undo() {
    let dir = tempfile::tempdir().unwrap();
    // mov eax, [rdi+0x18]; ret
    let fixture = write_fixture(dir.path(), "field.elf", false, &[0x8b, 0x47, 0x18, 0xc3]);
    let db = dir.path().join("project.revium");

    ok(&[arg(&fixture), "import", arg(&db)]);
    fs::remove_file(&fixture).unwrap();

    let (snap, root) = parse_snapshot_and_root(&db);
    let root_hex = format!("{root:#x}");
    let default_name = format!("sub_{root:x}");

    let before_c = ok(&[arg(&db), "inspect", "pseudocode", "--c-like"]);
    let before_ssa = ok(&[arg(&db), "inspect", "pseudocode", "--ssa"]);
    assert!(before_c.contains(&default_name), "{before_c}");

    ok(&[
        arg(&db),
        "edit",
        &snap,
        "0",
        &root_hex,
        "rename",
        "score_header",
    ]);
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "1",
        &root_hex,
        "set-type",
        "field:arg1:+0x18",
        "uint32_t score",
    ]);

    // Reopen project (fresh CLI invocations) and verify C-like reflects overlay while SSA is untouched.
    let overlaid_c = ok(&[arg(&db), "inspect", "pseudocode", "--c-like"]);
    let overlaid_ssa = ok(&[arg(&db), "inspect", "pseudocode", "--ssa"]);
    assert!(overlaid_c.contains("score_header"), "{overlaid_c}");
    assert!(overlaid_c.contains("score"), "{overlaid_c}");
    assert_eq!(overlaid_ssa, before_ssa);

    // Undo both edits and verify default output returns.
    ok(&[arg(&db), "edit", &snap, "2", &root_hex, "undo"]);
    ok(&[arg(&db), "edit", &snap, "3", &root_hex, "undo"]);
    let undone_c = ok(&[arg(&db), "inspect", "pseudocode", "--c-like"]);
    assert!(undone_c.contains(&default_name), "{undone_c}");
    assert!(!undone_c.contains("score_header"), "{undone_c}");
    assert!(!undone_c.contains("score"), "{undone_c}");
    ok(&[arg(&db), "verify"]);
}

#[cfg(feature = "extensions")]
#[test]
fn r418_prepare_c_like_overlay_and_default_invariance() {
    use revium_view::{View, digest};
    use serde_json::{Value, json};
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let dir = tempfile::tempdir().unwrap();
    // mov eax, [rdi+0x18]; ret
    let fixture = write_fixture(dir.path(), "overlay.elf", false, &[0x8b, 0x47, 0x18, 0xc3]);
    let db = dir.path().join("project.revium");
    let default_before_path = dir.path().join("default_before.view");
    let default_after_path = dir.path().join("default_after.view");
    let c_like_view_path = dir.path().join("c_like.view");

    ok(&[arg(&fixture), "import", arg(&db)]);
    let (snap, root) = parse_snapshot_and_root(&db);
    let root_hex = format!("{root:#x}");

    ok(&[arg(&db), "prepare", arg(&default_before_path)]);
    let default_before = View::decode(&fs::read(&default_before_path).unwrap()).unwrap();

    ok(&[
        arg(&db),
        "edit",
        &snap,
        "0",
        &root_hex,
        "rename",
        "packet_len",
    ]);
    ok(&[
        arg(&db),
        "edit",
        &snap,
        "1",
        &root_hex,
        "set-type",
        "field:arg1:+0x18",
        "uint32_t length",
    ]);

    ok(&[arg(&db), "prepare", arg(&default_after_path)]);
    ok(&[arg(&db), "prepare", arg(&c_like_view_path), "--c-like"]);

    // Default view records (ignoring edit revision counter) must NOT leak overlay names/types.
    let default_after_bytes = fs::read(&default_after_path).unwrap();
    let default_after = View::decode(&default_after_bytes).unwrap();
    fn strip_texts(v: &View) -> Vec<(&str, &str)> {
        v.records
            .iter()
            .map(|r| (r.kind.as_str(), r.text.as_str()))
            .collect()
    }
    assert_eq!(strip_texts(&default_before), strip_texts(&default_after));
    assert!(
        !default_after
            .records
            .iter()
            .any(|r| r.text.contains("packet_len") || r.text.contains("length"))
    );

    // --c-like view reflects analyst overlay and differs in digest from default.
    let c_bytes = fs::read(&c_like_view_path).unwrap();
    let c_grant = digest(&c_bytes);
    assert_ne!(c_grant, digest(&default_after_bytes));
    let preview_out = ok(&[arg(&c_like_view_path), "preview"]);
    assert!(preview_out.contains(&format!("SHA-256 {c_grant}")));

    // Live MCP stdio JSON-RPC check: describe_view, list_entities, get_evidence.
    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .args([arg(&c_like_view_path), "mcp", "--grant", &c_grant])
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
                "clientInfo": {"name": "decompiler-r418-test", "version": "1"}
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
    let view_snap = desc["result"]["structuredContent"]["snapshot"]
        .as_str()
        .unwrap()
        .to_owned();

    let list = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "list_entities",
                "arguments": {"view": c_grant, "snapshot": view_snap, "kind": "pseudocode", "limit": 20}
            }
        }),
        &mut stdin,
    );
    assert_ne!(list["result"]["isError"], true);
    let records = list["result"]["structuredContent"]["records"]
        .as_array()
        .unwrap();
    let hit = records
        .iter()
        .find(|r| r["text"].as_str().is_some_and(|t| t.contains("length")))
        .or_else(|| {
            records
                .iter()
                .find(|r| r["text"].as_str().is_some_and(|t| t.contains("packet_len")))
        })
        .unwrap_or_else(|| panic!("overlay missing from MCP pseudocode records: {records:?}"));
    let fact_id = hit["id"].as_str().unwrap().to_owned();

    let ev = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "get_evidence",
                "arguments": {"view": c_grant, "snapshot": view_snap, "fact": fact_id}
            }
        }),
        &mut stdin,
    );
    assert_ne!(ev["result"]["isError"], true);
    assert_eq!(
        ev["result"]["structuredContent"]["records"][0]["id"],
        fact_id
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "MCP server exited with {status}");
}
