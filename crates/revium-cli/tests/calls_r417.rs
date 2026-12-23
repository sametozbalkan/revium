#[path = "../../revium-analysis/tests/support/mod.rs"]
pub mod support;

use revium_analysis::semantics::{InterproceduralReport, SummaryStatus};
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

fn emit_call(code: &mut Vec<u8>, target: usize) {
    let next = code.len() + 5;
    let rel = (target as i64 - next as i64) as i32;
    code.push(0xe8);
    code.extend_from_slice(&rel.to_le_bytes());
}

fn patch_call(code: &mut [u8], site: usize, target: usize) {
    let next = site + 5;
    let rel = (target as i64 - next as i64) as i32;
    code[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
}

/// Shared diamond callee (reused) + nested call chain (mid -> leaf).
fn diamond_and_nested(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(if pe {
        &[0xb9, 0x01, 0x00, 0x00, 0x00]
    } else {
        &[0xbf, 0x01, 0x00, 0x00, 0x00]
    });
    let call1 = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call leaf
    code.extend_from_slice(&[0x41, 0x89, 0xc2]); // mov r10d, eax
    code.extend_from_slice(if pe {
        &[0xb9, 0x02, 0x00, 0x00, 0x00]
    } else {
        &[0xbf, 0x02, 0x00, 0x00, 0x00]
    });
    let call2 = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call leaf (reused)
    code.extend_from_slice(&[0x44, 0x01, 0xd0]); // add eax, r10d
    code.extend_from_slice(&[0x41, 0x89, 0xc3]); // mov r11d, eax
    let call_mid = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call mid -> leaf
    code.extend_from_slice(&[0x44, 0x01, 0xd8]); // add eax, r11d
    code.push(0xc3); // ret

    let leaf = code.len();
    code.extend_from_slice(if pe { &[0x89, 0xc8] } else { &[0x89, 0xf8] }); // mov eax, ecx/edi
    code.extend_from_slice(&[0x83, 0xc0, 0x07]); // add eax, 7
    code.push(0xc3); // ret

    let mid = code.len();
    emit_call(&mut code, leaf);
    code.extend_from_slice(&[0x83, 0xc0, 0x03]); // add eax, 3
    code.push(0xc3); // ret

    patch_call(&mut code, call1, leaf);
    patch_call(&mut code, call2, leaf);
    patch_call(&mut code, call_mid, mid);
    support::preview::arithmetic(pe, &code)
}

/// Five sequential calls to the same leaf callee.
fn five_sequential_calls(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    let mut call_sites = Vec::new();
    for i in 1u8..=5 {
        let mov_imm = if pe {
            [0xb9, i, 0x00, 0x00, 0x00]
        } else {
            [0xbf, i, 0x00, 0x00, 0x00]
        };
        code.extend_from_slice(&mov_imm);
        call_sites.push(code.len());
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        if i == 1 {
            code.extend_from_slice(&[0x41, 0x89, 0xc2]); // mov r10d, eax
        } else {
            code.extend_from_slice(&[0x41, 0x01, 0xc2]); // add r10d, eax
        }
    }
    code.extend_from_slice(&[0x44, 0x89, 0xd0, 0xc3]); // mov eax, r10d; ret

    let leaf = code.len();
    code.extend_from_slice(if pe { &[0x89, 0xc8] } else { &[0x89, 0xf8] });
    code.extend_from_slice(&[0x83, 0xc0, 0x01, 0xc3]); // add eax, 1; ret
    for site in call_sites {
        patch_call(&mut code, site, leaf);
    }
    support::preview::arithmetic(pe, &code)
}

/// Argument pointer write (`[arg1+4] = arg2`), producing a Proven write memory effect.
fn arg_ptr_write(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    let call_site = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.push(0xc3);

    let writer = code.len();
    if pe {
        code.extend_from_slice(&[0x89, 0x51, 0x04]); // mov [rcx+4], edx
    } else {
        code.extend_from_slice(&[0x89, 0x77, 0x04]); // mov [rdi+4], esi
    }
    code.push(0xc3);
    patch_call(&mut code, call_site, writer);
    support::preview::arithmetic(pe, &code)
}

/// Competing alias write: preserves rbx, writes through arg2 ([rsi+4] / [rdx+4]).
fn competing_alias_barrier(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(if pe {
        &[0x48, 0x89, 0xcb] // mov rbx, rcx
    } else {
        &[0x48, 0x89, 0xfb] // mov rbx, rdi
    });
    let call_site = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.extend_from_slice(&[0x8b, 0x43, 0x04, 0xc3]); // mov eax, [rbx+4]; ret

    let writer = code.len();
    code.push(0x53); // push rbx
    if pe {
        code.extend_from_slice(&[0x44, 0x89, 0x42, 0x04]); // mov [rdx+4], r8d
    } else {
        code.extend_from_slice(&[0x89, 0x56, 0x04]); // mov [rsi+4], edx
    }
    code.push(0x5b); // pop rbx
    code.push(0xc3);
    patch_call(&mut code, call_site, writer);
    support::preview::arithmetic(pe, &code)
}

/// Callee-saved `rbx` preservation (`push rbx; mov eax, arg1; pop rbx; ret`).
fn rbx_preserved(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(if pe {
        &[0x48, 0x89, 0xcb] // mov rbx, rcx
    } else {
        &[0x48, 0x89, 0xfb] // mov rbx, rdi
    });
    let call_site = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.extend_from_slice(&[0x8b, 0x43, 0x04, 0xc3]); // mov eax, [rbx+4]; ret

    let helper = code.len();
    code.push(0x53); // push rbx
    code.extend_from_slice(if pe { &[0x89, 0xc8] } else { &[0x89, 0xf8] });
    code.push(0x5b); // pop rbx
    code.push(0xc3);
    patch_call(&mut code, call_site, helper);
    support::preview::arithmetic(pe, &code)
}

/// Direct self-recursion negative control.
fn self_recursive(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    let call_rec = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.push(0xc3);

    let self_rec = code.len();
    code.extend_from_slice(&[0x85, 0xc0, 0x74, 0x07, 0xff, 0xc8]);
    let inner = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.push(0xc3);
    patch_call(&mut code, call_rec, self_rec);
    patch_call(&mut code, inner, self_rec);
    support::preview::arithmetic(pe, &code)
}

/// Mutual recursion negative control (a -> b -> a).
fn mutual_recursive(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    let call_a = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.push(0xc3);

    let a = code.len();
    code.extend_from_slice(&[0x85, 0xc0, 0x74, 0x05]);
    let a_call_b = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.push(0xc3);

    let b = code.len();
    code.extend_from_slice(&[0x85, 0xc0, 0x74, 0x05]);
    let b_call_a = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.push(0xc3);

    patch_call(&mut code, call_a, a);
    patch_call(&mut code, a_call_b, b);
    patch_call(&mut code, b_call_a, a);
    support::preview::arithmetic(pe, &code)
}

/// Unresolved indirect call negative control (`call rax`).
fn indirect_call(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(if pe {
        &[0xb9, 0x03, 0x00, 0x00, 0x00]
    } else {
        &[0xbf, 0x03, 0x00, 0x00, 0x00]
    });
    code.extend_from_slice(&[0xff, 0xd0]); // call rax
    code.extend_from_slice(&[0x83, 0xc0, 0x01, 0xc3]); // add eax, 1; ret
    support::preview::arithmetic(pe, &code)
}

/// Deep call chain exceeding default SummaryBudget::max_depth (6).
fn budget_exhausted_chain(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    let mut patch_sites = Vec::new();
    let mut func_starts = Vec::new();
    // root + f1..f8
    for _ in 0..8 {
        func_starts.push(code.len());
        patch_sites.push(code.len());
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call next
        code.extend_from_slice(&[0x83, 0xc0, 0x01, 0xc3]); // add eax, 1; ret
    }
    let leaf = code.len();
    code.extend_from_slice(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]); // mov eax, 42; ret
    func_starts.push(leaf);
    for (i, site) in patch_sites.into_iter().enumerate() {
        patch_call(&mut code, site, func_starts[i + 1]);
    }
    support::preview::arithmetic(pe, &code)
}

/// Non-fatal LLIL opaque barrier (`cpuid`) followed by continued lifting and a call.
fn llil_cpuid_continue(pe: bool) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
    code.extend_from_slice(&[0x0f, 0xa2]); // cpuid
    code.extend_from_slice(&[0x83, 0xc0, 0x05]); // add eax, 5 (continues after opaque!)
    let call_site = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    code.push(0xc3);
    let leaf = code.len();
    code.extend_from_slice(&[0x83, 0xc0, 0x01, 0xc3]);
    patch_call(&mut code, call_site, leaf);
    support::preview::arithmetic(pe, &code)
}

fn query_summaries_json(bin: &Path) -> InterproceduralReport {
    let raw = ok(&[arg(bin), "calls", "--summaries", "--json"]);
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn cli_calls_summaries_covers_reuse_nesting_memory_and_negative_controls() {
    let dir = tempfile::tempdir().unwrap();
    for (pe, abi) in [(false, "sysv_amd64"), (true, "win64")] {
        let tag = if pe { "pe" } else { "elf" };

        // 1. Shared diamond callee reuse + nested call chain.
        let diamond = dir.path().join(format!("diamond_{tag}.bin"));
        fs::write(&diamond, diamond_and_nested(pe)).unwrap();
        let ip = query_summaries_json(&diamond);
        let text = ok(&[arg(&diamond), "calls", "--summaries"]);
        assert_eq!(ip.abi, abi);
        assert_eq!(ip.calls.len(), 3);
        assert_eq!(ip.summaries.len(), 2);
        assert!(!ip.calls[0].summary_reused);
        assert!(ip.calls[1].summary_reused);
        assert_eq!(ip.calls[1].summary_status, Some(SummaryStatus::Verified));
        assert!(
            ip.summaries.iter().any(|s| !s.nested_calls.is_empty()),
            "expected nested callee summary: {:?}",
            ip.summaries
        );
        assert!(
            text.contains(&format!("ABI {abi}"))
                && text.contains("reused=true")
                && text.contains("Nested callees"),
            "{text}"
        );

        // 2. Five sequential calls (first computes, next four reuse).
        let five = dir.path().join(format!("five_{tag}.bin"));
        fs::write(&five, five_sequential_calls(pe)).unwrap();
        let ip = query_summaries_json(&five);
        assert_eq!(ip.calls.len(), 5);
        assert_eq!(ip.summaries.len(), 1);
        assert!(!ip.calls[0].summary_reused);
        assert!(ip.calls[1..].iter().all(|c| c.summary_reused));
        assert!(
            ip.calls
                .iter()
                .all(|c| c.summary_status == Some(SummaryStatus::Verified))
        );

        // 3. Argument pointer write -> Proven write memory effect.
        let ptr_w = dir.path().join(format!("ptr_write_{tag}.bin"));
        fs::write(&ptr_w, arg_ptr_write(pe)).unwrap();
        let ip = query_summaries_json(&ptr_w);
        let text = ok(&[arg(&ptr_w), "calls", "--summaries"]);
        assert_eq!(ip.summaries[0].status, SummaryStatus::Verified);
        assert_eq!(ip.summaries[0].memory.kind, "Proven");
        assert!(
            ip.summaries[0]
                .memory
                .effects
                .iter()
                .any(|e| e.direction == "write" && e.offset == 4 && e.width_bits == 32),
            "{:?}",
            ip.summaries[0].memory
        );
        assert!(ip.calls[0].memory_barrier);
        assert!(
            ip.calls[0]
                .provenance
                .iter()
                .any(|h| h.role == "callee_mem_write")
        );
        assert!(
            text.contains("mem=Proven") && text.contains("Memory write"),
            "{text}"
        );

        // 4. Competing alias write barrier (preserves rbx yet still raises memory_barrier).
        let alias = dir.path().join(format!("alias_{tag}.bin"));
        fs::write(&alias, competing_alias_barrier(pe)).unwrap();
        let ip = query_summaries_json(&alias);
        assert_eq!(ip.summaries[0].status, SummaryStatus::Verified);
        assert!(ip.summaries[0].preserved_regs.iter().any(|r| r == "rbx"));
        assert!(ip.calls[0].memory_barrier);
        assert_eq!(ip.summaries[0].memory.kind, "Proven");

        // 5. Callee-saved rbx preservation without memory write.
        let rbx = dir.path().join(format!("rbx_{tag}.bin"));
        fs::write(&rbx, rbx_preserved(pe)).unwrap();
        let ip = query_summaries_json(&rbx);
        assert_eq!(ip.summaries[0].status, SummaryStatus::Verified);
        assert!(ip.summaries[0].preserved_regs.iter().any(|r| r == "rbx"));
        assert_eq!(ip.summaries[0].memory.kind, "None");
        assert!(!ip.calls[0].memory_barrier);

        // 6. Self-recursion negative control.
        let srec = dir.path().join(format!("self_rec_{tag}.bin"));
        fs::write(&srec, self_recursive(pe)).unwrap();
        let ip = query_summaries_json(&srec);
        assert_eq!(ip.calls[0].summary_status, Some(SummaryStatus::Recursive));
        assert!(ip.calls[0].memory_barrier);
        assert!(ip.calls[0].preserved_regs.is_empty());
        assert_eq!(ip.summaries[0].memory.kind, "UnknownBarrier");

        // 7. Mutual recursion negative control.
        let mrec = dir.path().join(format!("mutual_rec_{tag}.bin"));
        fs::write(&mrec, mutual_recursive(pe)).unwrap();
        let ip = query_summaries_json(&mrec);
        assert_eq!(ip.calls[0].summary_status, Some(SummaryStatus::Recursive));
        assert!(ip.calls[0].memory_barrier);
        assert!(ip.calls[0].preserved_regs.is_empty());

        // 8. Unresolved indirect call negative control.
        let ind = dir.path().join(format!("indirect_{tag}.bin"));
        fs::write(&ind, indirect_call(pe)).unwrap();
        let ip = query_summaries_json(&ind);
        assert_eq!(ip.calls[0].target, None);
        assert_eq!(ip.calls[0].summary_status, Some(SummaryStatus::Unresolved));
        assert!(ip.calls[0].memory_barrier);
        assert!(ip.calls[0].provenance.iter().any(|h| h.role == "barrier"));

        // 9. Budget exhaustion negative control (depth > default max_depth=6).
        let deep = dir.path().join(format!("deep_{tag}.bin"));
        fs::write(&deep, budget_exhausted_chain(pe)).unwrap();
        let ip = query_summaries_json(&deep);
        assert!(
            ip.summaries
                .iter()
                .any(|s| s.status == SummaryStatus::BudgetExhausted),
            "expected BudgetExhausted in {:?}",
            ip.summaries
        );

        // 10. LLIL non-fatal `cpuid` continuation + barrier.
        let llil = dir.path().join(format!("llil_{tag}.bin"));
        fs::write(&llil, llil_cpuid_continue(pe)).unwrap();
        let ip = query_summaries_json(&llil);
        let text = ok(&[arg(&llil), "calls", "--summaries"]);
        assert!(ip.llil.opaque_instructions >= 1, "{:?}", ip.llil);
        assert!(ip.llil.continued_after_opaque >= 1, "{:?}", ip.llil);
        assert!(
            ip.llil
                .barriers
                .iter()
                .any(|b| b.mnemonic.eq_ignore_ascii_case("cpuid") && !b.fatal_control),
            "{:?}",
            ip.llil.barriers
        );
        assert!(
            text.contains("Opaque barrier") && text.contains("continued after opaque"),
            "{text}"
        );
    }
}

#[test]
fn project_inspect_calls_summaries_survives_reopen_without_original() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("diamond.elf");
    let db = dir.path().join("project.revium");
    fs::write(&fixture, diamond_and_nested(false)).unwrap();

    let raw_cli = ok(&[arg(&fixture), "calls", "--summaries", "--json"]);
    ok(&[arg(&fixture), "import", arg(&db)]);
    fs::remove_file(&fixture).unwrap();

    let inspected = ok(&[arg(&db), "inspect", "calls", "--summaries", "--json"]);
    assert_eq!(inspected, raw_cli);
    ok(&[arg(&db), "verify"]);
}

#[cfg(feature = "extensions")]
#[test]
fn prepared_calls_view_and_mcp_expose_summaries_without_altering_default_digest() {
    use revium_view::{View, digest};
    use serde_json::{Value, json};
    use std::{
        collections::BTreeSet,
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };

    let dir = tempfile::tempdir().unwrap();
    let fixture = dir.path().join("calls.elf");
    let db = dir.path().join("project.revium");
    let default_view_path = dir.path().join("default.view");
    let calls_view_path = dir.path().join("calls.view");

    // Combine diamond reuse, nested call, argument pointer write, and cpuid barrier.
    let mut code = Vec::new();
    code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
    code.extend_from_slice(&[0x0f, 0xa2]); // cpuid (non-fatal opaque barrier)
    code.extend_from_slice(&[0x83, 0xc0, 0x02]); // add eax, 2
    let call_ptr = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call writer (Proven memory effect)
    let call_leaf1 = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call leaf
    let call_leaf2 = code.len();
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call leaf (reused)
    code.push(0xc3);

    let writer = code.len();
    code.extend_from_slice(&[0x89, 0x77, 0x04, 0xc3]); // mov [rdi+4], esi; ret

    let leaf = code.len();
    code.extend_from_slice(&[0x89, 0xf8, 0x83, 0xc0, 0x07, 0xc3]); // mov eax, edi; add eax, 7; ret

    patch_call(&mut code, call_ptr, writer);
    patch_call(&mut code, call_leaf1, leaf);
    patch_call(&mut code, call_leaf2, leaf);
    fs::write(&fixture, support::preview::arithmetic(false, &code)).unwrap();

    ok(&[arg(&fixture), "import", arg(&db)]);
    ok(&[arg(&db), "prepare", arg(&default_view_path)]);
    ok(&[arg(&db), "prepare", arg(&calls_view_path), "--calls"]);

    // 1. Default view must NOT contain any R4.17 call-summary / llil records.
    let default_bytes = fs::read(&default_view_path).unwrap();
    let default_view = View::decode(&default_bytes).unwrap();
    for forbidden in [
        "llil_summary",
        "llil_barrier",
        "call_summary",
        "call_provenance",
        "call_memory_effect",
    ] {
        assert!(
            !default_view.records.iter().any(|r| r.kind == forbidden),
            "default view unexpectedly emitted `{forbidden}`"
        );
    }

    // 2. --calls view passes preview, validates parent-citation ordering, and emits all expected kinds.
    let calls_bytes = fs::read(&calls_view_path).unwrap();
    let calls_grant = digest(&calls_bytes);
    assert_ne!(calls_grant, digest(&default_bytes));
    let preview_out = ok(&[arg(&calls_view_path), "preview"]);
    assert!(preview_out.contains(&format!("SHA-256 {calls_grant}")));

    let calls_view = View::decode(&calls_bytes).unwrap();
    let mut seen_ids = BTreeSet::new();
    for rec in &calls_view.records {
        for parent in &rec.parents {
            assert!(
                seen_ids.contains(parent),
                "record {} references parent {} before it appears",
                rec.id,
                parent
            );
        }
        seen_ids.insert(rec.id.clone());
    }
    for required in [
        "llil_summary",
        "llil_barrier",
        "call_summary",
        "call_memory_effect",
        "call_provenance",
    ] {
        assert!(
            calls_view.records.iter().any(|r| r.kind == required),
            "missing `{required}` in --calls view"
        );
    }

    // 3. Live MCP stdio JSON-RPC session: initialize + list_entities pagination + get_evidence citation check.
    let mut child = Command::new(env!("CARGO_BIN_EXE_revium"))
        .args([arg(&calls_view_path), "mcp", "--grant", &calls_grant])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let send_only = |msg: Value, stdin: &mut std::process::ChildStdin| {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    };
    let mut rpc = |msg: Value, stdin: &mut std::process::ChildStdin| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "MCP server closed stdout unexpectedly");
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
                "clientInfo": {"name": "calls-r417-test", "version": "1"}
            }
        }),
        &mut stdin,
    );
    assert_eq!(init["id"], 1);
    assert!(init["result"]["capabilities"]["tools"].is_object());
    send_only(
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        &mut stdin,
    );

    // Describe view to get snapshot ID.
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

    // Paginate `call_provenance` records with limit=2 across all pages.
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    let mut next_id = 10u64;
    loop {
        let mut args = json!({
            "view": calls_grant,
            "snapshot": snap,
            "kind": "call_provenance",
            "limit": 2
        });
        if let Some(ref c) = cursor {
            args["cursor"] = json!(c);
        }
        let resp = rpc(
            json!({
                "jsonrpc": "2.0",
                "id": next_id,
                "method": "tools/call",
                "params": {"name": "list_entities", "arguments": args}
            }),
            &mut stdin,
        );
        next_id += 1;
        assert_ne!(resp["result"]["isError"], true);
        let page = &resp["result"]["structuredContent"];
        for rec in page["records"].as_array().unwrap() {
            collected.push(rec.clone());
        }
        if page["truncated"].as_bool().unwrap() {
            cursor = page["next_cursor"].as_str().map(str::to_owned);
            assert!(cursor.is_some());
        } else {
            break;
        }
    }
    assert_eq!(collected.len(), 3);
    assert!(
        collected
            .iter()
            .any(|r| r["text"].as_str().unwrap().contains("reused=true")),
        "expected reused provenance hop in {collected:?}"
    );

    // Fetch one call_provenance record and resolve every parent via get_evidence.
    let sample_id = collected[0]["id"].as_str().unwrap().to_owned();
    let rec_resp = rpc(
        json!({
            "jsonrpc": "2.0",
            "id": next_id,
            "method": "tools/call",
            "params": {
                "name": "get_evidence",
                "arguments": {"view": calls_grant, "snapshot": snap, "fact": sample_id}
            }
        }),
        &mut stdin,
    );
    next_id += 1;
    let rec_obj = &rec_resp["result"]["structuredContent"]["records"][0];
    let parents = rec_obj["parents"].as_array().unwrap();
    assert!(!parents.is_empty());
    for parent in parents {
        let pid = parent.as_str().unwrap();
        let p_resp = rpc(
            json!({
                "jsonrpc": "2.0",
                "id": next_id,
                "method": "tools/call",
                "params": {
                    "name": "get_evidence",
                    "arguments": {"view": calls_grant, "snapshot": snap, "fact": pid}
                }
            }),
            &mut stdin,
        );
        next_id += 1;
        assert_ne!(p_resp["result"]["isError"], true);
        assert_eq!(
            p_resp["result"]["structuredContent"]["records"][0]["id"],
            pid
        );
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "MCP server exited with {status}");
}
