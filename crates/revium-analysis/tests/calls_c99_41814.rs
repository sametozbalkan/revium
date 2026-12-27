//! R4.18.14 B integration tests: FP return->arg chains, sparse XMM tracking,
//! Win64 positional coupling ambiguity, tail-call forwarding, void lookalike vs
//! true void, and C99 reconstruction disclosure.
use revium_analysis::Image;
use revium_analysis::semantics::{ANALYSIS_VERSION, Flow, Program, ReturnContractKind};
use serde_json::json;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn build_elf64(code: &[u8]) -> Vec<u8> {
    const TEXT_OFF: usize = 0x1000;
    const TEXT_VA: u64 = 0x401000;
    let shoff = 0x2200usize;
    let mut b = vec![0u8; shoff + 3 * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [(52, 64), (54, 56), (56, 1), (58, 64), (60, 3), (62, 2)] {
        put16(&mut b, at, v);
    }
    let ph = 64;
    put32(&mut b, ph, 1);
    put32(&mut b, ph + 4, 5);
    put64(&mut b, ph + 8, TEXT_OFF as u64);
    put64(&mut b, ph + 16, TEXT_VA);
    put64(&mut b, ph + 24, TEXT_VA);
    put64(&mut b, ph + 32, 0x200);
    put64(&mut b, ph + 40, 0x200);
    put64(&mut b, ph + 48, 0x1000);

    let shstr = shoff + 2 * 64;
    put32(&mut b, shstr + 16, 3);
    let strtab = b"\0.text\0.shstrtab\0";
    let str_off = 0x2000usize;
    b[str_off..str_off + strtab.len()].copy_from_slice(strtab);
    put64(&mut b, shstr + 24, str_off as u64);
    put64(&mut b, shstr + 32, strtab.len() as u64);

    let stext = shoff + 64;
    put32(&mut b, stext, 1);
    put32(&mut b, stext + 4, 1);
    put64(&mut b, stext + 8, 6);
    put64(&mut b, stext + 16, TEXT_VA);
    put64(&mut b, stext + 24, TEXT_OFF as u64);
    put64(&mut b, stext + 32, 0x200);

    b[TEXT_OFF..TEXT_OFF + code.len()].copy_from_slice(code);
    b
}

fn ready_program(code: &[u8]) -> Program {
    let bytes = build_elf64(code);
    let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
    match report.flow {
        Flow::Ready(p) => p,
        Flow::Partial(r) => panic!("expected Ready, got Partial: {r}"),
    }
}

#[test]
fn analysis_version_is_23() {
    assert_eq!(ANALYSIS_VERSION, 25);
}

#[test]
fn void_lookalike_marks_exit_def_consumed_internally() {
    // Shape of lua_pushnumber (0x404210):
    //   endbr64
    //   mov rax, [rdi+0x10]
    //   mov byte ptr [rax+8], 0x13
    //   add rax, 0x10
    //   movsd [rax-0x10], xmm0
    //   mov [rdi+0x10], rax
    //   ret
    let code = [
        0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x8b, 0x47, 0x10, 0xc6, 0x40, 0x08, 0x13, 0x48, 0x83, 0xc0,
        0x10, 0xf2, 0x0f, 0x11, 0x40, 0xf0, 0x48, 0x89, 0x47, 0x10, 0xc3,
    ];
    let program = ready_program(&code);
    let cv = program.c_valid(false).unwrap();
    assert!(cv.is_reconstruction);
    assert!(!cv.forwarded_tail_call);
    assert_eq!(
        cv.return_evidence.kind,
        ReturnContractKind::ObservedExitRegUnverified
    );
    assert_eq!(cv.return_evidence.exit_register.as_deref(), Some("rax"));
    assert!(cv.return_evidence.exit_def_consumed_internally);
    assert!(!cv.return_evidence.c99_placeholder_used);
    assert!(cv.source.contains("Revium C99 reconstruction"));
    assert!(cv.source.to_ascii_lowercase().contains("may be void"));
}

#[test]
fn pure_value_return_and_true_void_are_distinguished() {
    // lea eax, [rdi+rsi*2]; ret
    let pure = ready_program(&[0x8d, 0x04, 0x77, 0xc3]);
    let cv_pure = pure.c_valid(false).unwrap();
    assert_eq!(
        cv_pure.return_evidence.kind,
        ReturnContractKind::ObservedExitRegUnverified
    );
    assert!(!cv_pure.return_evidence.exit_def_consumed_internally);
    assert_eq!(
        cv_pure.return_evidence.exit_register.as_deref(),
        Some("rax")
    );

    // mov [rdi], esi; ret
    let void_fn = ready_program(&[0x89, 0x37, 0xc3]);
    let cv_void = void_fn.c_valid(false).unwrap();
    assert_eq!(
        cv_void.return_evidence.kind,
        ReturnContractKind::ObservedVoidNoExitWrite
    );
    assert_eq!(cv_void.return_evidence.exit_register, None);
    assert!(cv_void.signature.starts_with("void "));
}

#[test]
fn tail_call_wrapper_discloses_forwarded_args_and_placeholder_return() {
    let program: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": {"va": 4217760, "file": 23456, "len": 4},
            "start": 4217760,
            "dominators": [4217760],
            "phis": [],
            "body": [{
                "output": {"id": 0, "ty": "Wide64", "slot": 0},
                "source": {"va": 4217764, "file": 23460, "len": 5},
                "expr": {
                    "AbiCall": {
                        "target": 4330688,
                        "args": [null, null, null, null, null, null],
                        "arg_count": 0,
                        "wide_args": 63,
                        "wide_return": true,
                        "clobbered_mask": 4039,
                        "provenance": "unverified_internal_abi",
                        "tail": true,
                        "writes_memory": true,
                        "unknown_mem_effects": true,
                        "xmm_clobbered_mask": 65535
                    }
                }
            }],
            "exit": {"Return": {"Def": 0}},
            "end": {"va": 4217764, "file": 23460, "len": 5}
        }]
    }))
    .unwrap();
    let cv = program.c_valid(false).unwrap();
    assert!(cv.is_reconstruction);
    assert!(cv.forwarded_tail_call);
    assert_eq!(
        cv.return_evidence.kind,
        ReturnContractKind::TailCallForwardedUnknown
    );
    assert!(cv.return_evidence.c99_placeholder_used);
    assert!(cv.call_evidence[0].tail);
    assert!(cv.call_evidence[0].forwarded_args_unknown);
    assert!(cv.source.contains("tail-call"));
    assert!(cv.source.contains("placeholder"));
    let clike = program
        .c_like(false)
        .unwrap()
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(clike.contains("tail_call_forwarded_unknown"), "{clike}");
    assert!(
        program
            .signature_hint(false)
            .contains("tail_call_forwarded_unknown")
    );
}

#[test]
fn fp_exp_chain_discloses_inferred_return_and_renamed_stdlib_import() {
    let program: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": {"va": 4295312, "file": 101008, "len": 4},
            "start": 4295312,
            "dominators": [4295312],
            "phis": [],
            "body": [
                {
                    "output": {"id": 0, "ty": "Float64", "slot": 143},
                    "source": {"va": 4295330, "file": 101026, "len": 5},
                    "expr": {
                        "AbiCall": {
                            "target": 4223088,
                            "args": [{"Input": 7}, null, null, null, null, null],
                            "arg_count": 1,
                            "wide_args": 1,
                            "wide_return": true,
                            "clobbered_mask": 4039,
                            "provenance": "unverified_internal_abi",
                            "fp_return": "Float64",
                            "writes_memory": true,
                            "unknown_mem_effects": true,
                            "xmm_clobbered_mask": 65535
                        }
                    }
                },
                {
                    "output": {"id": 1, "ty": "Float64", "slot": 143},
                    "source": {"va": 4295335, "file": 101031, "len": 5},
                    "expr": {
                        "AbiCall": {
                            "target": 4203984,
                            "args": [{"Def": 0}, null, null, null, null, null],
                            "arg_count": 1,
                            "wide_args": 63,
                            "wide_return": true,
                            "clobbered_mask": 4039,
                            "provenance": "external_abi_import",
                            "import_name": "exp",
                            "fp_args": 1,
                            "fp_return": "Float64",
                            "writes_memory": true,
                            "unknown_mem_effects": true,
                            "xmm_clobbered_mask": 65535
                        }
                    }
                },
                {
                    "output": {"id": 2, "ty": "Word32", "slot": 0},
                    "source": {"va": 4295350, "file": 101046, "len": 5},
                    "expr": {"Constant32": 1}
                }
            ],
            "exit": {"Return": {"Def": 2}},
            "end": {"va": 4295359, "file": 101055, "len": 1}
        }]
    }))
    .unwrap();
    let cv = program.c_valid(false).unwrap();
    assert!(cv.source.contains("double exp_ov(double)"), "{}", cv.source);
    assert!(cv.source.contains("exp_ov(fp0)"), "{}", cv.source);
    assert_eq!(
        cv.call_evidence[0].fp_return_source,
        "inferred_from_resume_call"
    );
    assert_eq!(cv.call_evidence[0].observed_return_consumers, vec!["xmm0"]);
    assert_eq!(cv.call_evidence[1].import_name.as_deref(), Some("exp"));
    assert_eq!(cv.call_evidence[1].observed_fp_args, vec!["xmm0"]);
    assert_eq!(cv.call_evidence[1].fp_return_source, "imported_signature");
    assert!(cv.synthetic_decls.iter().any(|s| {
        s.c_name == "exp_ov"
            && s.original_name.as_deref() == Some("exp")
            && s.kind == "renamed_stdlib_import"
    }));
}

#[test]
fn sparse_xmm1_is_not_compacted_and_win64_slot0_ambiguity_is_reported() {
    let sysv: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": null,
            "start": 4202496,
            "dominators": [4202496],
            "phis": [],
            "body": [
                {
                    "output": {"id": 0, "ty": "Float64", "slot": 144},
                    "source": {"va": 4202496, "file": 0, "len": 4},
                    "expr": "FloatZero64"
                },
                {
                    "output": {"id": 1, "ty": "Wide64", "slot": 0},
                    "source": {"va": 4202500, "file": 4, "len": 5},
                    "expr": {
                        "AbiCall": {
                            "target": 4206592,
                            "args": [{"Def": 0}, null, null, null, null, null],
                            "arg_count": 1,
                            "wide_args": 63,
                            "wide_return": true,
                            "clobbered_mask": 4039,
                            "provenance": "unverified_internal_abi",
                            "fp_args": 1,
                            "writes_memory": true,
                            "unknown_mem_effects": true,
                            "xmm_clobbered_mask": 65535
                        }
                    }
                }
            ],
            "exit": {"Return": {"Def": 1}},
            "end": {"va": 4202505, "file": 9, "len": 1}
        }]
    }))
    .unwrap();
    let sysv_ce = sysv.call_evidence(false);
    assert_eq!(sysv_ce[0].observed_fp_args, vec!["xmm1"]);
    assert!(!sysv_ce[0].observed_fp_args.contains(&"xmm0".to_owned()));

    let win: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": null,
            "start": 5368713216u64,
            "dominators": [5368713216u64],
            "phis": [],
            "body": [
                {
                    "output": {"id": 0, "ty": "Word32", "slot": 1},
                    "source": {"va": 5368713216u64, "file": 0, "len": 5},
                    "expr": {"Constant32": 7}
                },
                {
                    "output": {"id": 1, "ty": "Float64", "slot": 143},
                    "source": {"va": 5368713221u64, "file": 5, "len": 4},
                    "expr": "FloatZero64"
                },
                {
                    "output": {"id": 2, "ty": "Wide64", "slot": 0},
                    "source": {"va": 5368713225u64, "file": 9, "len": 5},
                    "expr": {
                        "AbiCall": {
                            "target": 5368717312u64,
                            "args": [{"Def": 1}, null, null, null, null, null],
                            "arg_count": 1,
                            "wide_args": 63,
                            "wide_return": true,
                            "clobbered_mask": 3847,
                            "provenance": "unverified_internal_abi",
                            "fp_args": 1,
                            "writes_memory": true,
                            "unknown_mem_effects": true,
                            "xmm_clobbered_mask": 63
                        }
                    }
                }
            ],
            "exit": {"Return": {"Def": 2}},
            "end": {"va": 5368713230u64, "file": 14, "len": 1}
        }]
    }))
    .unwrap();
    let win_cv = win.c_valid(true).unwrap();
    assert!(
        win_cv.call_evidence[0]
            .ambiguous_positional_slots
            .contains(&0)
    );
    assert!(win_cv.assumptions.iter().any(|a| a.contains("ambiguous")));
}

#[test]
fn m1_comment_injection_and_s3_sanitized_import_kind() {
    let program: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": null,
            "start": 4202496,
            "dominators": [4202496],
            "phis": [],
            "body": [{
                "output": {"id": 0, "ty": "Wide64", "slot": 0},
                "source": {"va": 4202496, "file": 0, "len": 5},
                "expr": {
                    "AbiCall": {
                        "target": 4206592,
                        "args": [null, null, null, null, null, null],
                        "arg_count": 0,
                        "wide_args": 63,
                        "wide_return": true,
                        "clobbered_mask": 4039,
                        "provenance": "external_abi_import",
                        "import_name": "exp*/int injected=1;/*",
                        "writes_memory": true,
                        "unknown_mem_effects": true,
                        "xmm_clobbered_mask": 65535
                    }
                }
            }],
            "exit": {"Return": {"Def": 0}},
            "end": {"va": 4202501, "file": 5, "len": 1}
        }]
    }))
    .unwrap();
    let cv = program.c_valid(false).unwrap();
    assert!(
        !cv.source.contains("*/int injected=1;/*"),
        "comment injection escaped: {}",
        cv.source
    );
    assert!(cv.synthetic_decls.iter().any(|s| {
        s.original_name.as_deref() == Some("exp*/int injected=1;/*") && s.kind == "sanitized_import"
    }));
    if let Ok(mut child) = std::process::Command::new("gcc")
        .args([
            "-x",
            "c",
            "-std=c99",
            "-fsyntax-only",
            "-Wall",
            "-Wextra",
            "-",
        ])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cv.source.as_bytes());
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "gcc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn m2_expf_preserves_float32_typing_and_s1_reports_imported_signature() {
    let program: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": null,
            "start": 4202496,
            "dominators": [4202496],
            "phis": [],
            "body": [{
                "output": {"id": 0, "ty": "Float32", "slot": 143},
                "source": {"va": 4202496, "file": 0, "len": 5},
                "expr": {
                    "AbiCall": {
                        "target": 4203984,
                        "args": [{"Input": 143}, null, null, null, null, null],
                        "arg_count": 1,
                        "wide_args": 63,
                        "wide_return": true,
                        "clobbered_mask": 4039,
                        "provenance": "external_abi_import",
                        "import_name": "expf",
                        "fp_args": 1,
                        "fp_return": "Float32",
                        "writes_memory": true,
                        "unknown_mem_effects": true,
                        "xmm_clobbered_mask": 65535
                    }
                }
            }],
            "exit": {"Return": {"Def": 0}},
            "end": {"va": 4202501, "file": 5, "len": 1}
        }]
    }))
    .unwrap();
    let cv = program.c_valid(false).unwrap();
    assert!(
        cv.source.contains("extern float expf_ov(float);"),
        "{}",
        cv.source
    );
    assert!(
        cv.signature.contains("float fp_arg1"),
        "expected float param, got {}",
        cv.signature
    );
    assert_eq!(
        cv.return_evidence.kind,
        ReturnContractKind::ImportedSignature
    );
    assert_eq!(cv.return_evidence.exit_register.as_deref(), Some("xmm0"));
    assert!(cv.synthetic_decls.iter().any(|s| {
        s.c_name == "expf_ov"
            && s.original_name.as_deref() == Some("expf")
            && s.kind == "renamed_stdlib_import"
    }));
}

#[test]
fn m3_win64_live_in_rcx_read_and_exp_import_coupling() {
    let ambig: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": null,
            "start": 5368713216u64,
            "dominators": [5368713216u64],
            "phis": [],
            "body": [
                {
                    "output": {"id": 0, "ty": "Word32", "slot": 0},
                    "source": {"va": 5368713216u64, "file": 0, "len": 2},
                    "expr": {"Field32": {"base": {"Input": 1}, "offset": 0}}
                },
                {
                    "output": {"id": 1, "ty": "Word32", "slot": 8},
                    "source": {"va": 5368713218u64, "file": 2, "len": 6},
                    "expr": {"Constant32": 5}
                },
                {
                    "output": {"id": 2, "ty": "Float64", "slot": 143},
                    "source": {"va": 5368713224u64, "file": 8, "len": 4},
                    "expr": {"FloatBin64": ["Add", {"Input": 143}, {"Input": 143}]}
                },
                {
                    "output": {"id": 3, "ty": "Wide64", "slot": 0},
                    "source": {"va": 5368713228u64, "file": 12, "len": 5},
                    "expr": {
                        "AbiCall": {
                            "target": 5368717312u64,
                            "args": [{"Input": 1}, null, {"Def": 1}, null, null, null],
                            "arg_count": 3,
                            "wide_args": 63,
                            "wide_return": true,
                            "clobbered_mask": 3847,
                            "provenance": "unverified_internal_abi",
                            "fp_args": 0,
                            "xmm_clobbered_mask": 63
                        }
                    }
                }
            ],
            "exit": {"Return": {"Def": 3}},
            "end": {"va": 5368713233u64, "file": 17, "len": 1}
        }]
    }))
    .unwrap();
    let ce = ambig.call_evidence(true);
    assert!(
        ce[0].ambiguous_positional_slots.contains(&0),
        "expected slot 0 ambiguous when live-in rcx is read and xmm0 defined: {:?}",
        ce[0].ambiguous_positional_slots
    );

    let win_exp: Program = serde_json::from_value(json!({
        "nodes": [{
            "marker": null,
            "start": 5368713216u64,
            "dominators": [5368713216u64],
            "phis": [],
            "body": [
                {
                    "output": {"id": 0, "ty": "Word32", "slot": 8},
                    "source": {"va": 5368713216u64, "file": 0, "len": 6},
                    "expr": {"Constant32": 5}
                },
                {
                    "output": {"id": 1, "ty": "Float64", "slot": 143},
                    "source": {"va": 5368713222u64, "file": 6, "len": 5},
                    "expr": {
                        "AbiCall": {
                            "target": 5368717312u64,
                            "args": [{"Input": 143}, null, {"Def": 0}, null, null, null],
                            "arg_count": 3,
                            "wide_args": 63,
                            "wide_return": true,
                            "clobbered_mask": 3847,
                            "provenance": "external_abi_import",
                            "import_name": "exp",
                            "fp_args": 1,
                            "fp_return": "Float64",
                            "xmm_clobbered_mask": 63
                        }
                    }
                }
            ],
            "exit": {"Return": {"Def": 1}},
            "end": {"va": 5368713227u64, "file": 11, "len": 1}
        }]
    }))
    .unwrap();
    let ce_exp = win_exp.call_evidence(true);
    assert_eq!(ce_exp[0].observed_fp_args, vec!["xmm0"]);
    assert!(ce_exp[0].ambiguous_positional_slots.is_empty());
}
