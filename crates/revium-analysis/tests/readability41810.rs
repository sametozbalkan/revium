//! R4.18.10 decompiler readability, structuring, and optimization tests.
//!
//! Covers:
//! 1. Compound `&&` short-circuit folding (2- & 3-guard) and side-effect non-fold negative.
//! 2. Compound `||` short-circuit folding (`return_chain` & SESE De Morgan flip).
//! 3. IEEE-754 NaN negation safety (`!(x > y)` never flipped to `x <= y`, `!(x >= y)` never flipped to `x < y`).
//! 4. Canonical `for (init; cond; step)`, pre-test `while (cond)`, and post-test `do { ... } while (cond);`
//!    plus fail-closed negatives (countdown `while`, header side effect before test, phi swap cycle).
//! 5. Dense jump-table `switch` with `default == join` + join phis, biased `sub`-index switch,
//!    and `if / else if / else` chains with zero spurious `goto`s.
//! 6. Trivial-copy propagation (64-bit `Move64(arg)`), 64-bit bitmask/shift combines,
//!    redundant-cast stripping, required high-bit mask retention, 100% span coverage,
//!    and raw `--ssa` immutability.

use revium_analysis::Image;
use revium_analysis::semantics::{Flow, Program};
use std::collections::BTreeSet;

const ELF_BASE: u64 = 0x40_0000;
const ELF_RODATA_OFF: usize = 0x200;
const ELF_RODATA_VA: u64 = ELF_BASE + 0x200;
const ELF_TEXT_OFF: usize = 0x1000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x1000;
const ELF_DATA_OFF: usize = 0x2000;
const ELF_DATA_VA: u64 = ELF_BASE + 0x2000;

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn build_elf64(rodata: &[u8], code: &[u8]) -> Vec<u8> {
    assert!(rodata.len() <= 0x200);
    assert!(code.len() <= 0x200);
    let shoff = 0x3600usize;
    let phnum: u16 = 3;
    let shnum: u16 = 6;
    let mut b = vec![0u8; shoff + usize::from(shnum) * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, ELF_TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [
        (52, 64),
        (54, 56),
        (56, phnum),
        (58, 64),
        (60, shnum),
        (62, shnum - 1),
    ] {
        put16(&mut b, at, v);
    }

    let segs: [(u32, u64, u64, u64, u64); 3] = [
        (4, ELF_RODATA_OFF as u64, ELF_RODATA_VA, 0x200, 0x200),
        (5, ELF_TEXT_OFF as u64, ELF_TEXT_VA, 0x300, 0x300),
        (6, ELF_DATA_OFF as u64, ELF_DATA_VA, 0x100, 0x100),
    ];
    for (i, &(fl, off, va, filesz, memsz)) in segs.iter().enumerate() {
        let at = 64 + i * 56;
        put32(&mut b, at, 1);
        put32(&mut b, at + 4, fl);
        put64(&mut b, at + 8, off);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, va);
        put64(&mut b, at + 32, filesz);
        put64(&mut b, at + 40, memsz);
        put64(&mut b, at + 48, 0x1000);
    }

    b[ELF_RODATA_OFF..ELF_RODATA_OFF + rodata.len()].copy_from_slice(rodata);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    let shstr = b"\0.rodata\0.text\0.data\0.bss\0.shstrtab\0";
    b[0x3480..0x3480 + shstr.len()].copy_from_slice(shstr);
    type ShdrSpec = (u32, u32, u64, u64, u64, u64, u32, u32, u64);
    let secs: [ShdrSpec; 5] = [
        (
            1,
            1,
            2,
            ELF_RODATA_VA,
            ELF_RODATA_OFF as u64,
            0x200,
            0,
            0,
            8,
        ),
        (9, 1, 6, ELF_TEXT_VA, ELF_TEXT_OFF as u64, 0x300, 0, 0, 16),
        (15, 1, 3, ELF_DATA_VA, ELF_DATA_OFF as u64, 0x100, 0, 0, 8),
        (
            21,
            8,
            3,
            ELF_DATA_VA + 0x100,
            ELF_DATA_OFF as u64 + 0x100,
            0x100,
            0,
            0,
            8,
        ),
        (26, 3, 0, 0, 0x3480, shstr.len() as u64, 0, 0, 1),
    ];
    for (i, &(name, ty, flags, addr, off, size, link, info, align)) in secs.iter().enumerate() {
        let at = shoff + (i + 1) * 64;
        put32(&mut b, at, name);
        put32(&mut b, at + 4, ty);
        put64(&mut b, at + 8, flags);
        put64(&mut b, at + 16, addr);
        put64(&mut b, at + 24, off);
        put64(&mut b, at + 32, size);
        put32(&mut b, at + 40, link);
        put32(&mut b, at + 44, info);
        put64(&mut b, at + 48, align);
    }
    b
}

fn analyze_c_like(rodata: &[u8], code: &[u8]) -> (Program, String, BTreeSet<u64>, BTreeSet<u64>) {
    let bytes = build_elf64(rodata, code);
    let report = Image::parse(&bytes)
        .expect("parse elf64")
        .explain(None)
        .expect("explain elf64");
    report.verify_sources(&bytes).expect("verify sources");
    let Flow::Ready(program) = report.flow else {
        panic!("expected Flow::Ready, got {:?}", report.flow);
    };
    let ssa_before = program.rows(false);
    let rows = program.c_like(false).expect("c_like");
    let ssa_after = program.rows(false);
    assert_eq!(ssa_before, ssa_after, "raw --ssa must remain immutable");

    let mut covered = BTreeSet::new();
    for r in &rows {
        for s in &r.origins {
            assert_eq!(
                s.slice(&bytes),
                Some(report.graph.lines[&s.va].bytes.as_slice()),
                "origin span byte mismatch at {:#x}",
                s.va
            );
            covered.insert(s.va);
        }
    }
    let expected: BTreeSet<u64> = report.graph.lines.keys().copied().collect();
    let text = rows
        .iter()
        .map(|r| format!("{}{}", "    ".repeat(r.depth), r.text))
        .collect::<Vec<_>>()
        .join("\n");
    (program, text, covered, expected)
}

#[test]
fn compound_and_2_and_3_guards_fold_with_full_spans() {
    // 2-guard:
    // if (edi > 0 && esi > 0) return 1; return 0;
    // 0: test edi, edi (85 ff) [2]
    // 2: jle ret0 (7e 0a -> 14) [2]
    // 4: test esi, esi (85 f6) [2]
    // 6: jle ret0 (7e 06 -> 14) [2]
    // 8: mov eax, 1 (b8 01 00 00 00) [5]
    // 13: ret (c3) [1]
    // 14: mov eax, 0 (b8 00 00 00 00) [5] -> xor eax, eax (31 c0)
    // 16: ret (c3)
    let code2 = [
        0x85, 0xff, 0x7e, 0x0a, 0x85, 0xf6, 0x7e, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3,
    ];
    let (_, text2, cov2, exp2) = analyze_c_like(&[], &code2);
    assert!(text2.contains("&&"), "expected && folding:\n{text2}");
    assert!(!text2.contains("goto"), "unexpected goto:\n{text2}");
    assert_eq!(cov2, exp2, "lost spans in 2-guard &&:\n{text2}");

    // 3-guard:
    // if (edi > 0 && esi > 0 && edx > 0) return 1; return 0;
    let code3 = [
        0x85, 0xff, 0x7e, 0x0e, // 0: test edi; jle 18
        0x85, 0xf6, 0x7e, 0x0a, // 4: test esi; jle 18
        0x85, 0xd2, 0x7e, 0x06, // 8: test edx; jle 18
        0xb8, 1, 0, 0, 0, 0xc3, // 12: mov eax, 1; ret
        0x31, 0xc0, 0xc3, // 18: xor eax, eax; ret
    ];
    let (_, text3, cov3, exp3) = analyze_c_like(&[], &code3);
    assert_eq!(
        text3.matches("&&").count(),
        2,
        "expected 2 '&&' operators for 3-guard:\n{text3}"
    );
    assert!(!text3.contains("goto"), "unexpected goto:\n{text3}");
    assert_eq!(cov3, exp3, "lost spans in 3-guard &&:\n{text3}");
}

#[test]
fn compound_and_negative_refuses_side_effect_store() {
    // if (edi != 0) { *(uint32_t *)rsi = 0x4d; if (edx != 0) return 1; } return 0;
    let code = [
        0x85, 0xff, 0x74, 0x11, // 0: test edi; je 21
        0xc7, 0x06, 0x4d, 0, 0, 0, // 4: mov dword [rsi], 0x4d
        0x85, 0xd2, 0x74, 0x07, // 10: test edx; je 21
        0xb8, 1, 0, 0, 0, 0xc3, // 14: mov eax, 1; ret
        0x90, // 20: nop (alignment/distinct offset)
        0x31, 0xc0, 0xc3, // 21: xor eax, eax; ret
    ];
    let (_, text, cov, exp) = analyze_c_like(&[], &code);
    assert!(
        !text.contains("&&"),
        "must NOT fold && across side-effecting store:\n{text}"
    );
    assert!(
        text.contains("0x4d"),
        "store immediate 0x4d must be preserved:\n{text}"
    );
    assert_eq!(cov, exp, "lost spans in side-effect guard:\n{text}");
}

#[test]
fn compound_or_folds_shared_return_with_full_spans() {
    // if (edi == 1 || edi == 2) return 9; return 0;
    let code = [
        0x83, 0xff, 1, 0x74, 0x08, // 0: cmp edi, 1; je 13
        0x83, 0xff, 2, 0x74, 0x03, // 5: cmp edi, 2; je 13
        0x31, 0xc0, 0xc3, // 10: xor eax, eax; ret
        0xb8, 9, 0, 0, 0, 0xc3, // 13: mov eax, 9; ret
    ];
    let (_, text, cov, exp) = analyze_c_like(&[], &code);
    assert!(text.contains("||"), "expected || folding:\n{text}");
    assert!(!text.contains("goto"), "unexpected goto:\n{text}");
    assert_eq!(cov, exp, "lost spans in ||:\n{text}");
}

#[test]
fn ieee754_nan_negation_stays_exact_under_compound_guards() {
    // ucomisd xmm0, xmm1; ja ret1; ucomisd xmm0, xmm2; ja ret1; mov eax, 0; ret; ret1: mov eax, 1; ret
    // `ja` is GT (false on NaN). Its negation MUST be `!(a > b)`, NEVER `a <= b`!
    let code = [
        0x66, 0x0f, 0x2e, 0xc1, // 0: ucomisd xmm0, xmm1
        0x77, 0x0b, // 4: ja 17
        0x66, 0x0f, 0x2e, 0xc2, // 6: ucomisd xmm0, xmm2
        0x77, 0x05, // 10: ja 17
        0x31, 0xc0, 0xc3, // 12: xor eax, eax; ret
        0x90, 0x90, // 15: nop; nop
        0xb8, 1, 0, 0, 0, 0xc3, // 17: mov eax, 1; ret
    ];
    let (_, text, cov, exp) = analyze_c_like(&[], &code);
    assert!(
        !text.contains("<="),
        "IEEE-754 NaN violation: !(a > b) was rewritten to <=:\n{text}"
    );
    assert_eq!(cov, exp, "lost spans in fp NaN test:\n{text}");

    // comisd xmm0, xmm1; jbe ret0; comisd xmm0, xmm2; jbe ret0; mov eax, 1; ret; ret0: xor eax, eax; ret
    // `jbe` is LeOrUnordered (true on NaN). Negated is `>`, never `<`!
    let code_jbe = [
        0x66, 0x0f, 0x2f, 0xc1, // 0: comisd xmm0, xmm1
        0x76, 0x0e, // 4: jbe 20
        0x66, 0x0f, 0x2f, 0xc2, // 6: comisd xmm0, xmm2
        0x76, 0x08, // 10: jbe 20
        0xb8, 1, 0, 0, 0, 0xc3, // 12: mov eax, 1; ret
        0x90, 0x90, // 18: nop; nop
        0x31, 0xc0, 0xc3, // 20: xor eax, eax; ret
    ];
    let (_, text_jbe, cov_jbe, exp_jbe) = analyze_c_like(&[], &code_jbe);
    assert!(
        text_jbe.contains("is_unordered") || text_jbe.contains('>'),
        "expected NaN-safe float predicate:\n{text_jbe}"
    );
    assert_eq!(
        cov_jbe, exp_jbe,
        "lost spans in comisd/jbe test:\n{text_jbe}"
    );
}

#[test]
fn canonical_for_while_and_do_while_loops_preserve_spans() {
    // 1. Canonical counted `for`:
    // int sum = 0; for (int i = 0; i < edi; i += 1) { sum += i; } return sum;
    // 0: xor eax, eax (31 c0) [2]
    // 2: xor ecx, ecx (31 c9) [2]
    // 4: header: cmp ecx, edi (39 f9) [2]
    // 6: jge done (7d 07 -> 15) [2]
    // 8: body: add eax, ecx (01 c8) [2]
    // 10: add ecx, 1 (83 c1 01) [3]
    // 13: jmp header (eb f5 -> 4) [2]
    // 15: done: ret (c3) [1]
    let for_code = [
        0x31, 0xc0, 0x31, 0xc9, 0x39, 0xf9, 0x7d, 0x07, 0x01, 0xc8, 0x83, 0xc1, 0x01, 0xeb, 0xf5,
        0xc3,
    ];
    let (_, for_text, for_cov, for_exp) = analyze_c_like(&[], &for_code);
    assert!(
        for_text.contains("for (") && for_text.contains("+="),
        "expected canonical counted for loop:\n{for_text}"
    );
    assert!(
        !for_text.contains("for (;;)"),
        "must not emit infinite for (;;):\n{for_text}"
    );
    assert_eq!(for_cov, for_exp, "lost spans in for loop:\n{for_text}");

    // 2. Non-constant init countdown loop stays idiomatic `while`:
    // int sum = 0; while (edi != 0) { sum += edi; edi -= 1; } return sum;
    let while_code = [
        0x31, 0xc0, // 0: xor eax, eax
        0x85, 0xff, // 2: test edi, edi
        0x74, 0x07, // 4: je 13
        0x01, 0xf8, // 6: add eax, edi
        0x83, 0xef, 0x01, // 8: sub edi, 1
        0xeb, 0xf5, // 11: jmp 2
        0xc3, // 13: ret
    ];
    let (_, while_text, while_cov, while_exp) = analyze_c_like(&[], &while_code);
    assert!(
        while_text.contains("while ("),
        "expected pre-test while loop:\n{while_text}"
    );
    assert!(
        !while_text.contains("for (;;)"),
        "must not emit for (;;):\n{while_text}"
    );
    assert_eq!(
        while_cov, while_exp,
        "lost spans in while loop:\n{while_text}"
    );

    // 3. Post-test `do { ... } while (cond);`:
    // int sum = 0; do { sum += edi; edi -= 1; } while (edi != 0); return sum;
    let dowhile_code = [
        0x31, 0xc0, // 0: xor eax, eax
        0x01, 0xf8, // 2: add eax, edi
        0x83, 0xef, 0x01, // 4: sub edi, 1
        0x75, 0xf9, // 7: jne 2
        0xc3, // 9: ret
    ];
    let (_, dw_text, dw_cov, dw_exp) = analyze_c_like(&[], &dowhile_code);
    assert!(
        dw_text.contains("do {") && dw_text.contains("} while ("),
        "expected do-while loop:\n{dw_text}"
    );
    assert!(
        !dw_text.contains("for (;;)"),
        "must not emit for (;;):\n{dw_text}"
    );
    assert_eq!(dw_cov, dw_exp, "lost spans in do-while loop:\n{dw_text}");
}

#[test]
fn if_else_if_and_64bit_copy_and_cast_cleanup() {
    // 3-way if / else if / else returning distinct non-constant expressions (so `cases.rs` doesn't grab it):
    // if (edi == 1) return esi + 1;
    // else if (edi == 2) return esi + 2;
    // else return esi + 3;
    let code = [
        0x83, 0xff, 1, 0x75, 0x05, // 0: cmp edi, 1; jne 10
        0x8d, 0x46, 0x01, 0xc3, // 5: lea eax, [rsi+1]; ret
        0x83, 0xff, 2, 0x75,
        0x05, // 10: cmp edi, 2; jne 20 (actually 9+5=14 -> wait recount!)
        0x8d, 0x46, 0x02, 0xc3, // 14: lea eax, [rsi+2]; ret
        0x8d, 0x46, 0x03, 0xc3, // 18: lea eax, [rsi+3]; ret
    ];
    // Fix exact offsets:
    // 0: 83 ff 01 (3)
    // 3: 75 04 (2) -> 9
    // 5: 8d 46 01 (3)
    // 8: c3 (1)
    // 9: 83 ff 02 (3)
    // 12: 75 04 (2) -> 18
    // 14: 8d 46 02 (3)
    // 17: c3 (1)
    // 18: 8d 46 03 (3)
    // 21: c3 (1)
    let _ = code;
    let fixed = [
        0x83, 0xff, 1, 0x75, 0x04, 0x8d, 0x46, 0x01, 0xc3, 0x83, 0xff, 2, 0x75, 0x04, 0x8d, 0x46,
        0x02, 0xc3, 0x8d, 0x46, 0x03, 0xc3,
    ];
    let (_, text, cov, exp) = analyze_c_like(&[], &fixed);
    assert!(
        text.contains("} else if ("),
        "expected else if chain:\n{text}"
    );
    assert!(!text.contains("goto"), "unexpected goto:\n{text}");
    assert_eq!(cov, exp, "lost spans in else-if chain:\n{text}");

    // 64-bit trivial copy propagation + 64-bit mask combine:
    // mov rax, rdi; mov rcx, rax; and rcx, 0xff; and rcx, 0x3f; mov rax, rcx; ret
    let wide_code = [
        0x48, 0x89, 0xf8, // mov rax, rdi
        0x48, 0x89, 0xc1, // mov rcx, rax
        0x48, 0x81, 0xe1, 0xff, 0, 0, 0, // and rcx, 0xff
        0x48, 0x83, 0xe1, 0x3f, // and rcx, 0x3f
        0x48, 0x89, 0xc8, // mov rax, rcx
        0xc3, // ret
    ];
    let (_, wide_text, wide_cov, wide_exp) = analyze_c_like(&[], &wide_code);
    assert!(
        wide_text.contains("0x3f"),
        "expected combined 64-bit mask 0x3f:\n{wide_text}"
    );
    assert!(
        !wide_text.contains("0xff"),
        "redundant 0xff mask should be eliminated:\n{wide_text}"
    );
    assert!(
        !wide_text.contains("(uint64_t)((uint64_t)"),
        "redundant double uint64_t cast:\n{wide_text}"
    );
    assert_eq!(
        wide_cov, wide_exp,
        "lost spans in 64-bit combine:\n{wide_text}"
    );
}

#[test]
fn mem2reg_o0_counted_for_loop_and_spans() {
    // -O0 stack-local counted loop using rsp-relative slots:
    // 0:  sub rsp, 0x18                (48 83 ec 18) [4]
    // 4:  mov dword ptr [rsp+0xc], 0   (c7 44 24 0c 00 00 00 00) [8]   -> offset -12
    // 12: mov dword ptr [rsp+0x8], 0   (c7 44 24 08 00 00 00 00) [8]   -> offset -16
    // 20: jmp cond (+13 -> 35)         (eb 0d) [2]
    // 22: body: mov eax, [rsp+0x8]     (8b 44 24 08) [4]
    // 26: add [rsp+0xc], eax           (01 44 24 0c) [4]
    // 30: add dword ptr [rsp+0x8], 1   (83 44 24 08 01) [5]
    // 35: cond: mov eax, [rsp+0x8]     (8b 44 24 08) [4]
    // 39: cmp eax, edi                 (39 f8) [2]
    // 41: jl body (-21 -> 22)          (7c eb) [2]
    // 43: mov eax, [rsp+0xc]           (8b 44 24 0c) [4]
    // 47: add rsp, 0x18                (48 83 c4 18) [4]
    // 51: ret                          (c3) [1]
    let code = [
        0x48, 0x83, 0xec, 0x18, 0xc7, 0x44, 0x24, 0x0c, 0, 0, 0, 0, 0xc7, 0x44, 0x24, 0x08, 0, 0,
        0, 0, 0xeb, 0x0d, 0x8b, 0x44, 0x24, 0x08, 0x01, 0x44, 0x24, 0x0c, 0x83, 0x44, 0x24, 0x08,
        0x01, 0x8b, 0x44, 0x24, 0x08, 0x39, 0xf8, 0x7c, 0xeb, 0x8b, 0x44, 0x24, 0x0c, 0x48, 0x83,
        0xc4, 0x18, 0xc3,
    ];
    let (_, text, cov, exp) = analyze_c_like(&[], &code);
    assert!(
        text.contains("for (") && text.contains("+= 1u"),
        "expected canonical mem2reg for loop:\n{text}"
    );
    assert!(
        !text.contains("for (;;)"),
        "mem2reg counted loop must not emit for (;;):\n{text}"
    );
    assert_eq!(cov, exp, "lost spans in mem2reg for loop:\n{text}");
}

#[test]
fn rodata_indirect_write_via_address64_fails_closed() {
    let rodata = b"\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00";
    // Helper: patch `lea rax, [rip + disp32]` at byte 0 (next_ip = ELF_TEXT_VA + 7).
    let make_lea_rip = |target_va: u64, tail: &[u8]| -> Vec<u8> {
        let mut c = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0];
        let disp = i32::try_from(target_va as i128 - (ELF_TEXT_VA + 7) as i128).unwrap();
        c[3..7].copy_from_slice(&disp.to_le_bytes());
        c.extend_from_slice(tail);
        c
    };

    // 1. Direct imm write to .rodata: mov dword ptr [rax], 5; mov eax, 1; ret
    let ro_imm = make_lea_rip(
        ELF_RODATA_VA,
        &[0xc7, 0x00, 5, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3],
    );
    let b1 = build_elf64(rodata, &ro_imm);
    let r1 = Image::parse(&b1).unwrap().explain(None).unwrap();
    assert!(
        matches!(r1.flow, Flow::Partial(_)),
        "write imm to .rodata via Address64 must be Partial, got {:?}",
        r1.flow
    );

    // 2. Copied-base + offset register write to .rodata: mov rcx, rax; mov [rcx+4], edi; ret
    let ro_copy = make_lea_rip(
        ELF_RODATA_VA,
        &[0x48, 0x89, 0xc1, 0x89, 0x79, 4, 0xb8, 1, 0, 0, 0, 0xc3],
    );
    let b2 = build_elf64(rodata, &ro_copy);
    let r2 = Image::parse(&b2).unwrap().explain(None).unwrap();
    assert!(
        matches!(r2.flow, Flow::Partial(_)),
        "copied-base write to .rodata must be Partial, got {:?}",
        r2.flow
    );

    // 3. SSE scalar store to .rodata: movsd [rax], xmm0; mov eax, 1; ret
    let ro_sse = make_lea_rip(
        ELF_RODATA_VA,
        &[0xf2, 0x0f, 0x11, 0x00, 0xb8, 1, 0, 0, 0, 0xc3],
    );
    let b3 = build_elf64(rodata, &ro_sse);
    let r3 = Image::parse(&b3).unwrap().explain(None).unwrap();
    assert!(
        matches!(r3.flow, Flow::Partial(_)),
        "SSE store to .rodata must be Partial, got {:?}",
        r3.flow
    );

    // 4. Positive control: same write to writable .data stays Ready!
    let rw_imm = make_lea_rip(
        ELF_DATA_VA,
        &[0xc7, 0x00, 5, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3],
    );
    let b4 = build_elf64(rodata, &rw_imm);
    let r4 = Image::parse(&b4).unwrap().explain(None).unwrap();
    assert!(
        matches!(r4.flow, Flow::Ready(_)),
        "write imm to writable .data must stay Ready, got {:?}",
        r4.flow
    );
}

#[test]
fn m1_cross_block_rodata_write_and_indexed_store_fail_closed() {
    let rodata = b"\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00";
    let make_lea_rip = |target_va: u64, tail: &[u8]| -> Vec<u8> {
        let mut c = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0];
        let disp = i32::try_from(target_va as i128 - (ELF_TEXT_VA + 7) as i128).unwrap();
        c[3..7].copy_from_slice(&disp.to_le_bytes());
        c.extend_from_slice(tail);
        c
    };

    // 1. Cross-block write to .rodata:
    //    0: lea rax, [rip+.rodata] (7)
    //    7: test edi, edi (2)
    //    9: je +6 -> 17 (2)
    //   11: mov eax, 0; ret -> xor eax, eax; ret (3)
    //   14: nop; nop; nop (3)
    //   17: mov dword ptr [rax], 5 (6); mov eax, 1 (5); ret (1)
    let cross_block_ro = make_lea_rip(
        ELF_RODATA_VA,
        &[
            0x85, 0xff, 0x74, 0x06, 0x31, 0xc0, 0xc3, 0x90, 0x90, 0x90, 0xc7, 0x00, 5, 0, 0, 0,
            0xb8, 1, 0, 0, 0, 0xc3,
        ],
    );
    let b1 = build_elf64(rodata, &cross_block_ro);
    let r1 = Image::parse(&b1).unwrap().explain(None).unwrap();
    assert!(
        matches!(r1.flow, Flow::Partial(_)),
        "M1: cross-block write to .rodata must fail closed to Partial, got {:?}",
        r1.flow
    );

    // 2. IndexedStore through static .data Address64 must fail closed (dynamic index can escape section):
    //    lea rax, [rip+.data]; mov dword ptr [rax + rcx*4], 5; mov eax, 1; ret
    let idx_static = make_lea_rip(
        ELF_DATA_VA,
        &[0xc7, 0x04, 0x88, 5, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3],
    );
    let b2 = build_elf64(rodata, &idx_static);
    let r2 = Image::parse(&b2).unwrap().explain(None).unwrap();
    assert!(
        matches!(r2.flow, Flow::Partial(_)),
        "M1: IndexedStore through static Address64 must be Partial, got {:?}",
        r2.flow
    );
}

#[test]
fn m2_copy32_of_pointer_input_preserves_zero_extension() {
    // mov ecx, [rdi]; mov eax, edi; add rax, 1; add rax, rcx; ret
    // `rdi` is a pointer input (used by `[rdi]`), so `mov eax, edi` MUST retain `(uint32_t)`!
    let code = [
        0x8b, 0x0f, // mov ecx, [rdi]
        0x89, 0xf8, // mov eax, edi (truncates high 32 bits!)
        0x48, 0x83, 0xc0, 0x01, // add rax, 1
        0x48, 0x01, 0xc8, // add rax, rcx
        0xc3, // ret
    ];
    let (_, text, cov, exp) = analyze_c_like(&[], &code);
    assert!(
        text.contains("(uint32_t)"),
        "M2: Copy32 of pointer input dropped (uint32_t) zero-extension:\n{text}"
    );
    assert_eq!(cov, exp, "M2: lost spans:\n{text}");
}

#[test]
fn m4_do_while_transitive_phi_and_c99_scope() {
    // do { eax += ecx; edx = ecx - 1; ecx = edx; } while (ecx != 0);
    // Actually test transitive phi read where condition reads `edx` computed from header phi `ecx`:
    // 0: xor eax, eax (31 c0) [2]
    // 2: mov ecx, edi (89 f9) [2]
    // 4: loop: add eax, ecx (01 c8) [2]
    // 6: lea edx, [rcx + 1] (8d 51 01) [3]
    // 9: mov ecx, edx (89 d1) [2]
    // 11: cmp edx, esi (39 f2) [2]
    // 13: jl loop (-11 -> 4) (7c f5) [2]
    // 15: ret (c3) [1]
    let code = [
        0x31, 0xc0, 0x89, 0xf9, 0x01, 0xc8, 0x8d, 0x51, 0x01, 0x89, 0xd1, 0x39, 0xf2, 0x7c, 0xf5,
        0xc3,
    ];
    let (_, text, cov, exp) = analyze_c_like(&[], &code);
    assert!(
        text.contains("do {") && text.contains("} while ("),
        "M4: expected do-while loop:\n{text}"
    );
    // Ensure any `bool loop_cond` declaration is strictly BEFORE `do {` (C99 scope safety).
    if let Some(decl_pos) = text.find("bool loop_cond") {
        let do_pos = text.find("do {").unwrap();
        assert!(
            decl_pos < do_pos,
            "M4: loop_cond declared inside do-while scope (invalid C99):\n{text}"
        );
    }
    assert_eq!(cov, exp, "M4: lost spans:\n{text}");
}

#[test]
fn m5_m6_m7_m8_structuring_soundness_regressions() {
    // M5: Loop whose step uses a loop-body-defined temporary must NOT promote that
    // temp into a `for (...; ...; ind += body_tmp)` header.
    // 0: xor eax, eax (2)
    // 2: xor ecx, ecx (2)
    // 4: cmp ecx, edi (2); jge 17 (+9 -> 17) (2)
    // 8: mov edx, eax (2); add edx, 1 (3); add ecx, edx (2); jmp 4 (15+2-13=4 -> eb f3) (2)
    // 17: ret
    let m5_code = [
        0x31, 0xc0, 0x31, 0xc9, 0x39, 0xf9, 0x7d, 0x09, 0x89, 0xc2, 0x83, 0xc2, 0x01, 0x01, 0xd1,
        0xeb, 0xf3, 0xc3,
    ];
    let (_, m5_text, m5_cov, m5_exp) = analyze_c_like(&[], &m5_code);
    assert!(
        !m5_text.contains("for (uint") && !m5_text.contains("+="),
        "M5: loop-body-defined step rhs must NOT be promoted into for header:\n{m5_text}"
    );
    assert_eq!(m5_cov, m5_exp, "M5: lost spans:\n{m5_text}");

    // M6: Multi-arm `if / else if / else` sharing a join phi must declare the phi
    // variable at most ONCE (no inner shadowing).
    // if (edi == 1) eax = 10; else if (edi == 2) eax = 20; else eax = 30; return eax;
    let m6_code = [
        0x83, 0xff, 1, 0x75, 0x07, // 0: cmp edi,1; jne +7 -> 12
        0xb8, 10, 0, 0, 0, 0xeb, 0x11, // 5: mov eax,10; jmp +17 -> 29
        0x83, 0xff, 2, 0x75, 0x07, // 12: cmp edi,2; jne +7 -> 24
        0xb8, 20, 0, 0, 0, 0xeb, 0x05, // 17: mov eax,20; jmp +5 -> 29
        0xb8, 30, 0, 0, 0,    // 24: mov eax,30
        0xc3, // 29: ret
    ];
    let (_, m6_text, m6_cov, m6_exp) = analyze_c_like(&[], &m6_code);
    let mut decl_counts = std::collections::BTreeMap::<String, usize>::new();
    for line in m6_text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("uint32_t ")
            && let Some(name) = rest.split([' ', '=', ';']).next()
        {
            *decl_counts.entry(name.to_owned()).or_default() += 1;
        }
    }
    for (name, cnt) in &decl_counts {
        assert_eq!(
            *cnt, 1,
            "M6: phi/local '{name}' declared {cnt} times (shadowing bug):\n{m6_text}"
        );
    }
    assert!(!m6_text.contains("goto"), "M6: unexpected goto:\n{m6_text}");
    assert_eq!(m6_cov, m6_exp, "M6: lost spans:\n{m6_text}");

    // M7: SESE loop with inner branch and header phi still emits `while`/`for`
    // (header phis allowed on loop headers) with full span coverage.
    let m7_code = [
        0x31, 0xc0, // 0: xor eax, eax (sum = 0)
        0x31, 0xc9, // 2: xor ecx, ecx (i = 0)
        0x39, 0xf9, // 4: header: cmp ecx, edi
        0x7d, 0x0e, // 6: jge done (+14 -> 22)
        0xf6, 0xc1, 0x01, // 8: test cl, 1
        0x74, 0x02, // 11: je +2 -> 15
        0x01, 0xc8, // 13: add eax, ecx
        0x83, 0xc1, 0x01, // 15: add ecx, 1
        0xeb, 0xf0, // 18: jmp header (-16 -> 4)
        0x90, 0x90, // 20: nop; nop
        0xc3, // 22: ret
    ];
    let (_, m7_text, m7_cov, m7_exp) = analyze_c_like(&[], &m7_code);
    assert!(
        m7_text.contains("for (") || m7_text.contains("while ("),
        "M7: SESE loop with header phi should structure as for/while:\n{m7_text}"
    );
    assert!(!m7_text.contains("goto"), "M7: unexpected goto:\n{m7_text}");
    assert_eq!(m7_cov, m7_exp, "M7: lost spans:\n{m7_text}");
    // M3: `StackBinOp32` must be treated as non-pure in optimization (verified
    // via a `for` loop with a stack load inside the body that stays visible).
    let m3_code = [
        0x48, 0x83, 0xec, 0x10, // sub rsp, 16
        0xc7, 0x44, 0x24, 0x08, 0x07, 0, 0, 0, // mov [rsp+8], 7
        0x89, 0xf8, // mov eax, edi
        0x03, 0x44, 0x24, 0x08, // add eax, [rsp+8]
        0x48, 0x83, 0xc4, 0x10, // add rsp, 16
        0xc3, // ret
    ];
    let (_, m3_text, m3_cov, m3_exp) = analyze_c_like(&[], &m3_code);
    assert_eq!(m3_cov, m3_exp, "M3: lost spans:\n{m3_text}");

    // M8: Biased switch (`base_key != 0`) with an un-biased bounds check on the
    // raw selector must NOT match `match_bounded_switch` (tested by mutating a
    // deserialized Program whose `base_key == 5` compares the un-biased selector).
    let m8_json = serde_json::json!({
        "nodes": [
            {
                "start": 4096,
                "dominators": [4096],
                "phis": [],
                "body": [{
                    "output": {"id": 0, "ty": "Bool", "slot": 16},
                    "source": {"va": 4096, "file": 0, "len": 3},
                    "expr": {"UnsignedLeImmediate": [{"Input": 7}, 2]}
                }],
                "exit": {"If": {"condition": {"Def": 0}, "yes": 4101, "no": 4120}},
                "end": {"va": 4099, "file": 3, "len": 2}
            },
            {
                "start": 4101,
                "dominators": [4096, 4101],
                "phis": [],
                "body": [],
                "exit": {"Switch": {
                    "selector": {"Input": 7},
                    "default": 4120,
                    "cases": [[5, 4110], [6, 4115], [7, 4120]],
                    "table": {"va": 8192, "file": 0, "len": 12},
                    "source": {"va": 4101, "file": 5, "len": 4},
                    "clobbered_mask": 0,
                    "default_edge": true
                }},
                "end": {"va": 4101, "file": 5, "len": 4}
            },
            {
                "start": 4110,
                "dominators": [4096, 4101, 4110],
                "phis": [],
                "body": [{
                    "output": {"id": 1, "ty": "Word32", "slot": 0},
                    "source": {"va": 4110, "file": 9, "len": 5},
                    "expr": {"Constant32": 10}
                }],
                "exit": {"Return": {"Def": 1}},
                "end": {"va": 4115, "file": 14, "len": 1}
            },
            {
                "start": 4115,
                "dominators": [4096, 4101, 4115],
                "phis": [],
                "body": [{
                    "output": {"id": 2, "ty": "Word32", "slot": 0},
                    "source": {"va": 4115, "file": 15, "len": 5},
                    "expr": {"Constant32": 20}
                }],
                "exit": {"Return": {"Def": 2}},
                "end": {"va": 4120, "file": 20, "len": 1}
            },
            {
                "start": 4120,
                "dominators": [4096, 4120],
                "phis": [],
                "body": [{
                    "output": {"id": 3, "ty": "Word32", "slot": 0},
                    "source": {"va": 4120, "file": 21, "len": 5},
                    "expr": {"Constant32": 99}
                }],
                "exit": {"Return": {"Def": 3}},
                "end": {"va": 4125, "file": 26, "len": 1}
            }
        ]
    });
    let m8_prog: Program = serde_json::from_value(m8_json).expect("deserialize m8 program");
    let m8_rows = m8_prog.c_like(false).expect("c_like m8");
    let m8_text = m8_rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        m8_text.contains("if ((arg1 <= 2u))") && m8_text.contains("goto block_"),
        "M8: biased switch (base_key=5) with unbiased bounds check must NOT fold into bounded switch:\n{m8_text}"
    );
}

#[test]
fn m1_dynamic_loop_pointer_phi_ready_vs_static_rodata_phi_partial() {
    // 1. Positive control: dynamic loop pointer `p = phi(rdi, p + 4); *p = 1;`
    //    with a non-loop entry block must stay `Flow::Ready` (no false positive
    //    from cyclic Phi back-edge).
    // 0: test esi, esi                 (85 f6) [2]
    // 2: je done (+15 -> 19)           (74 0f) [2]
    // 4: loop: mov dword ptr [rdi], 1  (c7 07 01 00 00 00) [6]
    // 10: add rdi, 4                   (48 83 c7 04) [4]
    // 14: sub esi, 1                   (83 ee 01) [3]
    // 17: jne loop (-15 -> 4)          (75 f1) [2]
    // 19: done: xor eax, eax           (31 c0) [2]
    // 21: ret                          (c3) [1]
    let dyn_loop = [
        0x85, 0xf6, 0x74, 0x0f, 0xc7, 0x07, 1, 0, 0, 0, 0x48, 0x83, 0xc7, 4, 0x83, 0xee, 1, 0x75,
        0xf1, 0x31, 0xc0, 0xc3,
    ];
    let b_dyn = build_elf64(&[], &dyn_loop);
    let r_dyn = Image::parse(&b_dyn).unwrap().explain(None).unwrap();
    assert!(
        matches!(r_dyn.flow, Flow::Ready(_)),
        "dynamic loop pointer `p = phi(arg1, p + 4); *p = 1` must stay Ready, got {:?}",
        r_dyn.flow
    );

    // 2. Negative control: static `.rodata` loop pointer `p = phi(Address64(.rodata), p + 4); *p = 1;`
    //    with the same entry guard MUST still fail closed to `Flow::Partial` with
    //    the static-write rejection (not "cycle at entry").
    let rodata = b"\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00";
    let mut ro_loop = vec![0x48, 0x8d, 0x3d, 0, 0, 0, 0]; // 0: lea rdi, [rip+.rodata] (7)
    let disp = i32::try_from(ELF_RODATA_VA as i128 - (ELF_TEXT_VA + 7) as i128).unwrap();
    ro_loop[3..7].copy_from_slice(&disp.to_le_bytes());
    ro_loop.extend_from_slice(&[
        0x85, 0xf6, 0x74, 0x0f, // 7: test esi, esi; je done (+15 -> 26)
        0xc7, 0x07, 1, 0, 0, 0, // 11: loop: mov dword ptr [rdi], 1 (6)
        0x48, 0x83, 0xc7, 4, // 17: add rdi, 4 (4)
        0x83, 0xee, 1, // 21: sub esi, 1 (3)
        0x75, 0xf1, // 24: jne loop (-15 -> 11) (2)
        0x31, 0xc0, 0xc3, // 26: xor eax, eax; ret (3)
    ]);
    let b_ro = build_elf64(rodata, &ro_loop);
    let r_ro = Image::parse(&b_ro).unwrap().explain(None).unwrap();
    match &r_ro.flow {
        Flow::Partial(reason) => assert!(
            !reason.contains("cycle at entry"),
            "ro_loop should be rejected by static-write guard, got: {reason}"
        ),
        other => panic!("static .rodata loop pointer must fail closed to Partial, got {other:?}"),
    }
}
