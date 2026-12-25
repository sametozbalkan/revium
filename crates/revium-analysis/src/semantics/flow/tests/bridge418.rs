use super::*;
use crate::Image;
use crate::semantics::stack;

#[test]
fn m1_inherited_jcc_chain_materializes_distinct_predicates() {
    // cmp rsi, r8; cmovle rcx, r8; js neg; jg pos; jle le_arm
    // neg: mov rax, rcx; ret
    // pos: mov rax, rdi; ret
    // le_arm: mov rax, rsi; ret
    let code: &[u8] = &[
        0x4c, 0x39, 0xc6, // cmp rsi, r8
        0x49, 0x0f, 0x4e, 0xc8, // cmovle rcx, r8
        0x78, 0x08, // js +8 -> neg
        0x7f, 0x0a, // jg +10 -> pos
        0x7e, 0x0c, // jle +12 -> le_arm
        0x48, 0x89, 0xf8, // mov rax, rdi
        0xc3, // ret
        // neg:
        0x48, 0x89, 0xc8, // mov rax, rcx
        0xc3, // ret
        // pos:
        0x48, 0x89, 0xf8, // mov rax, rdi
        0xc3, // ret
        // le_arm:
        0x48, 0x89, 0xf0, // mov rax, rsi
        0xc3, // ret
    ];
    let img_bytes = arithmetic(false, code);
    let report = Image::parse(&img_bytes).unwrap().explain(None).unwrap();
    report.verify_sources(&img_bytes).unwrap();
    let Flow::Ready(program) = report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let c = program
        .c_like(false)
        .unwrap()
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        c.contains("(int64_t)(") && c.contains("- ") && c.contains("< 0ll"),
        "js after cmp must test SF=(int64_t)(lhs - rhs) < 0:\n{c}"
    );
    assert!(
        c.contains("<="),
        "cmovle/jle must keep signed <= predicate:\n{c}"
    );
    // Verify both jg and jle blocks materialized distinct branch conditions (not reusing js's bool).
    let sub_sign_count = program
        .nodes
        .iter()
        .flat_map(|n| &n.body)
        .filter(|a| matches!(a.expr, Op::SubSignLtZero64(..)))
        .count();
    let signed_le_count = program
        .nodes
        .iter()
        .flat_map(|n| &n.body)
        .filter(|a| matches!(a.expr, Op::SignedLe64(..)))
        .count();
    assert_eq!(sub_sign_count, 1, "exactly one js SubSignLtZero64");
    assert!(
        signed_le_count >= 3,
        "cmp+cmovle, jg, and jle must each have SignedLe64 predicate (got {signed_le_count})"
    );
}

#[test]
fn m2_indexed_and_field_non_equality_compares_preserve_relational_operator() {
    // cmp byte [rdi+rsi+0x10], r8b; jb lt; xor eax, eax; ret; lt: mov eax, 1; ret
    let code: &[u8] = &[
        0x44, 0x38, 0x44, 0x37, 0x10, // cmp byte ptr [rdi+rsi+0x10], r8b
        0x72, 0x03, // jb +3 -> lt
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // ret
    ];
    let img_bytes = arithmetic(false, code);
    let report = Image::parse(&img_bytes).unwrap().explain(None).unwrap();
    let Flow::Ready(program) = report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let c = program
        .c_like(false)
        .unwrap()
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        c.contains("read_le8(") && c.contains(" < ") && c.contains("& 0xffu"),
        "IndexedEqualReg with jb must render unsigned `<` with 8-bit mask, never `==`:\n{c}"
    );
    assert!(
        !c.contains(" == "),
        "IndexedEqualReg with jb must NOT render `==`:\n{c}"
    );
}

#[test]
fn m4_wide64_loop_phi_does_not_truncate_to_uint32() {
    // mov r8, rdi; loop: add r8, rsi; sar rdx, 1; jne loop; mov rax, r8; ret
    let code: &[u8] = &[
        0x49, 0x89, 0xf8, // mov r8, rdi
        0x49, 0x01, 0xf0, // add r8, rsi
        0x48, 0xd1, 0xfa, // sar rdx, 1
        0x75, 0xf8, // jne -8 (loop)
        0x4c, 0x89, 0xc0, // mov rax, r8
        0xc3, // ret
    ];
    let img_bytes = arithmetic(false, code);
    let report = Image::parse(&img_bytes).unwrap().explain(None).unwrap();
    let Flow::Ready(program) = report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let c = program
        .c_like(false)
        .unwrap()
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !c.contains("uint32_t wide") && !c.contains("(uint32_t)wide"),
        "Wide64 loop phis must stay uint64_t without 32-bit truncation:\n{c}"
    );
}

#[test]
fn m5_mul64_and_div64_clobber_rdx_until_redefined() {
    // mov rax, rdi; mul rsi; mov rax, rdx; ret -> reading stale rdx MUST fail closed!
    let code_mul_read_rdx: &[u8] = &[
        0x48, 0x89, 0xf8, // mov rax, rdi
        0x48, 0xf7, 0xe6, // mul rsi
        0x48, 0x89, 0xd0, // mov rax, rdx  (clobbered by mul!)
        0xc3, // ret
    ];
    let img_bytes = arithmetic(false, code_mul_read_rdx);
    let report = Image::parse(&img_bytes).unwrap().explain(None).unwrap();
    assert!(
        matches!(report.flow, Flow::Partial(_)),
        "reading RDX after mul r64 without redefinition must fail closed, got {:?}",
        report.flow
    );

    // mov rax, rdi; xor edx, edx; div rsi; mov rax, rdx; ret -> reading stale rdx MUST fail closed!
    let code_div_read_rdx: &[u8] = &[
        0x48, 0x89, 0xf8, // mov rax, rdi
        0x31, 0xd2, // xor edx, edx
        0x48, 0xf7, 0xf6, // div rsi
        0x48, 0x89, 0xd0, // mov rax, rdx  (remainder clobbered!)
        0xc3, // ret
    ];
    let img_bytes2 = arithmetic(false, code_div_read_rdx);
    let report2 = Image::parse(&img_bytes2).unwrap().explain(None).unwrap();
    assert!(
        matches!(report2.flow, Flow::Partial(_)),
        "reading RDX after div r64 without redefinition must fail closed, got {:?}",
        report2.flow
    );
}

#[test]
fn m6_intra_function_endbr64_landing_pad_is_not_misclassified_as_sibling_tail_call() {
    // jmp +0 -> endbr64; mov eax, 42; ret (NO .eh_frame FDE for target!)
    // Must stay intra-function (returning 42), NOT sever as an UnverifiedInternalAbi tail call!
    let code: &[u8] = &[
        0xeb, 0x02, // jmp +2
        0x90, 0x90, // nop; nop
        0xf3, 0x0f, 0x1e, 0xfa, // endbr64 (intra-function landing pad, NOT a sibling FDE)
        0xb8, 0x2a, 0x00, 0x00, 0x00, // mov eax, 42
        0xc3, // ret
    ];
    let img_bytes = arithmetic(false, code);
    let report = Image::parse(&img_bytes).unwrap().explain(None).unwrap();
    if let Flow::Ready(p) = report.flow {
        assert!(
            !p.nodes
                .iter()
                .flat_map(|n| &n.body)
                .any(|a| matches!(a.expr, Op::AbiCall { .. })),
            "intra-function endbr64 must NEVER be misclassified as an AbiCall tail-call"
        );
    }
}

#[test]
fn m7_pop_cleanup_clobbers_scratch_reg_and_cannot_cross_callee_save() {
    // 1. push rbx; pop rax; push rcx; pop rbx; ret -> tries to pop past saved rbx -> MUST fail closed!
    let corrupt_save: &[u8] = &[
        0x53, // push rbx
        0x58, // pop rax  (would pop rbx's slot!)
        0x51, // push rcx
        0x5b, // pop rbx
        0xc3, // ret
    ];
    let img1 = arithmetic(false, corrupt_save);
    let r1 = Image::parse(&img1).unwrap().explain(None).unwrap();
    assert!(
        matches!(r1.flow, Flow::Partial(_)),
        "PopCleanup crossing callee-saved slot must fail closed, got {:?}",
        r1.flow
    );

    // 2. push 1; pop rdx; mov rax, rdx; ret -> rdx was clobbered by PopCleanup -> MUST fail closed!
    let read_popped_scratch: &[u8] = &[
        0x6a, 0x01, // push 1
        0x5a, // pop rdx (scratch cleanup)
        0x48, 0x89, 0xd0, // mov rax, rdx (reads clobbered scratch reg!)
        0xc3, // ret
    ];
    let img2 = arithmetic(false, read_popped_scratch);
    let r2 = Image::parse(&img2).unwrap().explain(None).unwrap();
    assert!(
        matches!(r2.flow, Flow::Partial(_)),
        "reading register clobbered by PopCleanup must fail closed, got {:?}",
        r2.flow
    );
}

#[test]
fn m8_rejects_high_byte_regs_and_shift_by_zero_branch() {
    // 1. mov byte [rdi], ah; ret -> AH is high-byte register -> MUST fail closed!
    let ah_store: &[u8] = &[
        0x88, 0x27, // mov byte ptr [rdi], ah
        0xc3, // ret
    ];
    let img1 = arithmetic(false, ah_store);
    let r1 = Image::parse(&img1).unwrap().explain(None).unwrap();
    assert!(
        matches!(r1.flow, Flow::Partial(_)),
        "high-byte register AH store must fail closed, got {:?}",
        r1.flow
    );

    // 2. sar rdi, 0; je done; mov eax, 1; ret; done: xor eax, eax; ret
    // Shift by 0 does NOT set ZF -> MUST fail closed!
    let shift0_jcc: &[u8] = &[
        0x48, 0xc1, 0xff, 0x00, // sar rdi, 0
        0x74, 0x06, // je +6
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // ret
        0x31, 0xc0, // xor eax, eax
        0xc3, // ret
    ];
    let img2 = arithmetic(false, shift0_jcc);
    let r2 = Image::parse(&img2).unwrap().explain(None).unwrap();
    assert!(
        matches!(r2.flow, Flow::Partial(_)),
        "jcc after shift-by-0 must fail closed, got {:?}",
        r2.flow
    );
}

#[test]
fn m9_win64_rejects_red_zone_and_escaped_stack_invalidates_on_mem_write() {
    // 1. Win64 PE32+: mov [rsp-8], rcx; mov rax, [rsp-8]; ret -> NO red zone on Win64 -> MUST fail closed!
    let win64_redzone: &[u8] = &[
        0x48, 0x89, 0x4c, 0x24, 0xf8, // mov qword ptr [rsp-8], rcx
        0x48, 0x8b, 0x44, 0x24, 0xf8, // mov rax, qword ptr [rsp-8]
        0xc3, // ret
    ];
    let img_pe = arithmetic(true, win64_redzone);
    let r_pe = Image::parse(&img_pe).unwrap().explain(None).unwrap();
    assert!(
        matches!(r_pe.flow, Flow::Partial(_)),
        "Win64 PE32+ must reject negative [rsp-8] red-zone access, got {:?}",
        r_pe.flow
    );

    // 2. SysV ELF64: sub rsp, 16; mov [rsp+8], rdi; lea rsi, [rsp+8]; mov qword [rsi], rdx; mov rax, [rsp+8]; add rsp, 16; ret
    // Stack pointer escaped via lea -> memory write must invalidate spill slot (must NOT forward stale rdi!).
    let escaped_write: &[u8] = &[
        0x48, 0x83, 0xec, 0x10, // sub rsp, 16
        0x48, 0x89, 0x7c, 0x24, 0x08, // mov [rsp+8], rdi
        0x48, 0x8d, 0x74, 0x24, 0x08, // lea rsi, [rsp+8]
        0x48, 0x89, 0x16, // mov [rsi], rdx
        0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax, [rsp+8]
        0x48, 0x83, 0xc4, 0x10, // add rsp, 16
        0xc3, // ret
    ];
    let img_esc = arithmetic(false, escaped_write);
    let r_esc = Image::parse(&img_esc).unwrap().explain(None).unwrap();
    assert!(
        matches!(r_esc.flow, Flow::Partial(_)),
        "escaped stack slot overwritten via aliasing store must not forward stale value, got {:?}",
        r_esc.flow
    );
}

#[test]
fn m3_abi_call_preserves_positional_arguments_without_compaction() {
    // Caller writes r8d (5th SysV arg, index 4) and calls internal callee.
    // Unmodified incoming args rdi/rsi/rdx/rcx MUST remain in positions 0..=3, never compacted!
    let code: &[u8] = &[
        0x41, 0xb8, 0xff, 0xff, 0xff, 0xff, // mov r8d, -1
        0xe8, 0x01, 0x00, 0x00, 0x00, // call callee (+1)
        0xc3, // ret
        // callee (unverified opaque via cpuid):
        0x0f, 0xa2, // cpuid
        0xc3, // ret
    ];
    let img_bytes = arithmetic(false, code);
    let report = Image::parse(&img_bytes).unwrap().explain(None).unwrap();
    report.verify_sources(&img_bytes).unwrap();
    let Flow::Ready(program) = report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let c = program
        .c_like(false)
        .unwrap()
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        c.contains("(arg1, arg2, arg3, arg4, 4294967295u)"),
        "AbiCall must preserve arg1..arg4 before arg5 without compaction:\n{c}"
    );
}

#[test]
fn m10_validate_rejects_crafted_mul_overflow_div64_and_invalid_field_widths() {
    // 1. Standalone MulOverflow64 without immediately preceding Mul64 must fail validate().
    let bad_ovf = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x2000,
            dominators: Set::from([0x2000]),
            phis: vec![],
            body: vec![Assign {
                output: Binding {
                    id: 0,
                    slot: ZF,
                    ty: Type::Bool,
                },
                source: Span {
                    va: 0x2000,
                    file: 0x100,
                    len: 2,
                },
                expr: Op::MulOverflow64(Use::Input(Slot(0)), Use::Input(Slot(3))),
            }],
            exit: Exit::If {
                condition: Use::Def(0),
                yes: 0x2000,
                no: 0x2000,
            },
            end: Span {
                va: 0x2000,
                file: 0x100,
                len: 2,
            },
        }],
    };
    assert!(
        bad_ovf.validate().is_err(),
        "crafted MulOverflow64 without preceding Mul64 must fail validate()"
    );

    // 2. Crafted FieldWriteImm with bogus bit width (24) must fail validate().
    let bad_bits = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x2000,
            dominators: Set::from([0x2000]),
            phis: vec![],
            body: vec![Assign {
                output: Binding {
                    id: 0,
                    slot: stack::FIELD_WRITE,
                    ty: Type::Word32,
                },
                source: Span {
                    va: 0x2000,
                    file: 0x100,
                    len: 4,
                },
                expr: Op::FieldWriteImm {
                    base: Use::Input(Slot(7)),
                    offset: 0,
                    bits: 24,
                    imm: 1,
                },
            }],
            exit: Exit::Return(None),
            end: Span {
                va: 0x2004,
                file: 0x104,
                len: 1,
            },
        }],
    };
    assert!(
        bad_bits.validate().is_err(),
        "crafted FieldWriteImm with bits=24 must fail validate()"
    );
}
