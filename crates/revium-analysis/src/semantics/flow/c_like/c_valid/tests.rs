use super::*;
use crate::Image;
use crate::semantics::support::preview::arithmetic;

fn ready(pe: bool, code: &[u8]) -> Program {
    let bytes = arithmetic(pe, code);
    let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
    match report.flow {
        Flow::Ready(p) => p,
        Flow::Partial(r) => panic!("expected Ready, got Partial: {r}"),
    }
}

#[test]
fn positional_gap_param_filled_and_sanitized_overlay() {
    // mov eax, edx; ret (SysV: arg3 = rdx, gaps arg1/arg2 must be emitted!)
    let p = ready(false, &[0x89, 0xd0, 0xc3]);
    let mut ov = AnalystOverlay::default();
    ov.labels.insert(p.nodes[0].start, "bad-name".into());
    let out = p.c_valid_with_overlay(false, &ov).unwrap();
    assert_eq!(
        out.signature,
        "uint32_t bad_name(uint32_t arg1, uint32_t arg2, uint32_t arg3)"
    );
    assert!(out.source.contains("(void)arg1;"), "{}", out.source);
    assert!(out.source.contains("(void)arg2;"), "{}", out.source);
    assert!(!out.source.contains("unknown "), "{}", out.source);
}

#[test]
fn c99_string_escaping_breaks_trigraphs_and_control_bytes() {
    assert_eq!(c99_escape_bytes("a\0b??/c"), "\"a\\000b?\\?/c\"");
    assert_eq!(c99_escape_bytes("x\n\t\"\\"), "\"x\\n\\t\\\"\\\\\"");
}

#[test]
fn overlay_keyword_and_reserved_prefix_sanitization() {
    let mut ov = AnalystOverlay::default();
    ov.labels.insert(0x401000, "register".into());
    ov.labels.insert(0x401100, "__evil".into());
    ov.labels.insert(0x401200, "_Bool".into());
    ov.labels.insert(0x401300, "_Upper".into());
    ov.labels.insert(0x401400, "read_le32".into());
    ov.labels.insert(0x401500, "_helper".into());
    ov.labels.insert(0x401600, "strlen".into());
    ov.labels.insert(0x401700, "isnan".into());
    assert_eq!(ov.c99_function_name(0x401000), "register_ov");
    assert_eq!(ov.c99_function_name(0x401100), "r___evil");
    assert_eq!(ov.c99_function_name(0x401200), "r__Bool");
    assert_eq!(ov.c99_function_name(0x401300), "r__Upper");
    assert_eq!(ov.c99_function_name(0x401400), "read_le32_ov");
    // S4: file-scope leading single underscore guarded per C99 §7.1.3.
    assert_eq!(ov.c99_function_name(0x401500), "r__helper");
    // M11: <string.h> and <math.h> stdlib names guarded.
    assert_eq!(ov.c99_function_name(0x401600), "strlen_ov");
    assert_eq!(ov.c99_function_name(0x401700), "isnan_ov");
}

#[test]
fn m9_indexed_load_movsxd_reads_4_bytes_and_sign_extends() {
    let sp = Span {
        va: 0x402000,
        file: 0x2000,
        len: 4,
    };
    let p = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x402000,
            dominators: Set::from([0x402000]),
            phis: vec![],
            body: vec![Assign {
                output: Binding {
                    id: 0,
                    ty: Type::Wide64,
                    slot: Slot(0),
                },
                source: sp,
                expr: Op::IndexedLoad {
                    base: Use::Input(Slot(7)),
                    index: Use::Input(Slot(1)),
                    scale: 4,
                    disp: 0,
                    bits: 32,
                    signed: true,
                },
            }],
            exit: Exit::Return(Some(Use::Def(0))),
            end: Span {
                va: 0x402004,
                file: 0x2004,
                len: 1,
            },
        }],
    };
    let out = p.c_valid(false).unwrap();
    assert!(
        out.source.contains("sign_extend_i64(read_le32("),
        "{}",
        out.source
    );
    assert!(!out.source.contains("read_le64("), "{}", out.source);
}

#[test]
fn m10_incompatible_overlay_scalar_type_stays_comment_only() {
    // mov eax, [rdi+4]; ret
    let p = ready(false, &[0x8b, 0x47, 0x04, 0xc3]);
    let mut ov = AnalystOverlay::default();
    ov.type_decisions
        .push(crate::semantics::AnalystTypeDecision {
            target: "param:rdi".into(),
            spec: "float ptr_f".into(),
        });
    ov.type_decisions
        .push(crate::semantics::AnalystTypeDecision {
            target: "field:rdi:+0x4".into(),
            spec: "bool flag_val".into(),
        });
    let out = p.c_valid_with_overlay(false, &ov).unwrap();
    assert!(
        out.signature.contains("uintptr_t ptr_f"),
        "{}",
        out.signature
    );
    assert!(
        out.signature.contains("/* overlay: float ptr_f */"),
        "{}",
        out.signature
    );
    assert!(out.source.contains("uint32_t flag_val"), "{}", out.source);
    assert!(
        out.source.contains("/* overlay: bool flag_val */"),
        "{}",
        out.source
    );
}

#[test]
fn m11_m12_s1_s5_s6_regressions() {
    let sp = |va: u64, len: u8| Span { va, file: va, len };
    let p = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x402000,
            dominators: Set::from([0x402000]),
            phis: vec![],
            body: vec![
                Assign {
                    output: Binding {
                        id: 0,
                        ty: Type::Word32,
                        slot: Slot(0),
                    },
                    source: sp(0x402000, 6),
                    expr: Op::ReadLe32 {
                        span: sp(0x403000, 4),
                        bytes: 42u32.to_le_bytes(),
                    },
                },
                Assign {
                    output: Binding {
                        id: 1,
                        ty: Type::Word32,
                        slot: Slot(1),
                    },
                    source: sp(0x402006, 4),
                    expr: Op::ReadRip32 { va: 0x404000 },
                },
                Assign {
                    output: Binding {
                        id: 2,
                        ty: Type::Bool,
                        slot: Slot(16),
                    },
                    source: sp(0x40200a, 6),
                    expr: Op::SignedLtImmediate(Use::Def(0), i32::MIN as u32),
                },
                Assign {
                    output: Binding {
                        id: 3,
                        ty: Type::Word32,
                        slot: Slot(0),
                    },
                    source: sp(0x402010, 4),
                    expr: Op::Add32(Use::Def(0), Use::Def(1)),
                },
            ],
            exit: Exit::Return(Some(Use::Def(3))),
            end: sp(0x402014, 1),
        }],
    };
    let mut ov = AnalystOverlay::default();
    // Attempt to collide root function name with `extern uint32_t g_404000;`.
    ov.labels.insert(0x402000, "g_404000".into());
    let out = p.c_valid_with_overlay(false, &ov).unwrap();
    // M11: global name reserved before function name.
    assert!(
        out.source.contains("extern uint32_t g_404000;"),
        "{}",
        out.source
    );
    assert!(out.signature.contains("g_404000_2("), "{}", out.signature);
    // M12: ReadLe32 emits verified constant, never raw VA deref.
    assert!(out.source.contains("42u"), "{}", out.source);
    assert!(
        !out.source.contains("read_le32((uintptr_t)0x403000ull)"),
        "{}",
        out.source
    );
    // S5: i32::MIN emitted safely without unsigned cast.
    assert!(
        out.source.contains("(-2147483647 - 1)") || !out.source.contains("2147483648u"),
        "{}",
        out.source
    );

    // S1: self-recursive call reuses fn_name without emitting duplicate extern.
    let rec = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x405000,
            dominators: Set::from([0x405000]),
            phis: vec![],
            body: vec![Assign {
                output: Binding {
                    id: 0,
                    ty: Type::Word32,
                    slot: Slot(0),
                },
                source: sp(0x405000, 5),
                expr: Op::CallResult {
                    target: 0x405000,
                    args: [Some(Use::Input(Slot(7))), None, None, None],
                    arg_count: 1,
                    wide_args: 0,
                    wide_return: false,
                    clobbered_mask: 0,
                },
            }],
            exit: Exit::Return(Some(Use::Def(0))),
            end: sp(0x405005, 1),
        }],
    };
    let rec_out = rec.c_valid(false).unwrap();
    assert!(rec_out.callees.is_empty(), "{:?}", rec_out.callees);
    assert!(
        !rec_out.source.contains("extern uint32_t sub_405000"),
        "{}",
        rec_out.source
    );
    assert!(
        rec_out.source.contains("sub_405000(arg1)"),
        "{}",
        rec_out.source
    );

    // S6: extreme stack frame extent fails closed instead of overflowing / emitting huge array.
    let huge = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x406000,
            dominators: Set::from([0x406000]),
            phis: vec![],
            body: vec![Assign {
                output: Binding {
                    id: 0,
                    ty: Type::Word32,
                    slot: Slot(0),
                },
                source: sp(0x406000, 4),
                expr: Op::StoreImm32 {
                    offset: -200_000,
                    value: 1,
                },
            }],
            exit: Exit::Return(None),
            end: sp(0x406004, 1),
        }],
    };
    assert!(huge.c_valid(false).is_err());

    // M12: Shr masking on StackBinOp32 / StackRmwImm32.
    let slot_m8 = crate::semantics::stack::slot(-8).unwrap();
    let shr = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x407000,
            dominators: Set::from([0x407000]),
            phis: vec![],
            body: vec![
                Assign {
                    output: Binding {
                        id: 0,
                        ty: Type::Word32,
                        slot: slot_m8,
                    },
                    source: sp(0x407000, 4),
                    expr: Op::Store32 {
                        offset: -8,
                        source: Use::Input(Slot(7)),
                    },
                },
                Assign {
                    output: Binding {
                        id: 1,
                        ty: Type::Word32,
                        slot: slot_m8,
                    },
                    source: sp(0x407004, 4),
                    expr: Op::StackRmwImm32 {
                        op: crate::semantics::MemRmwOp::Shr,
                        offset: -8,
                        prev: Use::Def(0),
                        imm: 33,
                    },
                },
                Assign {
                    output: Binding {
                        id: 2,
                        ty: Type::Word32,
                        slot: Slot(0),
                    },
                    source: sp(0x407008, 4),
                    expr: Op::StackBinOp32 {
                        op: crate::semantics::MemRmwOp::Shr,
                        dst: Use::Input(Slot(6)),
                        offset: -8,
                        source: Use::Def(1),
                    },
                },
            ],
            exit: Exit::Return(Some(Use::Def(2))),
            end: sp(0x40700c, 1),
        }],
    };
    let shr_out = shr.c_valid(false).unwrap();
    assert!(shr_out.source.contains("& 31u)"), "{}", shr_out.source);
}

#[test]
fn c_valid_loop_and_branch_cover_all_instruction_spans() {
    // Post-test sum loop: mov eax, edi; xor ecx, ecx; loop: add eax, ecx; add ecx, 1; cmp ecx, esi; jne loop; ret
    let code = [
        0x89, 0xf8, 0x31, 0xc9, 0x01, 0xc8, 0x83, 0xc1, 0x01, 0x39, 0xf1, 0x75, 0xf7, 0xc3,
    ];
    let p = ready(false, &code);
    let out = p.c_valid(false).unwrap();
    assert!(out.source.contains("for (;;) {"), "{}", out.source);
    assert!(!out.source.contains("phi("), "{}", out.source);
    let linked: Set<u64> = out
        .rows
        .iter()
        .flat_map(|r| r.origins.iter().map(|s| s.va))
        .collect();
    for n in &p.nodes {
        for a in &n.body {
            assert!(
                linked.contains(&a.source.va),
                "missing span {:#x}",
                a.source.va
            );
        }
        assert!(linked.contains(&n.end.va), "missing exit {:#x}", n.end.va);
    }
}
