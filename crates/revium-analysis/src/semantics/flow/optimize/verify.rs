//! Independent before/after semantic equivalence and span-retention tests
//! for the R4.18 optimization passes.
use super::super::super::support::preview::arithmetic;
use super::super::tests::global;
use super::*;
use crate::{Image, semantics::Report};

fn ready(bytes: &[u8]) -> (Report, Program) {
    let report = Image::parse(bytes).unwrap().explain(None).unwrap();
    report.verify_sources(bytes).unwrap();
    let Flow::Ready(p) = &report.flow else {
        panic!("expected Flow::Ready, got {:?}", report.flow);
    };
    let cloned: Program = serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
    (report, cloned)
}

fn check_before_after_and_spans(
    bytes: &[u8],
    vectors: &[(u32, u32, u32)],
) -> (Plan, Vec<SourceRow>) {
    let (report, mut p) = ready(bytes);
    let raw_ssa = p.rows(false);
    let plan = Plan::build(&p);
    let rows = p.c_like(false).unwrap();
    // SSA stays completely immutable.
    assert_eq!(p.rows(false), raw_ssa);

    // Every instruction in the listing must remain represented in C-like spans.
    let mut covered = Set::new();
    for site in rows.iter().flat_map(|r| &r.origins) {
        covered.insert(site.va);
        assert_eq!(
            site.slice(bytes),
            Some(report.graph.lines[&site.va].bytes.as_slice())
        );
    }
    assert_eq!(
        covered,
        report.graph.lines.keys().copied().collect::<Set<_>>(),
        "lost instruction span in C-like output: {rows:?}"
    );

    // Evaluate original SSA against reference vectors.
    for &(a, b, expected) in vectors {
        assert_eq!(global(&p, a, b), Some(expected), "original SSA mismatch");
    }
    // Apply optimized expressions to a throwaway clone and re-evaluate.
    for n in &mut p.nodes {
        for a in &mut n.body {
            a.expr = plan.exprs[&a.output.id];
        }
    }
    for &(a, b, expected) in vectors {
        assert_eq!(
            global(&p, a, b),
            Some(expected),
            "optimized Plan mismatch for ({a:#x}, {b:#x})"
        );
    }
    (plan, rows)
}

#[test]
fn word_and_wide_folding_refuses_effects() {
    use Op::*;
    let mask = u32::MAX as u64;
    for a in [0u32, 1, 31, 32, 255, 1 << 31, u32::MAX] {
        for b in [0u32, 1, 2, 31, 0x80000001, u32::MAX] {
            let x = u64::from(a);
            let y = u64::from(b);
            for (op, expected) in [
                (Add32(a, b), x + y),
                (Sub32(a, b), x + (1 << 32) - y),
                (Multiply32(a, b), x * y),
                (Neg32(a), (1 << 32) - x),
                (Not32(a), mask - x),
                (Or32(a, b), x | y),
                (And32(a, b), x & y),
                (Xor32(a, b), x ^ y),
                (ScaledAdd(a, b, 8, 17), x + y * 8 + 17),
                (ShiftLeft(a, 31), x << 31),
                (ShiftRight(a, 31), x >> 31),
            ] {
                assert_eq!(fold::fold32(op), Some((expected & mask) as u32));
            }
        }
    }
    assert_eq!(fold::fold32(ShiftLeft(1, 32)), None);
    assert_eq!(
        fold::fold32(Store32 {
            source: 1,
            offset: -4
        }),
        None
    );
    assert_eq!(fold::fold32(Field32 { base: 1, offset: 0 }), None);
    assert_eq!(fold::fold32(Test32(0, 0)), None);
    assert_eq!(fold::fold64(Add64(u64::MAX, 5)), Some(4));
    assert_eq!(fold::fold64(SubImm64(2, 5)), Some(u64::MAX - 2));
}

#[test]
fn zero_ext_high_bit_guard_positive_and_contrary() {
    // Positive: mov eax, edi; and eax, 0xff; movzx eax, al; add eax, 3; ret
    let pos = arithmetic(
        false,
        &[
            0x89, 0xf8, 0x25, 0xff, 0, 0, 0, 0x0f, 0xb6, 0xc0, 0x83, 0xc0, 3, 0xc3,
        ],
    );
    let (plan, rows) =
        check_before_after_and_spans(&pos, &[(0, 0, 3), (0x1234, 0, 0x37), (u32::MAX, 0, 0x102)]);
    assert!(plan.metrics.eliminated_zero_ext >= 1);
    let joined = rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        joined.matches("& 0xffu").count(),
        1,
        "redundant mask remained:\n{joined}"
    );

    // Contrary: mov eax, edi; or eax, 0x100; movzx eax, al; ret
    let neg = arithmetic(
        false,
        &[0x89, 0xf8, 0x0d, 0, 1, 0, 0, 0x0f, 0xb6, 0xc0, 0xc3],
    );
    let (plan, rows) =
        check_before_after_and_spans(&neg, &[(0, 0, 0), (0x1234, 0, 0x34), (0xffff, 0, 0xff)]);
    assert_eq!(plan.metrics.eliminated_zero_ext, 0);
    let joined = rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("& 0xffu"),
        "mask dropped on nonzero high bit:\n{joined}"
    );
}

#[test]
fn bitmask_double_unary_and_shift_overflow_contrary() {
    // mov eax, edi; and eax, 0xff; and eax, 0x3f; not eax; not eax; shl eax, 2; shl eax, 3; ret
    let combine = arithmetic(
        false,
        &[
            0x89, 0xf8, 0x25, 0xff, 0, 0, 0, 0x83, 0xe0, 0x3f, 0xf7, 0xd0, 0xf7, 0xd0, 0xc1, 0xe0,
            2, 0xc1, 0xe0, 3, 0xc3,
        ],
    );
    let (plan, rows) = check_before_after_and_spans(
        &combine,
        &[
            (0, 0, 0),
            (0x55, 0, (0x55 & 0x3f) << 5),
            (0xffff, 0, 0x3f << 5),
        ],
    );
    assert!(plan.metrics.combined_bitmasks >= 1);
    assert!(plan.metrics.eliminated_double_unary >= 1);
    assert!(plan.metrics.combined_shifts >= 1);
    let joined = rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("0x3fu"), "{joined}");
    assert!(!joined.contains("0xffu"), "{joined}");
    assert!(!joined.contains("~(~"), "{joined}");
    assert!(joined.contains("<< 5u"), "{joined}");

    // Contrary shift overflow: mov eax, edi; shl eax, 20; shl eax, 16; add eax, esi; ret
    let overflow = arithmetic(
        false,
        &[0x89, 0xf8, 0xc1, 0xe0, 20, 0xc1, 0xe0, 16, 0x01, 0xf0, 0xc3],
    );
    let (plan, rows) = check_before_after_and_spans(
        &overflow,
        &[(0x12345678, 7, 7), (u32::MAX, 42, 42), (1, 0, 0)],
    );
    assert!(plan.metrics.combined_shifts >= 1);
    let joined = rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !joined.contains("<< 4u"),
        "shift overflow wrapped mod 32:\n{joined}"
    );
}

#[test]
fn review_regressions_loop_call_overlay_collisions_and_wide_call_args() {
    // 1. Direct call inside a loop whose callee clobbers `rcx` while header reads `rcx`
    //    must fail closed to Flow::Partial (never leak caller-saved regs across back-edge).
    // 0: mov eax, 0 (b8 00 00 00 00) [len 5]
    // 5: header: add eax, ecx (01 c8) [len 2]
    // 7: call helper (+7 -> 19) (e8 07 00 00 00) [len 5]
    // 12: sub edi, 1 (83 ef 01) [len 3]
    // 15: jne header (-12 -> 5) (75 f4) [len 2]
    // 17: ret (c3) [len 1]
    // 18: nop (90) [len 1]
    // 19: helper: mov ecx, 9 (b9 09 00 00 00); add eax, 1 (83 c0 01); ret (c3)
    let loop_call = arithmetic(
        false,
        &[
            0xb8, 0, 0, 0, 0, 0x01, 0xc8, 0xe8, 0x07, 0, 0, 0, 0x83, 0xef, 1, 0x75, 0xf4, 0xc3,
            0x90, 0xb9, 9, 0, 0, 0, 0x83, 0xc0, 1, 0xc3,
        ],
    );
    let rep = Image::parse(&loop_call).unwrap().explain(None).unwrap();
    rep.verify_sources(&loop_call).unwrap();
    assert!(
        matches!(rep.flow, Flow::Partial(_)),
        "call inside loop must stay Partial: {:?}",
        rep.flow
    );

    // 2. Duplicate analyst parameter names and reserved SSA names (`value0`) must
    //    never collide or shadow generated SSA temporaries.
    let fields = arithmetic(
        false,
        &[0x8b, 0x07, 0x8b, 0x4f, 4, 0x01, 0xc8, 0x01, 0xf0, 0xc3],
    );
    let (_, p) = ready(&fields);
    let overlay = AnalystOverlay {
        labels: Map::new(),
        type_decisions: vec![
            crate::semantics::AnalystTypeDecision {
                target: "param:rdi".into(),
                spec: "uintptr_t count".into(),
            },
            crate::semantics::AnalystTypeDecision {
                target: "param:rsi".into(),
                spec: "uint32_t count".into(),
            },
            crate::semantics::AnalystTypeDecision {
                target: "field:rdi:+0x4".into(),
                spec: "uint32_t value0".into(),
            },
        ],
    };
    let rows = p.c_like_with_overlay(false, &overlay).unwrap();
    let joined = rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("count, uint32_t count_2"), "{joined}");
    assert!(joined.contains("value0_ov"), "{joined}");

    // 3. 64-bit call argument passed to a verified callee must not be silently
    //    truncated with `(uint32_t)` in C-like output.
    // caller: add rdi, 5 (48 83 c7 05); call helper (+1 -> 10) (e8 01 00 00 00); ret (c3)
    // helper: mov rax, rdi (48 89 f8); add rax, 7 (48 83 c0 07); ret (c3)
    // Call twice so it uses summary_bridge (shared callee):
    // 0: mov rbx, rdi (48 89 fb) [3]
    // 3: add rdi, 5 (48 83 c7 05) [4]
    // 7: call helper (+10 -> 22) (e8 0a 00 00 00) [5]
    // 12: mov rdi, rbx (48 89 df) [3]
    // 15: call helper (+2 -> 22) (e8 02 00 00 00) [5]
    // 20: ret (c3) [1]
    // 21: nop (90) [1]
    // 22: helper: mov rax, rdi (48 89 f8); add rax, 7 (48 83 c0 07); ret (c3)
    let wide_call = arithmetic(
        false,
        &[
            0x48, 0x89, 0xfb, 0x48, 0x83, 0xc7, 5, 0xe8, 0x0a, 0, 0, 0, 0x48, 0x89, 0xdf, 0xe8,
            0x02, 0, 0, 0, 0xc3, 0x90, 0x48, 0x89, 0xf8, 0x48, 0x83, 0xc0, 7, 0xc3,
        ],
    );
    let rep = Image::parse(&wide_call).unwrap().explain(None).unwrap();
    rep.verify_sources(&wide_call).unwrap();
    let Flow::Ready(p) = rep.flow else {
        panic!("expected Ready for 64-bit shared callee: {:?}", rep.flow);
    };
    let rows = p.c_like(false).unwrap();
    let joined = rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !joined.contains("(uint32_t)"),
        "64-bit call argument was truncated to uint32_t:\n{joined}"
    );
}
