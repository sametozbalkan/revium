use super::*;
use crate::semantics::support::preview;

fn analyze(bytes: &[u8]) -> Flow {
    let r = Image::parse(bytes).unwrap().explain(None).unwrap();
    r.verify_sources(bytes).unwrap();
    r.flow
}
fn ready(bytes: &[u8]) -> Program {
    let f = analyze(bytes);
    let Flow::Ready(p) = f else { panic!("{f:?}") };
    p
}
fn partial(code: &[u8]) {
    assert!(
        matches!(analyze(&arithmetic(false, code)), Flow::Partial(_)),
        "{code:x?}"
    );
}
const EDGES: [u32; 8] = [
    0,
    1,
    2,
    0x7fff_ffff,
    0x8000_0000,
    0x8000_0001,
    0xffff_fffe,
    u32::MAX,
];

#[test]
fn signed_comparisons_are_local_to_their_use() {
    for pe in [false, true] {
        let p = ready(&preview::range(pe));
        let rows = p.c_like(pe).unwrap();
        assert!(
            p.type_evidence(p.nodes[0].body[1].source.va)
                .unwrap()
                .contains("Signed")
        );
        assert!(
            rows.iter()
                .any(|r| r.text.contains("(int32_t)") && r.text.contains("<="))
        );
        assert!(!rows.iter().any(|r| r.text.contains("goto")));
        for x in EDGES {
            for y in EDGES {
                let expected = if (x as i32) <= (y as i32) {
                    x
                } else if y == 0 {
                    0
                } else {
                    y ^ 255
                };
                assert_eq!(global(&p, x, y), Some(expected));
            }
        }
        let (cmp, mov_a, mov_b) = if pe {
            (0xd1, 0xc8, 0xd0)
        } else {
            (0xf7, 0xf8, 0xf0)
        };
        for branch in 0x7c..=0x7f {
            let p = ready(&arithmetic(
                pe,
                &[0x39, cmp, branch, 3, 0x89, mov_b, 0xc3, 0x89, mov_a, 0xc3],
            ));
            for x in EDGES {
                for y in EDGES {
                    let (a, b) = (x as i32, y as i32);
                    let taken = match branch {
                        0x7c => a < b,
                        0x7d => a >= b,
                        0x7e => a <= b,
                        _ => a > b,
                    };
                    assert_eq!(global(&p, x, y), Some(if taken { x } else { y }));
                }
            }
        }
    }
    partial(&[0x39, 0xf7, 0x01, 0xfe, 0x0f, 0x4f, 0xc6, 0xc3]);
    partial(&[0x85, 0xff, 0x0f, 0x4f, 0xc6, 0xc3]);
}

#[test]
fn subtract_guard_keeps_pre_write_values_and_exact_producer() {
    for branch in [0x72, 0x73] {
        let mut p = ready(&arithmetic(
            false,
            &[0x89, 0xf8, 0x29, 0xf0, branch, 3, 0x89, 0xf0, 0xc3, 0xc3],
        ));
        for x in EDGES {
            for y in EDGES {
                let take = (x < y) == (branch == 0x72);
                assert_eq!(
                    global(&p, x, y),
                    Some(if take { x.wrapping_sub(y) } else { y })
                );
            }
        }
        let rows = p.c_like(false).unwrap();
        let guard = rows.iter().find(|r| r.text.starts_with("if ")).unwrap();
        assert_eq!(
            guard.origins.iter().map(|s| s.va).collect::<Set<_>>().len(),
            guard.origins.len()
        );
        let Op::Borrow32(_, lhs, rhs) = &mut p.nodes[0].body.last_mut().unwrap().expr else {
            panic!()
        };
        *lhs = *rhs;
        assert!(p.validate().is_err());
    }
    partial(&[0x29, 0xf0, 0x01, 0xc0, 0x73, 1, 0xc3, 0xc3]);
}
#[test]
fn division_remainder_requires_the_same_guarded_division() {
    let mut code = [
        0x89, 0xf8, 0x85, 0xf6, 0x74, 9, 0x31, 0xd2, 0xf7, 0xf6, 0x8d, 0x14, 0x52, 0x01, 0xd0, 0xc3,
    ];
    for (sib, k) in [(0x12, 2), (0x52, 3), (0x92, 5), (0xd2, 9)] {
        code[12] = sib;
        let mut p = ready(&arithmetic(false, &code));
        for x in EDGES {
            for y in EDGES {
                let expected = x
                    .checked_div(y)
                    .map_or(x, |q| q.wrapping_add((x % y).wrapping_mul(k)));
                assert_eq!(global(&p, x, y), Some(expected));
            }
        }
        let op = p
            .nodes
            .iter_mut()
            .flat_map(|n| &mut n.body)
            .find(|a| matches!(a.expr, Op::ScaledRemainder32(..)))
            .unwrap();
        let Op::ScaledRemainder32(_, x, d, _) = &mut op.expr else {
            panic!()
        };
        *d = *x;
        assert!(p.validate().is_err());
    }
    for (i, b) in [(3, 0xff), (4, 0x75), (12, 0x50), (11, 0x04)] {
        let mut altered = code;
        altered[i] = b;
        partial(&altered);
    }
}

#[test]
fn two_unsigned_selections_need_unchanged_operands() {
    let code = [
        0x39, 0xf7, 0x89, 0xf2, 0x0f, 0x46, 0xd7, 0x0f, 0x42, 0xfe, 0x89, 0xf8, 0x29, 0xd0, 0xc3,
    ];
    let p = ready(&arithmetic(false, &code));
    assert!(
        p.dependencies(p.nodes[0].start + 7)
            .iter()
            .any(|s| s.va == p.nodes[0].start)
    );
    for x in EDGES {
        for y in EDGES {
            assert_eq!(global(&p, x, y), Some(x.abs_diff(y)));
        }
    }
    let mut altered = code;
    altered[6] = 0xf7;
    // Since R4.18.9 SSA `SelectCmp32` captures immutable `cmp` operands at the
    // compare site, overwriting `esi` in `cmovbe esi, edi` no longer prevents
    // sound lowering; verify `SelectBelow32` is NOT emitted and `SelectCmp32`
    // retains the original `cmp` inputs.
    let p_alt = ready(&arithmetic(false, &altered));
    assert!(
        !p_alt
            .nodes
            .iter()
            .flat_map(|n| &n.body)
            .any(|a| matches!(a.expr, Op::SelectBelow32(..))),
        "SelectBelow32 must not be emitted when cmp operand esi was overwritten"
    );
    assert!(
        p_alt.nodes.iter().flat_map(|n| &n.body).any(|a| matches!(
            a.expr,
            Op::SelectCmp32 {
                lhs: Use::Input(Slot(7)),
                rhs: Use::Input(Slot(6)),
                ..
            }
        )),
        "SelectCmp32 must preserve original cmp operands before esi overwrite"
    );
    let p = ready(&arithmetic(
        false,
        &[0x89, 0xf8, 0x83, 0xff, 0xff, 0x0f, 0x43, 0xc6, 0xc3],
    ));
    for x in EDGES {
        assert_eq!(global(&p, x, 7), Some(if x == u32::MAX { 7 } else { x }));
    }
}
#[test]
fn pretest_links_the_guard_and_preserves_zero_trip_and_loop_body() {
    for pe in [false, true] {
        let bytes = preview::countdown(pe);
        let r = Image::parse(&bytes).unwrap().explain(None).unwrap();
        let Flow::Ready(p) = &r.flow else { panic!() };
        let rows = p.c_like(pe).unwrap();
        let header = rows.iter().find(|r| r.text.starts_with("while (")).unwrap();
        assert_eq!(header.origins.len(), 3);
        assert!(
            rows.iter()
                .any(|r| r.depth == 1 && r.text.starts_with("return "))
        );
        assert_eq!(
            rows.iter()
                .flat_map(|r| &r.origins)
                .map(|s| s.va)
                .collect::<Set<_>>(),
            r.graph.lines.keys().copied().collect()
        );
        assert!(
            ready(&preview::sum_loop(pe))
                .c_like(pe)
                .unwrap()
                .iter()
                .all(|r| !r.text.starts_with("while ("))
        );
    }
}
