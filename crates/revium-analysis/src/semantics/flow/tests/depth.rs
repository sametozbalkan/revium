use super::*;
use crate::semantics::support::preview;

fn checked(bytes: Vec<u8>) -> Program {
    let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
    report.verify_sources(&bytes).unwrap();
    let Flow::Ready(p) = report.flow else {
        panic!("{:?}", report.flow)
    };
    for row in p.rows(true).into_iter().chain(p.rows(false)) {
        assert!(!row.origins.is_empty());
        for site in row.origins {
            assert_eq!(
                site.slice(&bytes),
                Some(report.graph.lines[&site.va].bytes.as_slice())
            );
        }
    }
    p
}

fn grid_value(rows: u32, cols: u32) -> u32 {
    let mut result = 0u32;
    for r in (1..=rows).rev() {
        for c in (1..=cols).rev() {
            result = (result ^ c).wrapping_add(r);
        }
    }
    result
}

#[test]
fn nested_and_multi_latch_recurrences_and_invariant_loads() {
    for pe in [false, true] {
        let grid = checked(preview::grid(pe));
        let latches = checked(preview::latches(pe));
        let invariant = checked(preview::invariant(pe));
        assert!(
            latches
                .nodes
                .iter()
                .any(|n| n.phis.iter().any(|p| p.incoming.len() == 3))
        );
        for a in 1..=12 {
            for b in 1..=12 {
                assert_eq!(global(&grid, a, b), Some(grid_value(a, b)));
            }
        }
        for a in [0, 1, 7, u32::MAX, 1 << 31] {
            for b in 0..=64 {
                assert_eq!(
                    global(&latches, a, b),
                    Some(a.wrapping_add(5 * (b / 2) + 3 * b.div_ceil(2)))
                );
                assert_eq!(global(&invariant, a, b), Some(a.wrapping_mul(b)));
            }
        }
    }
}

#[test]
fn both_abis_preserve_call_results_cases_and_field_sites() {
    for pe in [false, true] {
        let leaf = checked(preview::leaf(pe));
        let cases = checked(preview::cases(pe));
        let fields = checked(preview::fields(pe));
        let root = leaf.nodes[0].start;
        assert_eq!(
            leaf.dependencies(root + 11)
                .iter()
                .map(|s| s.va - root)
                .collect::<Vec<_>>(),
            [0, 3, 8, 11, 12, 15, 17, 20]
        );
        assert_eq!(
            leaf.signature_hint(pe),
            "fn(#1 word32, #2 word32) -> eax word32"
        );
        assert_eq!(fields.signature_hint(pe), "fn(#1 ptr64?) -> eax word32");
        let f = fields.field_hints();
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].offset, f[1].offset), (0, 4));
        assert_eq!(f[1].sites[0].va, root + 2);
        assert!(
            cases
                .rows(true)
                .iter()
                .any(|r| r.text.starts_with("switch "))
        );
        for a in (0..=255).chain([1 << 31, u32::MAX - 1, u32::MAX]) {
            assert_eq!(
                global(&cases, a, 0),
                Some(match a {
                    1 => 10,
                    2 => 20,
                    _ => 99,
                })
            );
            for b in [0, 1, 2, 127, 1 << 31, u32::MAX] {
                assert_eq!(
                    global(&leaf, a, b),
                    Some((a.wrapping_add(3).wrapping_mul(b) ^ 85).wrapping_add(9))
                );
            }
        }
    }
}

#[test]
fn both_compiler_grid_bodies_match_the_reference() {
    // GCC 15.2.0, depth.c, -O1 and -O2, including the alignment NOPs.
    for code in [
        &[
            0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 0, 0, 0, 0, 0x89, 0xf2, 0x66, 0x0f, 0x1f, 0x84, 0, 0, 0,
            0, 0, 0x31, 0xd0, 0x01, 0xf8, 0x83, 0xea, 0x01, 0x75, 0xf7, 0x83, 0xef, 0x01, 0x75,
            0xe7, 0xc3,
        ][..],
        &[
            0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, 0x89,
            0xf2, 0x0f, 0x1f, 0, 0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, 0x31, 0xd0,
            0x01, 0xf8, 0x83, 0xea, 0x01, 0x75, 0xf7, 0x83, 0xef, 0x01, 0x75, 0xe2, 0xc3,
        ][..],
    ] {
        let p = checked(arithmetic(false, code));
        for a in 1..=12 {
            for b in 1..=12 {
                assert_eq!(global(&p, a, b), Some(grid_value(a, b)));
            }
        }
    }
}

#[test]
fn unsafe_or_unproven_effects_keep_local_evidence() {
    for code in [
        &[0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3][..], // recursive
        &[0x89, 0xf7, 0x8b, 7, 0xc3],              // overwritten field base
        &[0x64, 0x8b, 7, 0xc3],                    // segment override
        &[
            0x89, 0xf8, 0x89, 0x44, 0x24, 0xf8, 0x89, 0x74, 0x24, 0xfa, 0x83, 0xee, 1, 0x75, 0xf3,
            0xc3,
        ], // cyclic overlapping stack store
        &[0x89, 0xf8, 0x89, 0xfc, 0x83, 0xee, 1, 0x75, 0xf9, 0xc3], // cyclic ESP write
    ] {
        let bytes = arithmetic(false, code);
        let r = Image::parse(&bytes).unwrap().explain(None).unwrap();
        r.verify_sources(&bytes).unwrap();
        assert!(matches!(r.flow, Flow::Partial(_)), "{code:x?}");
        assert!(!r.traces.is_empty());
    }
    // Unverified internal callees (stack-reading or ESP-reading)
    // must never be marked VerifiedSummary or inlined as a leaf call.
    for code in [
        &[0xe8, 1, 0, 0, 0, 0xc3, 0x8b, 0x44, 0x24, 0xf8, 0xc3][..],
        &[0xe8, 1, 0, 0, 0, 0xc3, 0x89, 0xe0, 0xc3],
    ] {
        let bytes = arithmetic(false, code);
        let r = Image::parse(&bytes).unwrap().explain(None).unwrap();
        r.verify_sources(&bytes).unwrap();
        if let Flow::Ready(p) = &r.flow {
            assert!(p.call.is_none());
            assert!(p.nodes.iter().flat_map(|n| &n.body).any(|a| matches!(
                a.expr,
                Op::AbiCall {
                    provenance: crate::semantics::CallProvenance::UnverifiedInternalAbi,
                    ..
                }
            )));
        }
    }
    // Pure void callee (`mov ecx, esi; ret`) is verified as `is_void = true` in R4.18.18.
    let void_bytes = arithmetic(false, &[0xe8, 1, 0, 0, 0, 0xc3, 0x89, 0xf1, 0xc3]);
    let void_r = Image::parse(&void_bytes).unwrap().explain(None).unwrap();
    void_r.verify_sources(&void_bytes).unwrap();
    if let Flow::Ready(p) = &void_r.flow {
        assert!(p.call.is_none());
        assert!(p.nodes.iter().flat_map(|n| &n.body).any(|a| matches!(
            a.expr,
            Op::AbiCall {
                provenance: crate::semantics::CallProvenance::VerifiedSummary,
                is_void: true,
                ..
            }
        )));
    }
}

#[test]
fn new_word_operations_match_in_local_and_joined_forms() {
    // mov eax,edi / or eax,esi / not eax / neg eax / and eax,esi /
    // or eax,-128 / xor eax,0xa5a5a5a5 / imul eax,edi / ret
    let bytes = arithmetic(
        false,
        &[
            0x89, 0xf8, 0x09, 0xf0, 0xf7, 0xd0, 0xf7, 0xd8, 0x21, 0xf0, 0x83, 0xc8, 0x80, 0x35,
            0xa5, 0xa5, 0xa5, 0xa5, 0x0f, 0xaf, 0xc7, 0xc3,
        ],
    );
    let r = Image::parse(&bytes).unwrap().explain(None).unwrap();
    r.verify_sources(&bytes).unwrap();
    let Flow::Ready(p) = &r.flow else {
        panic!("{:?}", r.flow)
    };
    let values = [0u32, 1, 2, 127, 128, 255, 256, 65535, 1 << 31, u32::MAX];
    for a in values {
        for b in values {
            let expected =
                ((((a | b).wrapping_add(1) & b) | 0xffff_ff80) ^ 0xa5a5_a5a5).wrapping_mul(a);
            assert_eq!(local(&r, a, b, false), Some(expected));
            assert_eq!(local(&r, a, b, true), Some(expected));
            assert_eq!(global(p, a, b), Some(expected));
        }
    }
}

#[test]
fn stale_latch_and_call_evidence_is_rejected() {
    let mut p = checked(preview::latches(false));
    let phi = p
        .nodes
        .iter_mut()
        .flat_map(|n| &mut n.phis)
        .find(|p| p.incoming.len() == 3)
        .unwrap();
    let mut entries = phi.incoming.values_mut();
    let entry = *entries.next().unwrap();
    *entries.next().unwrap() = entry;
    assert!(p.validate().is_err());
    let mut leaf = checked(preview::leaf(false));
    leaf.call.as_mut().unwrap().resume += 1;
    assert!(leaf.validate().is_err());
    let mut leaf = checked(preview::leaf(true));
    leaf.nodes[1].body[0].expr = Op::Copy32(Use::Input(Slot(4)));
    assert!(leaf.validate().is_err());
}

#[test]
fn zeroing_breaks_producer_chain_and_repeated_fields_keep_each_site() {
    let p = checked(arithmetic(false, &[0x89, 0xf8, 0x31, 0xc0, 0xc3]));
    let start = p.nodes[0].start;
    assert_eq!(
        p.dependencies(start + 4)
            .iter()
            .map(|s| s.va - start)
            .collect::<Vec<_>>(),
        [2, 4]
    );
    let p = checked(arithmetic(false, &[0x8b, 7, 0x8b, 0x17, 0x21, 0xd0, 0xc3]));
    let fields = p.field_hints();
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].sites.len(), 2);
}
