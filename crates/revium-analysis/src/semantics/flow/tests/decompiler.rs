use super::super::super::support::preview;
use super::*;

fn ready(bytes: &[u8]) -> Program {
    let report = Image::parse(bytes).unwrap().explain(None).unwrap();
    report.verify_sources(bytes).unwrap();
    let Flow::Ready(p) = report.flow else {
        panic!("{:?}", report.flow)
    };
    p
}

#[test]
fn projection_covers_every_instruction_and_keeps_ssa_unchanged() {
    for pe in [false, true] {
        for bytes in [
            preview::leaf(pe),
            preview::fields(pe),
            preview::cases(pe),
            preview::grid(pe),
            preview::invariant(pe),
            preview::latches(pe),
            preview::countdown(pe),
            preview::saved_word(pe),
            sum_loop(pe),
            local_word(pe),
            diamond(pe),
        ] {
            let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
            let Flow::Ready(p) = report.flow else {
                panic!("{:?}", report.flow)
            };
            let before = p.rows(false);
            let rows = p.c_like(pe).unwrap();
            assert_eq!(before, p.rows(false));
            assert!(rows.iter().all(|r| !r.origins.is_empty()));
            let mut spans = Set::new();
            for site in rows.iter().flat_map(|r| &r.origins) {
                spans.insert(site.va);
                assert_eq!(
                    site.slice(&bytes),
                    Some(report.graph.lines[&site.va].bytes.as_slice())
                );
            }
            assert_eq!(
                spans,
                report.graph.lines.keys().copied().collect(),
                "{rows:?}"
            );
        }
    }
}
#[test]
fn stale_scratch_registers_are_not_shown_as_arguments() {
    for pe in [false, true] {
        for bytes in [preview::grid(pe), preview::invariant(pe)] {
            let p = ready(&bytes);
            let rows = p.c_like(pe).unwrap();
            assert!(
                rows[0].text.ends_with("(uint32_t arg1, uint32_t arg2) {"),
                "{rows:?}"
            );
            assert!(!rows.iter().any(|r| r.text.contains("in_")));
        }
    }
}

#[test]
fn folding_wraps_and_carries_elided_sites() {
    let bytes = arithmetic(
        false,
        &[
            0xb8, 0xff, 0xff, 0xff, 0xff, 0x83, 0xc0, 5, 0x89, 0xc2, 0x6b, 0xc2, 3, 0xc3,
        ],
    );
    let p = ready(&bytes);
    let rows = p.c_like(false).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1].text, "return 12u;");
    assert_eq!(rows[1].origins.len(), 5);
    assert_eq!(global(&p, 0, 0), Some(12));

    let bytes = arithmetic(false, &[0x8b, 7, 0x31, 0xc0, 0xc3]);
    let rows = ready(&bytes).c_like(false).unwrap();
    assert_eq!(
        rows.iter().filter(|r| r.text.contains("read_le32")).count(),
        1
    );
    assert!(rows[0].text.contains("uintptr_t arg1"));
    assert!(rows.iter().any(|r| r.text == "return 0u;"));
}

#[test]
fn projections_reject_mutated_exit_and_duplicate_ids() {
    let mut p = ready(&preview::leaf(false));
    p.nodes[2].exit = Exit::Return(None);
    assert!(p.c_like(false).is_err());
    let mut p = ready(&arithmetic(false, &[0x89, 0xf8, 0xc3]));
    p.nodes[0].body[0].output.id = 15;
    p.nodes[0].exit = Exit::Return(Some(Use::Def(15)));
    assert!(p.c_like(false).is_err());
    let mut p = ready(&preview::leaf(false));
    p.nodes[1].body[1].source = p.nodes[1].body[0].source;
    assert!(p.c_like(false).is_err());
}

#[test]
fn reduced_assignments_match_original_and_reference() {
    // Wrap, copy, add zero, multiply by one, XOR, negate and complement.
    let bytes = arithmetic(
        false,
        &[
            0x89, 0xf8, 0x83, 0xc0, 0, 0x6b, 0xc0, 1, 0x31, 0xf0, 0xf7, 0xd8, 0xf7, 0xd0, 0xc3,
        ],
    );
    let mut p = ready(&bytes);
    let plan = reduce::Plan::build(&p);
    let values = [0u32, 1, 2, 255, 1 << 31, u32::MAX];
    for a in values {
        for b in values {
            assert_eq!(global(&p, a, b), Some((a ^ b).wrapping_sub(1)));
        }
    }
    for a in &mut p.nodes[0].body {
        a.expr = plan.exprs[&a.output.id];
    }
    for a in values {
        for b in values {
            assert_eq!(global(&p, a, b), Some((a ^ b).wrapping_sub(1)));
        }
    }
}

#[test]
fn byte_lanes_preserve_neighbours_and_lea_wraps() {
    for pe in [false, true] {
        let mov = if pe { 0xc8 } else { 0xf8 };
        // mov eax,arg1 / xor ah,0xa5 / and al,0xf3 / or ah,1 / lea eax,[rax-7]
        let p = ready(&arithmetic(
            pe,
            &[
                0x89, mov, 0x80, 0xf4, 0xa5, 0x24, 0xf3, 0x80, 0xcc, 1, 0x8d, 0x40, 0xf9, 0xc3,
            ],
        ));
        for a in (0u32..=65535).map(|n| n | 0xa5000000).chain([0, u32::MAX]) {
            let mut parts = a.to_le_bytes();
            parts[0] &= 0xf3;
            parts[1] = (parts[1] ^ 0xa5) | 1;
            assert_eq!(
                global(&p, a, 0),
                Some(u32::from_le_bytes(parts).wrapping_sub(7))
            );
        }
        // A high-byte OR invalidates the prior comparison. Its flags do
        // not describe the whole word. A segment-prefixed memory destination stays opaque.
        for code in [
            &[0x39, 0xf7, 0x80, 0xcc, 1, 0x74, 1, 0xc3, 0xc3][..],
            &[0x64, 0x80, 0x0f, 1, 0xc3],
        ] {
            let bytes = arithmetic(pe, code);
            assert!(matches!(
                Image::parse(&bytes).unwrap().explain(None).unwrap().flow,
                Flow::Partial(_)
            ));
        }
    }
}
