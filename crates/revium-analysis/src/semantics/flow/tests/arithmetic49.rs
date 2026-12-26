use super::super::super::support::preview;
use super::*;
use crate::semantics::Report;

fn report(bytes: &[u8]) -> Report {
    let result = Image::parse(bytes).unwrap().explain(None).unwrap();
    result.verify_sources(bytes).unwrap();
    result
}
fn ready(bytes: &[u8]) -> Program {
    let r = report(bytes);
    let Flow::Ready(p) = r.flow else {
        panic!("{:?}", r.flow)
    };
    p
}
fn partial(bytes: &[u8]) {
    assert!(
        matches!(report(bytes).flow, Flow::Partial(_)),
        "unexpectedly ready"
    );
}

#[test]
fn unsigned_choice_and_masked_rotates_match_reference() {
    for pe in [false, true] {
        let bytes = preview::blend(pe);
        let p = ready(&bytes);
        let text = p.c_like(pe).unwrap();
        assert!(text.iter().any(|r| r.text.contains("select32(")));
        assert!(text.iter().any(|r| r.text.contains("rotate_left32(")));
        assert_eq!(p.dependencies(p.return_site().unwrap().va).len(), 6);
        for x in [0, 1, 31, 0x80000000, 0x55555555, u32::MAX] {
            for y in [0, 1, 7, 31, 32, 33, 255, 0x80000000, u32::MAX] {
                let k = y % 32;
                let n = u64::from(x.min(y)) << k;
                assert_eq!(global(&p, x, y), Some((n | (n >> 32)) as u32));
            }
        }
        // CMP flags are no longer available after an intervening addition.
        partial(&arithmetic(
            pe,
            &[0x39, 0xf7, 0x01, 0xfe, 0x0f, 0x46, 0xc7, 0xc3],
        ));
        // CMP flags are no longer available after a flag-clobbering variable shift.
        partial(&arithmetic(
            pe,
            &[0x39, 0xf7, 0xd3, 0xef, 0x0f, 0x46, 0xc7, 0xc3],
        ));
        // A byte mask cannot justify a word-wide zero test.
        partial(&arithmetic(pe, &[0x80, 0xe0, 3, 0x74, 1, 0xc3, 0xc3]));
    }
    let right = ready(&arithmetic(
        false,
        &[0x89, 0xf8, 0x89, 0xf1, 0xd3, 0xc8, 0xc3],
    ));
    for count in 0..=255 {
        assert_eq!(
            global(&right, 0x80000001, count),
            Some(0x80000001u32.rotate_right(count))
        );
    }
}

#[test]
fn guarded_division_needs_the_same_divisor_and_a_dead_remainder() {
    let code = [
        0x85, 0xf6, 0x74, 8, 0x89, 0xf8, 0x31, 0xd2, 0xf7, 0xf6, 0x89, 0xc6, 0x89, 0xf0, 0xc3,
    ];
    let mut p = ready(&arithmetic(false, &code));
    for a in [0, 1, 0x80000000, u32::MAX] {
        for b in [0, 1, 2, 3, 255, u32::MAX] {
            assert_eq!(global(&p, a, b), Some(a.checked_div(b).unwrap_or_default()));
        }
    }
    assert!(
        p.nodes
            .iter()
            .flat_map(|n| &n.phis)
            .all(|phi| phi.output.slot != Slot(2))
    );
    for (i, b) in [(1, 0xff), (2, 0x75), (7, 0xc9), (11, 0xd6), (13, 0xd0)] {
        let mut bad = code;
        bad[i] = b;
        partial(&arithmetic(false, &bad));
    }
    // A high dividend word of one can overflow for a divisor of one.
    partial(&arithmetic(
        false,
        &[
            0x85, 0xf6, 0x74, 9, 0xba, 1, 0, 0, 0, 0xf7, 0xf6, 0x89, 0xc6, 0x89, 0xf0, 0xc3,
        ],
    ));
    partial(&arithmetic(false, &[0x31, 0xd2, 0xf7, 0xf6, 0xc3]));
    let quotient = p
        .nodes
        .iter_mut()
        .flat_map(|n| &mut n.body)
        .find(|a| matches!(a.expr, Op::Quotient32(..)))
        .unwrap();
    let Op::Quotient32(lo, _, _) = &mut quotient.expr else {
        unreachable!()
    };
    *lo = Use::Input(Slot(7));
    assert!(p.validate().is_err());
}

#[test]
fn high_product_requires_known_upper_halves_and_original_bytes() {
    let code = [
        0x89, 0xf9, 0x89, 0xf0, 0x48, 0x0f, 0xaf, 0xc1, 0x48, 0xc1, 0xe8, 32, 0xc3,
    ];
    let bytes = arithmetic(false, &code);
    let mut p = ready(&bytes);
    assert!(
        p.c_like(false)
            .unwrap()
            .iter()
            .any(|r| r.text.contains("upper32("))
    );
    let product = &mut p.nodes[0].body[2];
    product.expr = Op::Product64(Use::Input(Slot(7)), Use::Def(1));
    assert!(p.validate().is_err());
    // R4.18.17: `imul r64, r64` without prior 32-bit writes now lifts as 64-bit
    // `Op::Imul64` (never claiming a `Product64`/`Upper32` 32x32 proof).
    let raw_imul = report(&arithmetic(false, &code[2..]));
    assert!(matches!(raw_imul.flow, Flow::Ready(_)));
    assert!(
        raw_imul.traces[&raw_imul.graph.root]
            .steps
            .iter()
            .any(|s| matches!(s.raw, Op::Imul64(..)))
    );
    let partial_byte = report(&arithmetic(
        false,
        &[0x89, 0xf0, 0x80, 0xc9, 1, 0x48, 0x0f, 0xaf, 0xc1, 0xc3],
    ));
    assert!(
        !partial_byte.traces[&partial_byte.graph.root]
            .steps
            .iter()
            .any(|s| matches!(s.raw, Op::Product64(..)))
    );

    let mut r = report(&bytes);
    let step = &mut r.traces.values_mut().next().unwrap().steps[2];
    if let (Op::Product64(a, b), Op::Product64(c, d)) = (&mut step.raw, &mut step.ssa) {
        std::mem::swap(a, b);
        std::mem::swap(c, d);
    } else {
        panic!("missing wide product");
    }
    r.flow = Flow::derive(&r.graph, &r.traces);
    assert!(r.verify_sources(&bytes).is_err());
}

#[test]
fn indexed_byte_requires_a_bounded_read_only_table() {
    for pe in [false, true] {
        let mut bytes = preview::weights(pe);
        let p = ready(&bytes);
        let table = p.nodes[0]
            .body
            .iter()
            .find_map(|a| match a.expr {
                Op::TableByte { span, bytes, .. } => Some((span, bytes)),
                _ => None,
            })
            .unwrap();
        assert_eq!(table.1, [3, 11, 17, 29]);
        assert_eq!(table.0.slice(&bytes), Some(table.1.as_slice()));
        let mut bad = bytes.clone();
        bad[if pe { 0x202 } else { 0x1102 }] = 7;
        partial(&bad);
        if pe {
            // Even an otherwise valid read-only mapping is insufficient
            // with unresolved loader fixups.
            let mut relocated = bytes.clone();
            relocated[0x108 + 5 * 8..0x10c + 5 * 8].copy_from_slice(&0x2000u32.to_le_bytes());
            partial(&relocated);
            bytes[0x1d7] |= 0x80;
        } else {
            bytes[124] |= 2;
        }
        partial(&bytes);
    }
}

#[test]
fn unsigned_branch_and_select_share_a_named_predicate() {
    // Compare two words and return the smaller using an unsigned jump.
    let code = [0x39, 0xf7, 0x73, 3, 0x89, 0xf8, 0xc3, 0x89, 0xf0, 0xc3];
    let r = report(&arithmetic(false, &code));
    let steps = &r.traces[&r.graph.root].steps;
    assert!(steps[0].effect().starts_with("condition = "));
    assert!(steps[1].effect().contains("condition"));
    let Flow::Ready(p) = r.flow else {
        panic!("unsigned comparison was rejected")
    };
    for x in [0, 1, 0x7fffffff, 0x80000000, u32::MAX] {
        for y in [0, 1, 0x7fffffff, 0x80000000, u32::MAX] {
            assert_eq!(global(&p, x, y), Some(x.min(y)));
        }
    }
}

#[test]
fn table_rejects_relocated_and_mismatched_evidence() {
    let mut bytes = preview::weights(false);
    let mut r = report(&bytes);
    let t = r.traces.values_mut().next().unwrap();
    let read = t
        .steps
        .iter_mut()
        .find(|s| matches!(s.raw, Op::TableByte { .. }))
        .unwrap();
    if let (Op::TableByte { bytes: a, .. }, Op::TableByte { bytes: b, .. }) =
        (&mut read.raw, &mut read.ssa)
    {
        a[0] ^= 1;
        b[0] ^= 1;
    }
    r.flow = Flow::derive(&r.graph, &r.traces);
    assert!(r.verify_sources(&bytes).is_err());
    // A dynamic segment with an ELF relocation tag rules out a static table.
    bytes[56..58].copy_from_slice(&3u16.to_le_bytes());
    bytes[176..232].fill(0);
    bytes[176..180].copy_from_slice(&2u32.to_le_bytes());
    let offset = bytes.len() as u64;
    bytes[184..192].copy_from_slice(&offset.to_le_bytes());
    bytes[208..216].copy_from_slice(&32u64.to_le_bytes());
    bytes.extend_from_slice(&7u64.to_le_bytes());
    bytes.extend_from_slice(&[0; 24]);
    partial(&bytes);
}
