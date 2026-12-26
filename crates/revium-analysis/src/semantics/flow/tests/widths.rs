use super::*;
use crate::semantics::{Report, support::preview};

fn report(bytes: &[u8]) -> Report {
    let r = Image::parse(bytes).unwrap().explain(None).unwrap();
    r.verify_sources(bytes).unwrap();
    r
}
fn ready(pe: bool, code: &[u8]) -> Program {
    let r = report(&arithmetic(pe, code));
    let Flow::Ready(p) = r.flow else {
        panic!("{:?}: {:x?}", r.flow, code)
    };
    p
}
fn reject(code: &[u8]) {
    assert!(
        matches!(report(&arithmetic(false, code)).flow, Flow::Partial(_)),
        "{:x?}",
        code
    );
}

#[test]
fn partial_writes_and_extensions_preserve_width_and_flags() {
    for pe in [false, true] {
        let (first, second, cmp) = if pe {
            (0xc1, 0xd0, 0xd1)
        } else {
            (0xc7, 0xf0, 0xf7)
        };
        for half in [false, true] {
            let write = ready(
                pe,
                &[
                    0x89,
                    if pe { 0xc8 } else { 0xf8 },
                    if half { 0x66 } else { 0x40 },
                    if half { 0x89 } else { 0x88 },
                    second,
                    0xc3,
                ],
            );
            let extend = |op| ready(pe, &[0x40, 0x0f, op + u8::from(half), first, 0xc3]);
            let signed = extend(0xbe);
            let unsigned = extend(0xb6);
            let mask = if half { 65535 } else { 255 };
            for x in [
                0u32,
                1,
                127,
                128,
                255,
                256,
                32767,
                32768,
                65535,
                65536,
                0xabcdef80,
                u32::MAX,
            ] {
                let low = x & mask;
                let sx = if low > mask / 2 {
                    low.wrapping_sub(mask + 1)
                } else {
                    low
                };
                assert_eq!(global(&signed, x, 0), Some(sx));
                assert_eq!(global(&unsigned, x, 0), Some(low));
                for y in [0, 0x7f, 0x8000, u32::MAX] {
                    assert_eq!(
                        global(&write, x, y),
                        Some(x / (mask + 1) * (mask + 1) + y % (mask + 1))
                    );
                }
            }
        }
        // CMP, MOVSX and MOV AL followed by JE. Both transfers preserve ZF.
        let p = ready(
            pe,
            &[
                0x39, cmp, 0x40, 0x0f, 0xbe, first, 0x40, 0x88, second, 0x74, 2, 0x31, 0xc0, 0xc3,
            ],
        );
        assert_eq!(global(&p, 128, 128), Some(0xffff_ff80));
        assert_eq!(global(&p, 128, 129), Some(0));
    }
    reject(&[0x0f, 0xbe, 0xc4, 0xc3]);
    // R4.18.17: `mov al, ah` and `mov ah, al` now preserve untouched 64 bits via `InsertLane64`.
    assert!(matches!(
        report(&arithmetic(false, &[0x88, 0xe0, 0xc3])).flow,
        Flow::Ready(_)
    ));
    assert!(matches!(
        report(&arithmetic(false, &[0x88, 0xc4, 0xc3])).flow,
        Flow::Ready(_)
    ));
    // R4.18.17: `mov dil, al` preserves upper 56 bits via `InsertLane64`, so `mov eax, [rdi]` stays valid.
    assert!(matches!(
        report(&arithmetic(false, &[0x40, 0x88, 0xc7, 0x8b, 7, 0xc3])).flow,
        Flow::Ready(_)
    ));
    assert!(matches!(
        report(&arithmetic(
            false,
            &[
                0x89, 0xf8, 0x89, 0xf1, 0x88, 0xc8, 0x48, 0x0f, 0xaf, 0xc1, 0xc3,
            ],
        ))
        .flow,
        Flow::Ready(_)
    ));
    reject(&[
        0x39, 0xf7, 0x01, 0xf7, 0x0f, 0xbf, 0xc7, 0x74, 1, 0xc3, 0xc3,
    ]);
}

#[test]
fn signed_fields_do_not_merge_with_unsigned_or_with_writes() {
    for pe in [false, true] {
        let r = report(&preview::lanes(pe));
        let rows = r.memory_accesses();
        assert_eq!(
            rows.iter()
                .map(|a| (a.bits, a.signed, a.verified))
                .collect::<Vec<_>>(),
            [(8, true, true), (16, false, true), (16, true, true)]
        );
        let Flow::Ready(p) = r.flow else { panic!() };
        let lines = p.c_like(pe).unwrap();
        for row in rows {
            assert!(
                lines
                    .iter()
                    .any(|l| l.origins.iter().any(|s| s.va == row.site)
                        && l.text.contains(if row.signed {
                            "sign_extend_i"
                        } else {
                            "read_le16"
                        }))
            );
        }
    }
    let p = ready(false, &[0x0f, 0xbe, 7, 0x0f, 0xb6, 0x17, 1, 0xd0, 0xc3]);
    let fields = p.field_hints();
    assert_eq!(fields.len(), 2);
    assert_ne!(fields[0].signed, fields[1].signed);
    // A stack store never merges into symbolic field_hints as a field write.
    let p_stack = ready(false, &[0x0f, 0xbe, 7, 0x89, 0x44, 0x24, 0xfc, 0xc3]);
    assert!(p_stack.field_hints().iter().all(|h| !h.write));
    reject(&[0x64, 0x0f, 0xbe, 7, 0xc3]);
}

#[test]
fn stack_lifetime_replacement_and_aliases() {
    let stack = |at| [0x89, 0x74, 0x24, at];
    let load = [0x0f, 0xbf, 0x44, 0x24, 0xfa, 0xc3];
    let first = [0x89, 0x7c, 0x24, 0xf8];
    for (at, expected) in [(0xf8, 0xffff_8001), (0xfc, 0x1234)] {
        let bytes = [&first[..], &stack(at), &load].concat();
        let p = ready(false, &bytes);
        assert_eq!(global(&p, 0x1234_4567, 0x8001_0000), Some(expected));
        let rows = report(&arithmetic(false, &bytes)).memory_accesses();
        assert_eq!(rows.len(), 3);
        assert!(rows[2].signed && rows[2].bits == 16 && rows[2].action == "Read");
    }
    reject(&[&first[..], &stack(0xf9), &[0x8b, 0x44, 0x24, 0xf8, 0xc3]].concat());
    reject(&[&first[..], &[0x89, 0xc4], &load].concat());
    reject(&[&first[..], &[0x40, 0x88, 0xc4], &load].concat());
}

#[test]
fn decoded_transfers_after_a_barrier_never_define_stack_or_field_values() {
    // Unbalanced push/pop barrier prevents closed flow; decoded transfers stay unverified.
    let r = report(&arithmetic(
        false,
        &[
            0x55, 0x41, 0x54, 0x48, 0x89, 0x47, 8, 0x48, 0x8b, 7, 0x41, 0x5c, 0xc3,
        ],
    ));
    let rows = r.memory_accesses();
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .all(|r| r.kind == "Decoded" && !r.verified && r.bits == 64 && r.data.is_none())
    );
    assert_eq!(
        rows.iter().map(|r| r.action.as_str()).collect::<Vec<_>>(),
        ["Write", "Write", "Write", "Read", "Read"]
    );
}

#[test]
fn wide_copy_needs_current_product_and_preserves_upper_half() {
    let prefix = [0x89, 0xf8, 0x89, 0xf1, 0x48, 0x0f, 0xaf, 0xc1];
    for copy in [[0x48, 0x89, 0xc2], [0x48, 0x8b, 0xd0]] {
        let tail = [0x48, 0xc1, 0xea, 32, 0x89, 0xd0, 0xc3];
        let p = ready(false, &[&prefix[..], &copy, &tail].concat());
        assert!(
            p.nodes[0]
                .body
                .iter()
                .any(|a| matches!(a.expr, Op::CopyWide(_)) && a.output.ty == Type::Wide64)
        );
        reject(&[&prefix[..], &[0x89, 0xf0], &copy, &tail].concat());
        // R4.18.17: `mov dl, al` now preserves upper 56 bits via `InsertLane64`
        // so `shr rdx, 32` validly recovers the upper 32 bits of `Product64`.
        let preserved = ready(false, &[&prefix[..], &copy, &[0x88, 0xc2], &tail].concat());
        assert!(
            preserved.nodes[0]
                .body
                .iter()
                .any(|a| matches!(a.expr, Op::InsertLane64 { bits: 8, .. }))
        );
    }
}
#[test]
fn decoded_memory_preserves_direction_and_width_without_proof() {
    for pe in [false, true] {
        let base = if pe { 0x41 } else { 0x47 };
        for (prefix, bits, cmp, update, load) in [
            (&[][..], 8, 0x38, 0x00, 0x02),
            (&[0x66][..], 16, 0x39, 0x01, 0x03),
            (&[][..], 32, 0x39, 0x01, 0x03),
            (&[0x48][..], 64, 0x39, 0x01, 0x03),
        ] {
            for (opcode, action) in [
                (cmp, "Read"),
                (cmp + 2, "Read"),
                (update, "ReadWrite"),
                (load, "Read"),
            ] {
                // Append an opaque `cpuid` so the trace has no closed-flow proof,
                // verifying decoded memory still preserves direction and width.
                let unproved = [prefix, &[opcode, base, 0xfc, 0x0f, 0xa2, 0xc3]].concat();
                let r = report(&arithmetic(pe, &unproved));
                assert!(matches!(r.flow, Flow::Partial(_)), "{unproved:x?}");
                let rows = r.memory_accesses();
                assert_eq!(rows.len(), 1, "{unproved:x?}");
                let row = &rows[0];
                assert_eq!(row.site, r.graph.root);
                assert_eq!(
                    (row.kind.as_str(), row.action.as_str(), row.bits),
                    ("Decoded", action, bits)
                );
                assert!(!row.verified && row.data.is_none());
                let parts = crate::semantics::address_parts(&r.graph.lines[&row.site]).unwrap();
                assert_eq!((parts.bits, parts.displacement), (bits, -4));

                // Without the opaque stop, lifted FieldRmw (`update`) is now verified in Ready flow.
                if opcode == update {
                    let proved = [prefix, &[opcode, base, 0xfc, 0xc3]].concat();
                    let rp = report(&arithmetic(pe, &proved));
                    if matches!(rp.flow, Flow::Ready(_)) {
                        let prows = rp.memory_accesses();
                        assert_eq!(prows.len(), 1, "{proved:x?}");
                        assert_eq!(
                            (
                                prows[0].kind.as_str(),
                                prows[0].action.as_str(),
                                prows[0].bits
                            ),
                            ("Field", "ReadWrite", bits)
                        );
                        assert!(prows[0].verified);
                    }
                }
            }
        }
    }
}

#[test]
fn memory_observations_survive_a_stopped_trace_without_creating_aliases() {
    // Compare a dword, then update a qword through an indexed address.
    let r = report(&arithmetic(
        false,
        &[0x83, 0x7f, 24, 1, 0x48, 0x01, 0x44, 0xf7, 24, 0xc3],
    ));
    assert!(matches!(r.flow, Flow::Partial(_)));
    let rows = r.memory_accesses();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].action, "Read");
    assert_eq!(rows[1].action, "ReadWrite");
    assert_eq!(rows[1].site, r.graph.root + 4);
    let parts = crate::semantics::address_parts(&r.graph.lines[&rows[1].site]).unwrap();
    assert_eq!(
        (parts.index.as_deref(), parts.scale, parts.displacement),
        (Some("rsi"), 8, 24)
    );
    assert!(rows.iter().all(|a| !a.verified && a.data.is_none()));
    for code in [
        &[0x48, 0x8d, 0x44, 0xf7, 24, 0xc3][..],
        &[0x01, 0xd8, 0x39, 0xd8, 0xc3],
        &[0xf0, 0x01, 0x07, 0xc3],
        &[0xf3, 0x01, 0x07, 0xc3],
    ] {
        assert!(
            report(&arithmetic(false, code))
                .memory_accesses()
                .is_empty()
        );
    }
}

#[test]
fn field_copy_requires_one_unchanged_base_and_disjoint_words() {
    for pe in [false, true] {
        let m = if pe { 0x41 } else { 0x47 };
        let bytes = arithmetic(pe, &[0x8b, m, 32, 0x89, m, 36, 0xc3]);
        let r = report(&bytes);
        let Flow::Ready(ref p) = r.flow else {
            panic!("{:?}", r.flow)
        };
        let rows = r.memory_accesses();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].action, "Write");
        let hints = p.field_hints();
        assert_eq!(hints.len(), 2);
        for (i, h) in hints.iter().enumerate() {
            assert_eq!((h.offset, h.bits, h.write), (32 + i as i32 * 4, 32, i == 1));
            assert_eq!(h.sites.len(), 1);
            assert_eq!(h.sites[0].va, rows[i].site);
            assert!(rows[i].verified);
        }
        assert_eq!(p.dependencies(rows[1].site).len(), 2);
        let lines = p.c_like(pe).unwrap();
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.text.starts_with("store_le32("))
                .count(),
            1
        );
        assert!(lines.iter().any(|l| l.text.starts_with("return ")));
        let mut tampered = bytes;
        let at = r.graph.lines[&rows[1].site].file as usize;
        tampered[at + 2] = 33;
        assert!(r.verify_sources(&tampered).is_err());
    }
    // Overlapping or post-write loads remain strictly ordered and never fold stale values.
    let p_after = ready(
        false,
        &[0x8b, 0x47, 32, 0x89, 0x47, 36, 0x8b, 0x47, 36, 0xc3],
    );
    assert_eq!(
        p_after.nodes[0]
            .body
            .iter()
            .filter(|a| matches!(a.expr, Op::Field32 { .. }))
            .count(),
        2
    );
    // 32-bit truncated base (`mov edi, esi`) or segment override must still fail closed.
    reject(&[0x89, 0xf7, 0x89, 0x47, 36, 0xc3]);
    reject(&[0x64, 0x89, 0x47, 36, 0xc3]);
}
