use super::*;
use crate::semantics::{Report, Value, address_parts, support::preview};

const EDGES: [u64; 13] = [
    0,
    1,
    2,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    0x1_0000_0001,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0x8000_0000_0000_0001,
    u64::MAX - 1,
    u64::MAX,
];

type Fields = Map<(u64, u32), u64>;

fn report(bytes: &[u8]) -> Result<Report> {
    let report = Image::parse(bytes)?.explain(None)?;
    report.verify_sources(bytes)?;
    Ok(report)
}

fn ready(report: &Report) -> &Program {
    let Flow::Ready(program) = &report.flow else {
        panic!("expected closed flow, got {:?}", report.flow);
    };
    program
}

fn arg_slots(pe: bool) -> (Slot, Slot) {
    if pe {
        (Slot(1), Slot(2))
    } else {
        (Slot(7), Slot(6))
    }
}

// Evaluate only the SSA operations exercised here. The fields are values supplied
// by the test at opaque (base, offset) pairs. No specimen instructions run.
fn run(program: &Program, pe: bool, a: u64, b: u64, fields: &mut Fields) -> u64 {
    let mut definitions = [None; 32];
    let (first, second) = arg_slots(pe);
    let value = |operand, defs: &[Option<u64>; 32]| match operand {
        Use::Input(slot) if slot == first => a,
        Use::Input(slot) if slot == second => b,
        Use::Def(id) => defs[id].expect("SSA definition must precede use"),
        _ => panic!("unexpected test operand {operand:?}"),
    };

    let mut pc = program.nodes[0].start;
    for _ in 0..8 {
        let node = program.nodes.iter().find(|node| node.start == pc).unwrap();
        assert!(node.phis.is_empty());
        for assignment in &node.body {
            let op = assignment.expr.map(|use_| value(use_, &definitions));
            definitions[assignment.output.id] = Some(match op {
                Op::Move64(x) | Op::CopyWide(x) | Op::Constant64(x) => x,
                Op::Copy32(x) => u64::from(x as u32),
                Op::Add64(x, y) | Op::AddImm64(x, y) => x.wrapping_add(y),
                Op::Sub64(x, y) | Op::SubImm64(x, y) => x.wrapping_sub(y),
                Op::Test64(x, y) => u64::from(x & y == 0),
                Op::Equal64(x, y) => u64::from(x == y),
                Op::SignedLt64(x, y) => u64::from((x as i64) < (y as i64)),
                Op::SignedLe64(x, y) => u64::from((x as i64) <= (y as i64)),
                Op::UnsignedLt64(x, y) => u64::from(x < y),
                Op::UnsignedLe64(x, y) => u64::from(x <= y),
                Op::Select64(c, yes, no) => {
                    if c != 0 {
                        yes
                    } else {
                        no
                    }
                }
                Op::Field64 { base, offset } => fields[&(base, offset)],
                Op::WriteField64 {
                    base,
                    offset,
                    source,
                } => {
                    fields.insert((base, offset), source);
                    source
                }
                Op::InsertLane64 {
                    dst,
                    src,
                    dst_shift,
                    src_shift,
                    bits,
                } => {
                    let lane_mask = (1u64 << bits) - 1;
                    let dst_mask = lane_mask << dst_shift;
                    (dst & !dst_mask) | (((src >> src_shift) & lane_mask) << dst_shift)
                }
                _ => panic!("unexpected SSA operation {op:?}"),
            });
        }
        pc = match &node.exit {
            Exit::Next(target) => *target,
            Exit::If { condition, yes, no } => {
                if value(*condition, &definitions) != 0 {
                    *yes
                } else {
                    *no
                }
            }
            Exit::Switch { .. } => panic!("unexpected switch exit"),
            Exit::Return(Some(result)) => return value(*result, &definitions),
            Exit::Return(None) => panic!("return has no value"),
            Exit::NoReturn | Exit::Trap => panic!("unexpected non-returning exit"),
        };
    }
    panic!("test SSA did not return within eight blocks");
}

#[test]
fn tally_wraps_and_selects_with_the_consumer_order() -> Result<()> {
    type Compare = fn(u64, u64) -> bool;
    let cases: [(u8, Compare); 6] = [
        (0x4c, |x, y| (x as i64) < (y as i64)),  // cmovl
        (0x4e, |x, y| (x as i64) <= (y as i64)), // cmovle
        (0x42, |x, y| x < y),                    // cmovb
        (0x46, |x, y| x <= y),                   // cmovbe
        (0x44, |x, y| x == y),                   // cmove
        (0x45, |x, y| x != y),                   // cmovne
    ];
    for pe in [false, true] {
        for (condition, compare) in cases {
            let mut fixture = preview::tally(pe);
            let file = if pe { 0x200 } else { 0x100 };
            fixture[file + 15] = condition;
            let report = report(&fixture)?;
            let program = ready(&report);
            for structured in [false, true] {
                let origins = program
                    .rows(structured)
                    .into_iter()
                    .flat_map(|row| row.origins.into_iter().map(|span| span.va))
                    .collect::<Set<_>>();
                assert_eq!(origins, report.graph.lines.keys().copied().collect());
            }
            for a in EDGES {
                for b in EDGES {
                    let tally = ((1_u128 << 64) + u128::from(a) + u128::from(b) - 1) as u64;
                    let expected = if compare(tally, a) { b } else { tally };
                    assert_eq!(
                        run(program, pe, a, b, &mut Fields::new()),
                        expected,
                        "PE {pe}, condition {condition:#x}, a={a:#x}, b={b:#x}"
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn wide_test_and_low_word_write_distinguish_the_high_half() -> Result<()> {
    for pe in [false, true] {
        let (first, second, pair) = if pe {
            (0xc8, 0xd0, 0xd1)
        } else {
            (0xf8, 0xf0, 0xf7)
        };
        let test = report(&arithmetic(
            pe,
            &[
                0x48, 0x89, first, // mov rax, arg1
                0x48, 0x85, pair, // test arg1, arg2
                0x75, 1, // jne select_second
                0xc3, 0x48, 0x89, second, // select_second: mov rax, arg2
                0xc3,
            ],
        ))?;
        let mixed = report(&arithmetic(
            pe,
            &[
                0x48, 0x89, first, // mov rax, arg1
                0x89, 0xc0, // mov eax, eax
                0x48, 0x29, second, // sub rax, arg2
                0x48, 0x83, 0xc0, 0xff, // add rax, -1
                0xc3,
            ],
        ))?;
        for a in EDGES {
            for b in EDGES {
                let selected = if a & b == 0 { a } else { b };
                assert_eq!(run(ready(&test), pe, a, b, &mut Fields::new()), selected);
                let low = u128::from(a & u64::from(u32::MAX));
                let expected = ((1_u128 << 64) + low - u128::from(b) - 1) as u64;
                assert_eq!(run(ready(&mixed), pe, a, b, &mut Fields::new()), expected);
            }
        }
    }
    Ok(())
}

#[test]
fn ledger_reads_and_writes_distinct_fields_on_the_same_base() -> Result<()> {
    for pe in [false, true] {
        let fixture = preview::ledger(pe);
        let report = report(&fixture)?;
        let program = ready(&report);
        let root = report.graph.root;
        let accesses = report.memory_accesses();
        assert_eq!(accesses.len(), 2);
        assert_eq!((accesses[0].site, accesses[1].site), (root, root + 7));
        assert!(
            accesses
                .iter()
                .all(|row| row.bits == 64 && row.data.is_none() && row.verified)
        );

        for original in EDGES {
            for increment in EDGES {
                let base = 0x1_1234_5678;
                let mut fields = Fields::from([((base, 8), original), ((base, 16), 0xdead_beef)]);
                let expected = (u128::from(original) + u128::from(increment)) as u64;
                assert_eq!(run(program, pe, base, increment, &mut fields), expected);
                assert_eq!(
                    fields,
                    Fields::from([((base, 8), original), ((base, 16), expected)])
                );
            }
        }
    }
    Ok(())
}

#[test]
fn rejected_wide_accesses_do_not_claim_memory_flow() -> Result<()> {
    for pe in [false, true] {
        let file = if pe { 0x200 } else { 0x100 };
        let (base, index) = if pe { ("rcx", "rdx") } else { ("rdi", "rsi") };
        let base_encoding = if pe { 1 } else { 7 };
        let fixture = preview::stride(pe);
        let mut segment = fixture[file..file + 6].to_vec();
        segment.insert(0, 0x64); // FS overrides the default segment.
        let invalid_extent = [
            0x48,
            0x8b,
            0x80 | base_encoding,
            0xf9,
            0xff,
            0x00,
            0x00,
            0xc3,
        ];
        for (fixture, expected_index, expected_segment, scale, displacement) in [
            (arithmetic(pe, &segment), Some(index), Some("fs"), 8, 0x18),
            (arithmetic(pe, &invalid_extent), None, None, 1, 65529),
        ] {
            let report = report(&fixture)?;
            assert!(matches!(report.flow, Flow::Partial(_)), "{:?}", report.flow);
            let decoded = report.memory_accesses();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0].site, report.graph.root);
            assert_eq!(decoded[0].bits, 64);
            assert_eq!(decoded[0].data, None);
            assert!(!decoded[0].verified);
            let address = address_parts(&report.graph.lines[&decoded[0].site]).unwrap();
            assert_eq!(address.base.as_deref(), Some(base));
            assert_eq!(address.index.as_deref(), expected_index);
            assert_eq!(address.segment.as_deref(), expected_segment);
            assert_eq!(
                (address.scale, address.displacement, address.bits),
                (scale, displacement, 64)
            );
        }

        let fixture = preview::ledger(pe);
        let mut overlap = fixture.clone();
        overlap[file + 10] = 12;
        let mut changed_base = fixture[file..file + 12].to_vec();
        let pair = if pe { 0xd1 } else { 0xf7 };
        changed_base.splice(7..7, [0x48, 0x89, pair]); // mov arg1, arg2
        for fixture in [overlap, arithmetic(pe, &changed_base)] {
            let report = report(&fixture)?;
            let accesses = report.memory_accesses();
            assert_eq!(accesses.len(), 2);
            assert!(accesses.iter().all(|row| row.data.is_none()));
        }
    }
    Ok(())
}

#[test]
fn intervening_arithmetic_invalidates_a_wide_comparison() -> Result<()> {
    for pe in [false, true] {
        let file = if pe { 0x200 } else { 0x100 };
        let fixture = preview::tally(pe);
        for clobber in [&[0x48, 0x83, 0xc0, 1][..], &[0x83, 0xc0, 1]] {
            let mut code = fixture[file..file + 18].to_vec();
            code.splice(13..13, clobber.iter().copied());
            let report = report(&arithmetic(pe, &code))?;
            assert!(matches!(report.flow, Flow::Partial(_)), "{:?}", report.flow);
            let consumer = report.graph.root + 13 + clobber.len() as u64;
            assert!(report.graph.lines.contains_key(&consumer));
            assert!(
                report.traces[&report.graph.root].steps.iter().any(|step| {
                    step.source.va == consumer && matches!(step.raw, Op::Opaque(_))
                })
            );
        }
    }
    Ok(())
}

#[test]
fn wide_consumers_require_complete_high_bits_and_retained_casts() -> Result<()> {
    for pe in [false, true] {
        let (first, second) = if pe { (0xc8, 0xd0) } else { (0xf8, 0xf0) };
        for write in [[0x40, 0x88, second], [0x66, 0x89, second]] {
            let code = [
                &[0x48, 0x89, first][..],
                &write,
                &[0x48, 0x01, second, 0xc3],
            ]
            .concat();
            let r = report(&arithmetic(pe, &code))?;
            let Flow::Ready(p) = r.flow else {
                panic!(
                    "expected Ready with InsertLane64 preservation: {:?}",
                    r.flow
                );
            };
            let mask = if write[0] == 0x66 { 0xffffu64 } else { 0xffu64 };
            for a in [0x1122_3344_5566_7788u64, 0xffff_ffff_0000_0055] {
                for b in [0x0123_4567_89ab_cdefu64, 0xaa] {
                    let merged = (a & !mask) | (b & mask);
                    let expected = merged.wrapping_add(b);
                    assert_eq!(run(&p, pe, a, b, &mut Fields::new()), expected);
                }
            }
        }
        let mixed = report(&arithmetic(
            pe,
            &[0x48, 0x89, first, 0x89, 0xc0, 0x48, 0x01, second, 0xc3],
        ))?;
        let text = ready(&mixed)
            .c_like(pe)?
            .into_iter()
            .map(|r| r.text)
            .collect::<String>();
        assert!(
            text.contains("(uint32_t)") && text.contains("(uint64_t)"),
            "{text}"
        );
        for a in EDGES {
            assert_eq!(
                run(ready(&mixed), pe, a, 1, &mut Fields::new()),
                (a & 0xffff_ffff) + 1
            );
        }
        // Sign-extend imm32, then subtract a negative imm8.
        let constants = report(&arithmetic(
            pe,
            &[
                0x48, 0xc7, 0xc0, 0, 0, 0, 0x80, 0x48, 0x83, 0xe8, 0xff, 0xc3,
            ],
        ))?;
        assert_eq!(
            run(ready(&constants), pe, 0, 0, &mut Fields::new()),
            0xffff_ffff_8000_0001
        );
    }
    Ok(())
}

#[test]
fn wide_effect_replay_rejects_consistent_false_displacement() -> Result<()> {
    let bytes = preview::ledger(false);
    let mut r = report(&bytes)?;
    let load = &mut r.traces.get_mut(&r.graph.root).unwrap().steps[0];
    load.raw = Op::Field64 {
        base: Slot(7),
        offset: 0,
    };
    load.ssa = Op::Field64 {
        base: Value::Input(Slot(7)),
        offset: 0,
    };
    let Flow::Ready(ref mut program) = r.flow else {
        unreachable!()
    };
    program.nodes[0].body[0].expr = Op::Field64 {
        base: Use::Input(Slot(7)),
        offset: 0,
    };
    assert!(r.verify_sources(&bytes).is_err());
    Ok(())
}

#[test]
fn huge_index_and_overlapping_stores_never_supply_a_value() -> Result<()> {
    for pe in [false, true] {
        let file = if pe { 0x200 } else { 0x100 };
        let stride = preview::stride(pe);
        // The largest unsigned 32-bit index never supplies concrete file data.
        let mut code = vec![if pe { 0xba } else { 0xbe }, 255, 255, 255, 255];
        code.extend_from_slice(&stride[file..file + 6]);
        let indexed = report(&arithmetic(pe, &code))?;
        let rows = indexed.memory_accesses();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].site, indexed.graph.root + 5);
        assert!(rows[0].data.is_none());

        let ledger = preview::ledger(pe);
        let mut code = ledger[file..file + 11].to_vec();
        // Overlap the previous store by four bytes, then read it back; must never fold stale data.
        code.extend_from_slice(&ledger[file + 7..file + 10]);
        code.push(20);
        code.extend_from_slice(&ledger[file..file + 3]);
        code.extend_from_slice(&[16, 0xc3]);
        let stores = report(&arithmetic(pe, &code))?;
        if let Flow::Ready(p) = &stores.flow {
            assert_eq!(
                p.nodes[0]
                    .body
                    .iter()
                    .filter(|a| matches!(a.expr, Op::Field64 { .. }))
                    .count(),
                2
            );
        }
        let rows = stores.memory_accesses();
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|r| r.data.is_none()));
    }
    Ok(())
}

#[test]
fn ordered_branches_distinguish_signed_from_unsigned() -> Result<()> {
    for pe in [false, true] {
        let (first, second, pair) = if pe {
            (0xc8, 0xd0, 0xd1)
        } else {
            (0xf8, 0xf0, 0xf7)
        };
        for (branch, signed) in [(0x7d, true), (0x73, false)] {
            // cmp arg1,arg2 followed by jge or jae to the second return.
            let code = [
                0x48, 0x89, first, 0x48, 0x39, pair, branch, 1, 0xc3, 0x48, 0x89, second, 0xc3,
            ];
            let r = report(&arithmetic(pe, &code))?;
            for a in EDGES {
                for b in EDGES {
                    let ge = if signed {
                        (a as i64) >= (b as i64)
                    } else {
                        a >= b
                    };
                    assert_eq!(
                        run(ready(&r), pe, a, b, &mut Fields::new()),
                        if ge { b } else { a }
                    );
                }
            }
        }
    }
    Ok(())
}
