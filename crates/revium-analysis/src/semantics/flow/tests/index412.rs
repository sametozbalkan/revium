use super::super::super::support::preview;
use super::*;
use crate::semantics::Report;

fn analyze(bytes: &[u8]) -> Result<Report> {
    let report = Image::parse(bytes)?.explain(None)?;
    report.verify_sources(bytes)?;
    Ok(report)
}

fn table_offset(pe: bool) -> usize {
    if pe { 0x400 } else { 0x100 }
}

fn code(pe: bool) -> Vec<u8> {
    let (mask, index) = if pe { (0xe1, 0x8a) } else { (0xe7, 0xba) };
    vec![
        0x83, mask, 15, // and ecx/edi, 15
        0x48, 0x8d, 0x15, 0xf6, 0x0f, 0, 0, // lea rdx, [rip + 0xff6]
        0x8b, 0x04, index, // mov eax, [rdx + rcx/rdi * 4]
        0x03, 0x04, index, // add eax, [rdx + rcx/rdi * 4]
        0xc3,
    ]
}

fn with_code(pe: bool, code: &[u8]) -> Vec<u8> {
    let mut bytes = preview::palette(pe);
    let start = if pe { 0x200 } else { 0x1100 };
    bytes[start..start + code.len()].copy_from_slice(code);
    bytes
}

#[test]
fn both_abis_read_all_sixteen_little_endian_words() -> Result<()> {
    for pe in [false, true] {
        let bytes = preview::palette(pe);
        let report = analyze(&bytes)?;
        let Flow::Ready(program) = &report.flow else {
            panic!("{:?}", report.flow);
        };
        let reads: Vec<_> = program.nodes[0]
            .body
            .iter()
            .filter_map(|a| match a.expr {
                Op::TableWord {
                    span, words, add, ..
                } => Some((span, words, add, a.output.id)),
                _ => None,
            })
            .collect();
        assert_eq!(reads.len(), 2);
        let (span, words, add, first) = reads[0];
        assert_eq!(span.file as usize, table_offset(pe));
        assert_eq!(span, reads[1].0);
        assert_eq!(words, reads[1].1);
        assert_eq!(add, None);
        assert_eq!(reads[1].2, Some(Use::Def(first)));
        for index in 0..16u32 {
            let expected = 0x10001 * index + 3;
            let offset = index as usize * 4;
            assert_eq!(words[index as usize], expected);
            assert_eq!(
                span.slice(&bytes).unwrap()[offset..offset + 4],
                expected.to_le_bytes()
            );
            for high in [0, 0x8000_0000, 0xffff_fff0] {
                let input = high | index;
                assert_eq!(global(program, input, 0), Some(expected * 2));
                assert_eq!(local(&report, input, 0, false), Some(expected * 2));
                assert_eq!(local(&report, input, 0, true), Some(expected * 2));
            }
        }
        let mut overflow = bytes.clone();
        let at = table_offset(pe) + 60;
        overflow[at..at + 4].copy_from_slice(&0x8765_4321u32.to_le_bytes());
        let Flow::Ready(program) = analyze(&overflow)?.flow else {
            panic!("modified immutable word failed to lift");
        };
        assert_eq!(global(&program, 15, 0), Some(0x0eca_8642));
        assert!(report.verify_sources(&overflow).is_err());
    }
    Ok(())
}

#[test]
fn two_reads_use_their_own_masked_index_definitions() -> Result<()> {
    for pe in [false, true] {
        let mut code = code(pe);
        let update = if pe { 0xf1 } else { 0xf7 };
        let mask = code[1];
        code.splice(13..13, [0x83, update, 11, 0x83, mask, 15]); // xor and mask the index again
        let Flow::Ready(program) = analyze(&with_code(pe, &code))?.flow else {
            panic!("second masked index failed to lift");
        };
        for i in 0..16 {
            let first = 0x10001 * i + 3;
            let second = 0x10001 * (i ^ 11) + 3;
            assert_eq!(global(&program, i, 0), Some(first.wrapping_add(second)));
        }
    }
    Ok(())
}

#[test]
fn index_encoding_and_last_register_definitions_are_required() -> Result<()> {
    for pe in [false, true] {
        let original = code(pe);
        let sib = original[12];
        let wrong_scale = [sib ^ 0xc0];
        let scaled_index = (sib & 7) << 3;
        let unscaled_base = (sib >> 3) & 7;
        let swapped_base_and_index = [0x80 | scaled_index | unscaled_base];
        let displacement = [0x44, sib, 4];
        let narrow = if pe {
            &[0x80, 0xc9, 16][..]
        } else {
            &[0x40, 0x80, 0xcf, 16][..]
        };
        let cases: Vec<(&str, std::ops::Range<usize>, &[u8])> = vec![
            ("out-of-bounds mask", 2..3, &[31]),
            ("sign-extended mask", 2..3, &[255]),
            ("narrow write to index", 10..10, narrow),
            ("narrow write to base", 10..10, &[0x80, 0xca, 1]),
            ("16-bit memory read", 10..10, &[0x66]),
            ("64-bit memory read", 10..10, &[0x48]),
            ("32-bit address", 10..10, &[0x67]),
            ("segment override", 10..10, &[0x64]),
            ("scale two", 12..13, &wrong_scale),
            ("swapped base and index", 12..13, &swapped_base_and_index),
            ("nonzero displacement", 11..13, &displacement),
            ("wrong accumulator", 14..15, &[0x14]),
            ("replaced accumulator", 13..13, &[0x31, 0xc0]),
        ];
        for (case, range, change) in cases {
            let mut variant = original.clone();
            variant.splice(range, change.iter().copied());
            let report = analyze(&with_code(pe, &variant))?;
            assert!(matches!(report.flow, Flow::Partial(_)), "{case}, PE {pe}");
            assert!(report.graph.lines.len() >= 3, "{case}, PE {pe}");
        }
    }
    Ok(())
}

#[test]
fn file_backing_rejects_writes_execution_overlap_alias_and_relocation() -> Result<()> {
    for pe in [false, true] {
        let bytes = preview::palette(pe);
        let mut writable = bytes.clone();
        let mut executable = bytes.clone();
        let mut truncated = bytes.clone();
        let mut relocated = bytes.clone();
        if pe {
            writable[0x1d7] |= 0x80;
            executable[0x1d7] |= 0x20;
            truncated[0x1c0..0x1c4].copy_from_slice(&63u32.to_le_bytes());
            relocated[0x130..0x134].copy_from_slice(&0x2000u32.to_le_bytes());
        } else {
            writable[124] |= 2;
            executable[124] |= 1;
            truncated[152..160].copy_from_slice(&63u64.to_le_bytes());
            relocated[56..58].copy_from_slice(&3u16.to_le_bytes());
            relocated[176..232].fill(0);
            relocated[176..180].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
            let offset = relocated.len() as u64;
            relocated[184..192].copy_from_slice(&offset.to_le_bytes());
            relocated[208..216].copy_from_slice(&32u64.to_le_bytes());
            relocated.extend_from_slice(&7u64.to_le_bytes()); // DT_RELA
            relocated.extend_from_slice(&[0; 24]);
        }
        for (case, rejected) in [
            ("writable", writable),
            ("executable", executable),
            ("zero-filled tail", truncated),
            ("relocated", relocated),
            (
                "virtual overlap at final word",
                overlapping_mapping(&bytes, pe, false),
            ),
            (
                "file alias at final word",
                overlapping_mapping(&bytes, pe, true),
            ),
        ] {
            let report = analyze(&rejected)?;
            assert!(matches!(report.flow, Flow::Partial(_)), "{case}, PE {pe}");
            assert!(
                report
                    .traces
                    .values()
                    .flat_map(|t| &t.steps)
                    .all(|s| { !matches!(s.raw, Op::TableWord { .. }) }),
                "{case}, PE {pe}"
            );
        }
    }
    Ok(())
}

fn overlapping_mapping(bytes: &[u8], pe: bool, file_alias: bool) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    if pe {
        bytes[0x86..0x88].copy_from_slice(&3u16.to_le_bytes());
        let start = 0x1d8;
        bytes[start..0x200].fill(0);
        let (va, file) = if file_alias {
            (0x2800u32, 0x43cu32)
        } else {
            (0x203c, 0x500)
        };
        for (offset, value) in [(8, 4), (12, va), (16, 4), (20, file), (36, 0xc000_0040)] {
            bytes[start + offset..start + offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    } else {
        bytes[56..58].copy_from_slice(&3u16.to_le_bytes());
        bytes[176..232].fill(0);
        let (va, file) = if file_alias {
            (0x40413cu64, 0x13cu64)
        } else {
            (0x40013c, 0x200)
        };
        bytes[176..180].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[180..184].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
        for (offset, value) in [(184, file), (192, va), (200, va), (208, 4), (216, 4)] {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    bytes
}

#[test]
fn independent_validation_binds_add_to_its_destination_and_verifies_words() -> Result<()> {
    let mut code = code(false);
    code.splice(13..13, [0x8b, 0x34, 0xba]); // mov esi, [rdx + rdi * 4]
    let bytes = with_code(false, &code);
    let mut report = analyze(&bytes)?;
    let Flow::Ready(program) = &mut report.flow else {
        panic!("{:?}", report.flow);
    };
    let body = &mut program.nodes[0].body;
    let wrong = body
        .iter()
        .find(|a| a.output.slot == Slot(6))
        .unwrap()
        .output
        .id;
    let Op::TableWord { add, .. } = &mut body.last_mut().unwrap().expr else {
        panic!("missing table sum");
    };
    *add = Some(Use::Def(wrong));
    assert!(program.validate().is_err());

    let step = report
        .traces
        .values_mut()
        .flat_map(|t| &mut t.steps)
        .find(|s| matches!(s.raw, Op::TableWord { .. }))
        .unwrap();
    let (Op::TableWord { words: raw, .. }, Op::TableWord { words: ssa, .. }) =
        (&mut step.raw, &mut step.ssa)
    else {
        panic!("missing table read")
    };
    raw[15] ^= 1;
    ssa[15] ^= 1;
    report.flow = Flow::derive(&report.graph, &report.traces);
    assert!(matches!(report.flow, Flow::Ready(_)));
    assert!(report.verify_sources(&bytes).is_err());
    Ok(())
}

#[test]
fn memory_add_kills_a_stale_zero_flag() -> Result<()> {
    let mut code = code(false);
    code.splice(13..13, [0x39, 0xc0]); // cmp eax, eax
    code.splice(18.., [0x74, 1, 0xc3, 0xc3]); // je +1; ret; ret
    let report = analyze(&with_code(false, &code))?;
    assert!(matches!(report.flow, Flow::Partial(_)));
    let steps = &report.traces[&report.graph.root].steps;
    assert!(
        steps
            .iter()
            .any(|s| matches!(s.raw, Op::TableWord { add: Some(_), .. }))
    );
    assert!(matches!(
        steps.last().unwrap().raw,
        Op::Opaque(crate::semantics::Stop::UnknownFlags)
    ));
    Ok(())
}
