use super::*;
use ir::checks;
#[allow(dead_code)]
#[path = "../../tests/support/mod.rs"]
mod support;
use support::preview::{elf_specimen, pe_specimen};

#[test]
fn eval_add_matches_u64_wrapping_reference() {
    let report = Image::parse(&support::stripped_specimen())
        .unwrap()
        .explain(Some(Va(0x2000)))
        .unwrap();
    let trace = &report.traces[&0x2000];
    assert!(trace.valid());
    assert_eq!(report.covered(), 3);
    let eval_add = |a, b| {
        let mut slots = [0; 16];
        slots[7] = a;
        slots[6] = b;
        let result = checks::effects(trace, slots);
        assert_eq!(result, checks::ssa(trace, slots));
        result
    };
    fn reference(a: u32, b: u32) -> Option<u32> {
        Some(((a as u64 + b as u64) & 0xFFFF_FFFF) as u32)
    }

    for a in 0u32..=255 {
        for b in 0u32..=255 {
            assert_eq!(eval_add(a, b), reference(a, b), "a={a}, b={b}");
        }
    }

    let boundaries: [(u32, u32); 9] = [
        (0, 0),
        (0, u32::MAX),
        (u32::MAX, 0),
        (u32::MAX, 1),
        (1, u32::MAX),
        (u32::MAX, u32::MAX),
        (u32::MAX / 2, u32::MAX / 2),
        (u32::MAX / 2, u32::MAX / 2 + 1),
        (1u32 << 31, 1u32 << 31),
    ];
    for (a, b) in boundaries {
        assert_eq!(eval_add(a, b), reference(a, b), "a={a}, b={b}");
    }

    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u32 = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 32) as u32
    };
    for i in 0..256 {
        let (a, b) = (next_u32(), next_u32());
        assert_eq!(eval_add(a, b), reference(a, b), "case {i}: a={a}, b={b}");
    }
}

fn program(code: &[u8]) -> Vec<u8> {
    let mut b = elf_specimen();
    b.truncate(0x1100);
    b.extend_from_slice(code);
    for offset in [96, 104] {
        b[offset..offset + 8].copy_from_slice(&(code.len() as u64).to_le_bytes());
    }
    b
}

#[test]
fn barrier_keeps_prior_definitions_but_stops_all_later_inference() -> Result<()> {
    // Add, opaque operation, add, return. All four remain in the listing.
    let bytes = program(&[1, 0xf0, 0xf8, 1, 0xf0, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    let trace = &report.traces[&report.graph.root];
    assert_eq!((report.covered(), report.graph.lines.len()), (1, 4));
    assert_eq!((trace.steps.len(), trace.skipped), (2, 2));
    assert_eq!(trace.steps[0].definition, Some(0));
    assert!(matches!(trace.steps[1].raw, Op::Opaque(Stop::Unsupported)));
    assert_eq!(trace.steps[1].definition, None);
    assert_eq!(checks::effects(trace, [0; 16]), None);
    assert_eq!(checks::ssa(trace, [0; 16]), None);
    Ok(())
}

#[test]
fn every_expression_and_read_matches_its_original_bytes() -> Result<()> {
    for bytes in [elf_specimen(), pe_specimen()] {
        let report = Image::parse(&bytes)?.explain(None)?;
        assert_eq!(report.covered(), 4);
        assert_eq!(report.graph.lines.len(), 7);
        let mut reads = 0;
        for trace in report.traces.values() {
            assert!(trace.valid());
            for step in &trace.steps {
                let line = &report.graph.lines[&step.source.va];
                assert_eq!(line.file, step.source.file);
                assert_eq!(step.source.slice(&bytes), Some(line.bytes.as_slice()));
                if let Op::ReadLe32 { span, bytes: word } = step.raw {
                    assert_eq!(span.va, report.graph.root + 4104);
                    assert_eq!(span.slice(&bytes), Some(word.as_slice()));
                    assert_eq!(u32::from_le_bytes(word), 40);
                    assert!(step.observation(false).unwrap().contains("unit unknown"));
                    reads += 1;
                }
            }
        }
        assert_eq!(reads, 1);
        let wire = serde_json::to_vec(&report)?;
        let copy: Report = serde_json::from_slice(&wire)?;
        assert_eq!(copy.traces, report.traces);
        copy.verify_sources(&bytes)?;
        let mut wrong = bytes.clone();
        wrong[report.graph.lines[&report.graph.root].file as usize] ^= 1;
        assert!(copy.verify_sources(&wrong).is_err());
        let mut wrong = bytes.clone();
        let field = report.graph.root + 4104;
        wrong[report.graph.data[&field].file as usize] ^= 1;
        assert!(copy.verify_sources(&wrong).is_err());
    }
    assert_eq!(
        Span {
            va: 0,
            file: u64::MAX,
            len: 1
        }
        .slice(&[1]),
        None
    );
    assert_eq!(
        Span {
            va: 0,
            file: 0,
            len: 0
        }
        .slice(&[1]),
        None
    );
    Ok(())
}

#[test]
fn display_override_leaves_effects_unchanged() -> Result<()> {
    let mut b = elf_specimen();
    b[0x108..0x10c].fill(0xff);
    let report = Image::parse(&b)?.explain(None)?;
    let step = &report.traces[&(report.graph.root + 16)].steps[1];
    let before = step.observation(false).unwrap();
    assert!(before.contains("4294967295"));
    assert!(step.observation(true).unwrap().contains("i32 -1"));
    assert_eq!(before, step.observation(false).unwrap());
    Ok(())
}

#[test]
fn invalid_value_uses_and_redefinitions_are_rejected() -> Result<()> {
    let mut report = Image::parse(&support::stripped_specimen())?.explain(Some(Va(0x2000)))?;
    let t = report.traces.get_mut(&0x2000).unwrap();
    let original = t.steps[1].ssa;
    t.steps[1].ssa = Op::Add32(Value::Definition(2), Value::Input(Slot(6)));
    assert!(!t.valid());
    t.steps[1].ssa = original;
    assert!(t.valid());
    t.steps[1].definition = Some(0);
    assert!(!t.valid());
    Ok(())
}

#[test]
fn subtraction_wraps_and_xor_reads_the_previous_version() -> Result<()> {
    let b = program(&[0x89, 0xf8, 0x29, 0xf0, 0x31, 0xf0, 0xc3]);
    let report = Image::parse(&b)?.explain(None)?;
    let t = &report.traces[&report.graph.root];
    let mut slots = [0; 16];
    slots[6] = 1;
    assert_eq!(checks::effects(t, slots), Some(u32::MAX - 1));
    assert_eq!(checks::ssa(t, slots), Some(u32::MAX - 1));
    assert_eq!(
        t.steps[2].ssa,
        Op::Xor32(Value::Definition(1), Value::Input(Slot(6)))
    );
    Ok(())
}

#[test]
fn a_read_must_have_four_unique_file_bytes() -> Result<()> {
    let mut b = elf_specimen();
    b[152..160].copy_from_slice(&10u64.to_le_bytes());
    let report = Image::parse(&b)?.explain(None)?;
    let trace = &report.traces[&(report.graph.root + 16)];
    assert_eq!(trace.steps[1].raw, Op::Opaque(Stop::MissingBytes));
    assert_eq!(trace.skipped, 1);
    Ok(())
}
#[test]
fn immediate_and_reverse_operand_forms_keep_the_destination_order() -> Result<()> {
    // Seed EAX with 9, subtract ESI, add EDI and XOR ESI.
    let bytes = program(&[0xb8, 9, 0, 0, 0, 0x2b, 0xc6, 0x03, 0xc7, 0x33, 0xc6, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    let t = &report.traces[&report.graph.root];
    assert_eq!(report.covered(), 5);
    for (a, b) in [(2, 3), (0, 10), (u32::MAX, u32::MAX)] {
        let mut slots = [0; 16];
        slots[7] = a;
        slots[6] = b;
        let expected = Some(9u32.wrapping_sub(b).wrapping_add(a) ^ b);
        assert_eq!(checks::effects(t, slots), expected);
        assert_eq!(checks::ssa(t, slots), expected);
    }
    Ok(())
}

#[test]
fn decorated_return_is_conservatively_unknown() -> Result<()> {
    let bytes = program(&[0xf3, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    assert_eq!(report.covered(), 0);
    assert_eq!(
        report.traces[&report.graph.root].steps[0].raw,
        Op::Opaque(Stop::Prefix)
    );
    Ok(())
}

#[test]
fn overlapping_starts_are_opaque_in_both_blocks() -> Result<()> {
    // The alternate path points into the immediate of a constant.
    let bytes = program(&[0x75, 1, 0xb8, 0xc3, 0, 0, 0, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    for offset in [2, 3] {
        let trace = &report.traces[&(report.graph.root + offset)];
        assert_eq!(trace.steps[0].raw, Op::Opaque(Stop::AmbiguousCode));
    }
    Ok(())
}
