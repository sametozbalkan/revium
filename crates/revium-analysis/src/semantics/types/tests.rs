use super::*;
use crate::Image;
use crate::semantics::support::preview;

fn recover(pe: bool, code: &[u8]) -> TypeReport {
    let bytes = preview::arithmetic(pe, code);
    let report = Image::parse(&bytes)
        .expect("parse fixture")
        .explain(None)
        .expect("explain fixture");
    report.type_recovery(pe)
}

#[test]
fn recovers_mixed_width_struct_across_base_copy_on_both_abis() {
    for (pe, reg) in [(false, "rdi"), (true, "rcx")] {
        let mov = [0x49, 0x89, if pe { 0xc8 } else { 0xf8 }];
        let mut code = mov.to_vec();
        code.extend_from_slice(&[
            0x41, 0x8b, 0x00, // mov eax, [r8]
            0x41, 0x0f, 0xb7, 0x50, 0x04, // movzx edx, word [r8+4]
            0x41, 0x0f, 0xbe, 0x48, 0x06, // movsx ecx, byte [r8+6]
            0x4d, 0x8b, 0x48, 0x08, // mov r9, [r8+8]
            0x01, 0xd0, 0x01, 0xc8, 0xc3,
        ]);
        let types = recover(pe, &code);
        assert_eq!(types.layouts.len(), 1);
        let lay = &types.layouts[0];
        assert_eq!(lay.base_register, reg);
        assert_eq!(lay.abi_param_slot, Some(1));
        assert!(!lay.copy_sites.is_empty());
        assert_eq!(lay.fields.len(), 4);
        assert_eq!(lay.fields[0].offset, 0);
        assert_eq!(lay.fields[0].bits, 32);
        assert_eq!(lay.fields[1].offset, 4);
        assert_eq!(lay.fields[1].proposed_type, "u16");
        assert_eq!(lay.fields[2].offset, 6);
        assert_eq!(lay.fields[2].proposed_type, "i8");
        assert_eq!(lay.fields[3].offset, 8);
        assert_eq!(lay.fields[3].bits, 64);
        assert_eq!(lay.kind_proposals.len(), 1);
        assert_eq!(lay.kind_proposals[0].kind, "struct");
        assert!(lay.conflicts.is_empty());
        assert_eq!(types.signature.parameters.len(), 1);
        assert_eq!(types.signature.parameters[0].slot, 1);
        assert_eq!(types.signature.parameters[0].proposed_type, "ptr64?");
    }
}

#[test]
fn preserves_struct_and_array_ambiguity_without_inventing_bounds() {
    for pe in [false, true] {
        let base = if pe { 1 } else { 7 };
        let code = [0x8b, base, 0x8b, 0x50 | base, 0x04, 0x01, 0xd0, 0xc3];
        let types = recover(pe, &code);
        assert_eq!(types.layouts.len(), 1);
        let lay = &types.layouts[0];
        let kinds: Vec<&str> = lay.kind_proposals.iter().map(|k| k.kind.as_str()).collect();
        assert_eq!(kinds, vec!["struct", "array"]);
        assert!(lay.kind_proposals.iter().all(|k| k.ambiguous));
        assert!(lay.kind_proposals.iter().all(|k| k.element_count.is_none()));
        assert!(lay.conflicts.iter().any(|c| c.kind == "struct_or_array"));
    }
}

#[test]
fn flags_overlapping_field_extents_and_signedness_conflicts() {
    for pe in [false, true] {
        let base = if pe { 1 } else { 7 };
        // Overlapping: [base+0] (32b) and [base+2] (16b)
        let overlap = [0x8b, base, 0x0f, 0xb7, 0x50 | base, 0x02, 0x01, 0xd0, 0xc3];
        let t1 = recover(pe, &overlap);
        assert!(
            t1.layouts[0]
                .conflicts
                .iter()
                .any(|c| c.kind == "overlapping_field")
        );

        // Signed + unsigned reads of the exact same 16-bit field at +4
        let signed_conflict = [
            0x0f,
            0xbf,
            0x40 | base,
            0x04,
            0x0f,
            0xb7,
            0x50 | base,
            0x04,
            0x01,
            0xd0,
            0xc3,
        ];
        let t2 = recover(pe, &signed_conflict);
        assert_eq!(t2.layouts[0].fields.len(), 1);
        assert_eq!(t2.layouts[0].fields[0].signedness_uses.len(), 2);
        assert!(
            t2.layouts[0]
                .conflicts
                .iter()
                .any(|c| c.kind == "signedness_conflict")
        );
    }
}

#[test]
fn excludes_conflicting_base_join_and_preserves_skipped_abi_slots() {
    for pe in [false, true] {
        let (first, second) = if pe { (0xc8, 0xd0) } else { (0xf8, 0xf0) };
        let conflict = [
            0x85, 0xc0, 0x74, 0x05, 0x49, 0x89, first, 0xeb, 0x03, 0x49, 0x89, second, 0x41, 0x8b,
            0x40, 0x18, 0xc3,
        ];
        let t = recover(pe, &conflict);
        assert!(t.layouts.is_empty());
        assert_eq!(t.excluded_sites.len(), 1);
        assert!(
            t.excluded_sites[0]
                .reason
                .contains("Conflicting incoming bases")
        );
    }

    // Skipped slot #1: reads only slots #2 and #3
    let skipped_elf = [0x89, 0xf0, 0x01, 0xd0, 0xc3];
    let te = recover(false, &skipped_elf);
    let slots_e: Vec<usize> = te.signature.parameters.iter().map(|p| p.slot).collect();
    assert_eq!(slots_e, vec![2, 3]);

    let skipped_pe = [0x89, 0xd0, 0x44, 0x01, 0xc0, 0xc3];
    let tp = recover(true, &skipped_pe);
    let slots_p: Vec<usize> = tp.signature.parameters.iter().map(|p| p.slot).collect();
    assert_eq!(slots_p, vec![2, 3]);
}

#[test]
fn pointer_parameter_does_not_inherit_field_value_signedness_conflict() {
    // Closed flow: loads both a signed byte (+1) and unsigned halfword (+2) via arg1.
    // The pointer parameter itself must have NO signedness_conflict.
    for pe in [false, true] {
        let base = if pe { 1 } else { 7 };
        let code = [
            0x0f,
            0xbe,
            0x40 | base,
            1, // movsx eax, byte [arg1+1]
            0x0f,
            0xb7,
            0x50 | base,
            2, // movzx edx, word [arg1+2]
            0x01,
            0xd0,
            0xc3,
        ];
        let types = recover(pe, &code);
        assert_eq!(types.flow_scope, "closed_flow");
        assert_eq!(types.signature.parameters.len(), 1);
        let p = &types.signature.parameters[0];
        assert_eq!(p.proposed_type, "ptr64?");
        assert!(p.use_interpretations.is_empty());
        assert!(p.conflicts.is_empty());
    }
}

#[test]
fn mixed_verified_and_unverified_field_sites_stay_unverified() {
    // Two accesses to the same (offset=0, bits=32) slot: one verified read + one unverified write.
    let bytes = preview::arithmetic(false, &[0x8b, 0x07, 0x89, 0x07, 0xc3]);
    let report = Image::parse(&bytes).unwrap().explain(None).unwrap();
    let mut accesses = report.memory_accesses();
    assert_eq!(accesses.len(), 2);
    accesses[0].verified = true;
    accesses[1].verified = false;
    let base_flow = report.base_flow(&accesses);
    let types = report.type_recovery_from(false, &accesses, &base_flow);
    assert_eq!(types.layouts[0].fields.len(), 1);
    assert_eq!(types.layouts[0].fields[0].action, "ReadWrite");
    assert!(!types.layouts[0].fields[0].verified_flow);
}
