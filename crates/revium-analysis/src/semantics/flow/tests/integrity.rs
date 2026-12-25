use super::*;
use crate::semantics::{Report, support::preview::invariant};

fn verified_report(bytes: &[u8]) -> Result<Report> {
    let report = Image::parse(bytes)?.explain(None)?;
    report.verify_sources(bytes)?;
    Ok(report)
}

fn ready_program(bytes: &[u8]) -> Result<Program> {
    let Flow::Ready(program) = verified_report(bytes)?.flow else {
        panic!("expected ready program");
    };
    Ok(program)
}

#[test]
fn tampered_ssa_def_ordering_and_dominance_fail_validation() -> Result<()> {
    // mov eax, edi; add eax, esi; ret
    let linear = arithmetic(false, &[0x89, 0xf8, 0x01, 0xf0, 0xc3]);

    // Swapping dependent definitions makes the consumer precede its producer.
    let mut p = ready_program(&linear)?;
    assert_eq!(p.nodes[0].body.len(), 2);
    p.nodes[0].body.swap(0, 1);
    assert!(p.validate().is_err());

    // Forward reference to a later definition in the same block.
    let mut p = ready_program(&linear)?;
    let later = p.nodes[0].body[1].output.id;
    p.nodes[0].body[0].expr = Op::Copy32(Use::Def(later));
    assert!(p.validate().is_err());

    // Duplicate SSA definition ID within a block.
    let mut p = ready_program(&linear)?;
    p.nodes[0].body[1].output.id = p.nodes[0].body[0].output.id;
    assert!(p.validate().is_err());

    // Topological block order tampered: join placed before its predecessor arm.
    let branch = diamond(false);
    let mut p = ready_program(&branch)?;
    assert_eq!(p.nodes.len(), 4);
    p.nodes.swap(1, 3);
    assert!(p.validate().is_err());

    // Non-dominating sibling definition used directly in the other arm's body.
    let mut p = ready_program(&branch)?;
    let yes_def = p.nodes[1].body[0].output.id;
    p.nodes[2].body[0].expr = Op::Sub32(Use::Def(yes_def), Use::Input(Slot(6)));
    assert!(p.validate().is_err());

    Ok(())
}

#[test]
fn live_slot_misuse_across_registers_flags_and_stack_fails() -> Result<()> {
    let linear = arithmetic(false, &[0x89, 0xf8, 0x01, 0xf0, 0xc3]);

    // Non-GPR slots (ZF and stack slots) cannot appear as Use::Input operands.
    for bad in [ZF, Slot(17)] {
        let mut p = ready_program(&linear)?;
        p.nodes[0].body[0].expr = Op::Copy32(Use::Input(bad));
        assert!(p.validate().is_err());
    }

    // Word arithmetic cannot write into ZF or a stack slot.
    for bad in [ZF, Slot(141)] {
        let mut p = ready_program(&linear)?;
        p.nodes[0].body[0].output.slot = bad;
        assert!(p.validate().is_err());
    }

    // Exit::Return cannot observe a non-eax live register.
    let mut p = ready_program(&linear)?;
    p.nodes[0].exit = Exit::Return(Some(Use::Input(Slot(7))));
    assert!(p.validate().is_err());

    // Live stack-slot definitions cannot be consumed by non-Reload ops,
    // Reload cannot read a GPR def, and Store32 must target its offset's slot.
    let stack = local_word(false);
    let mut p = ready_program(&stack)?;
    let stored = p.nodes[0].body[0].output.id;
    p.nodes[0].body[1].expr = Op::Copy32(Use::Def(stored));
    assert!(p.validate().is_err());

    let mut p = ready_program(&stack)?;
    let reg_def = p.nodes[0].body[1].output.id;
    let Op::Reload { source, .. } = &mut p.nodes[0].body[2].expr else {
        panic!("expected reload");
    };
    *source = Use::Def(reg_def);
    assert!(p.validate().is_err());

    let mut p = ready_program(&stack)?;
    p.nodes[0].body[0].output.slot = Slot(0);
    assert!(p.validate().is_err());

    // Field32 cannot use rsp/rbp as its symbolic base slot.
    // mov eax, [rdi]; ret
    let field = arithmetic(false, &[0x8b, 0x07, 0xc3]);
    for bad in [Slot(4), Slot(5)] {
        let mut p = ready_program(&field)?;
        p.nodes[0].body[0].expr = Op::Field32 {
            base: Use::Input(bad),
            offset: 0,
        };
        assert!(p.validate().is_err());
    }

    Ok(())
}

#[test]
fn stale_values_in_body_operands_and_return_fail_validation() -> Result<()> {
    // mov eax, edi; add eax, esi; xor eax, esi; ret
    let chain = arithmetic(false, &[0x89, 0xf8, 0x01, 0xf0, 0x31, 0xf0, 0xc3]);

    // Body operand referencing an overwritten earlier definition of eax.
    let mut p = ready_program(&chain)?;
    let v0 = p.nodes[0].body[0].output.id;
    p.nodes[0].body[2].expr = Op::Xor32(Use::Def(v0), Use::Input(Slot(6)));
    assert!(p.validate().is_err());

    // Body operand referencing the entry input of eax after eax was overwritten.
    let mut p = ready_program(&chain)?;
    p.nodes[0].body[1].expr = Op::Add32(Use::Input(Slot(0)), Use::Input(Slot(6)));
    assert!(p.validate().is_err());

    // Exit::Return observing a superseded definition of eax.
    let mut p = ready_program(&chain)?;
    let v1 = p.nodes[0].body[1].output.id;
    p.nodes[0].exit = Exit::Return(Some(Use::Def(v1)));
    assert!(p.validate().is_err());

    // Join body bypassing the live phi and reading the stale dominating entry eax.
    let mut p = ready_program(&diamond(false))?;
    let entry_eax = p.nodes[0].body[0].output.id;
    p.nodes[3].body[0].expr = Op::Xor32(Use::Def(entry_eax), Use::Input(Slot(6)));
    assert!(p.validate().is_err());

    Ok(())
}

#[test]
fn invalid_flags_clobbered_guards_and_bool_misuse_fail_validation() -> Result<()> {
    let branch = diamond(false);

    // cmp edi,esi / mov eax,edi / je +1 / ret / ret. Replace only the
    // intervening move. Both mutations leave valid source order and IDs.
    let guarded = arithmetic(false, &[0x39, 0xf7, 0x89, 0xf8, 0x74, 1, 0xc3, 0xc3]);
    let mut p = ready_program(&guarded)?;
    p.nodes[0].body[1].expr = Op::AddImmediate(Use::Input(Slot(7)), 1);
    assert_eq!(p.validate().unwrap_err().to_string(), "invalid condition");

    let mut p = ready_program(&guarded)?;
    let second = &mut p.nodes[0].body[1];
    second.output.ty = Type::Bool;
    second.output.slot = ZF;
    second.expr = Op::Equal32(Use::Input(Slot(7)), Use::Input(Slot(6)));
    assert_eq!(p.validate().unwrap_err().to_string(), "invalid condition");

    // Exit::If cannot branch on a Word32 definition.
    let mut p = ready_program(&branch)?;
    let word = p.nodes[0].body[0].output.id;
    let Exit::If { condition, .. } = &mut p.nodes[0].exit else {
        panic!("expected conditional exit");
    };
    *condition = Use::Def(word);
    assert!(p.validate().is_err());

    let mut p = ready_program(&guarded)?;
    let zf = p.nodes[0].body[0].output.id;
    p.nodes[0].body[1].expr = Op::Copy32(Use::Def(zf));
    assert_eq!(
        p.validate().unwrap_err().to_string(),
        "stale or non-word operand"
    );

    // A flag-producing op cannot write into a GPR slot instead of ZF.
    let mut p = ready_program(&branch)?;
    p.nodes[0].body[1].output.slot = Slot(2);
    assert!(p.validate().is_err());

    // A dominating ZF from a predecessor block cannot guard a later block's exit.
    let mut p = ready_program(&branch)?;
    let zf = p.nodes[0].body[1].output.id;
    let no = p.nodes[2].start;
    let join = p.nodes[3].start;
    p.nodes[1].exit = Exit::If {
        condition: Use::Def(zf),
        yes: join,
        no,
    };
    assert!(p.validate().is_err());

    // Op::IsZero must directly follow an Op::SubImmediate and test its result.
    // mov eax, edi; sub esi, 1; je +2; add eax, esi; ret
    let guard = arithmetic(
        false,
        &[0x89, 0xf8, 0x83, 0xee, 1, 0x74, 2, 0x01, 0xf0, 0xc3],
    );
    let mut p = ready_program(&guard)?;
    assert!(matches!(p.nodes[0].body[2].expr, Op::IsZero(_)));
    p.nodes[0].body[1].expr = Op::AddImmediate(Use::Input(Slot(6)), 1);
    assert!(p.validate().is_err());

    let mut p = ready_program(&guard)?;
    let other = p.nodes[0].body[0].output.id;
    p.nodes[0].body[2].expr = Op::IsZero(Use::Def(other));
    assert!(p.validate().is_err());

    Ok(())
}

#[test]
fn stack_clobber_and_loop_slot_mutations_fail_validation() -> Result<()> {
    // Preserve the original definition ID and source position when
    // replacing a load with a write into the loop-invariant stack slot.
    let mut p = ready_program(&invariant(false))?;
    let load = p
        .nodes
        .iter_mut()
        .flat_map(|n| &mut n.body)
        .find(|a| matches!(a.expr, Op::Reload { .. }))
        .unwrap();
    load.output.slot = Slot(137);
    load.expr = Op::Store32 {
        offset: -8,
        source: Use::Input(Slot(7)),
    };
    assert!(
        p.validate().is_err(),
        "forged un-phied stack mutation inside loop must fail validation"
    );

    // Join phis cannot merge ZF or define the same slot twice.
    let branch = diamond(false);
    let mut p = ready_program(&branch)?;
    p.nodes[3].phis[0].output.slot = ZF;
    assert_eq!(
        p.validate().unwrap_err().to_string(),
        "invalid phi predecessors"
    );
    let mut p = ready_program(&branch)?;
    let first = &p.nodes[3].phis[0];
    let dup = Phi {
        output: Binding {
            id: first.output.id + 1,
            ..first.output
        },
        incoming: first.incoming.clone(),
    };
    p.nodes[3].phis.push(dup);
    assert_eq!(
        p.validate().unwrap_err().to_string(),
        "invalid phi predecessors"
    );

    Ok(())
}

#[test]
fn tampered_source_provenance_is_rejected_by_verify_sources() -> Result<()> {
    let bytes = diamond(false);
    let root = verified_report(&bytes)?.graph.root;

    // Tampering with Assign.source or Node.end inside Flow::Ready(Program)
    // is invisible to Program::validate alone, but rejected by verify_sources.
    for mutate in [
        (|p: &mut Program| p.nodes[0].body[0].source.va += 1) as fn(&mut Program),
        |p| p.nodes[0].body[0].source.file += 1,
        |p| p.nodes[0].body[0].source.len = 1,
        |p| p.nodes[0].end.file += 1,
    ] {
        let mut r = verified_report(&bytes)?;
        let Flow::Ready(p) = &mut r.flow else {
            panic!("expected ready program");
        };
        mutate(p);
        p.validate()?;
        assert!(r.verify_sources(&bytes).is_err());
    }

    // Tampering with Step.source mappings in traces fails instruction evidence.
    for mutate in [
        (|s: &mut Span| s.va += 1) as fn(&mut Span),
        |s| s.file += 1,
        |s| s.len = 1,
    ] {
        let mut r = verified_report(&bytes)?;
        mutate(&mut r.traces.get_mut(&root).unwrap().steps[0].source);
        assert!(r.verify_sources(&bytes).is_err());
    }

    // Tampering with Structure.lines (va, file offset, bytes), block partition,
    // skipped count, or root entry fails source verification.
    let mut r = verified_report(&bytes)?;
    r.graph.lines.get_mut(&root).unwrap().va += 1;
    assert!(r.verify_sources(&bytes).is_err());

    let mut r = verified_report(&bytes)?;
    r.graph.lines.get_mut(&root).unwrap().file += 1;
    assert!(r.verify_sources(&bytes).is_err());

    let mut r = verified_report(&bytes)?;
    r.graph.lines.get_mut(&root).unwrap().bytes[0] ^= 1;
    assert!(r.verify_sources(&bytes).is_err());

    let mut r = verified_report(&bytes)?;
    r.graph.blocks[0].last = root;
    assert!(r.verify_sources(&bytes).is_err());

    let mut r = verified_report(&bytes)?;
    r.traces.get_mut(&root).unwrap().skipped = 1;
    assert!(r.verify_sources(&bytes).is_err());

    let mut r = verified_report(&bytes)?;
    r.graph.root += 1;
    assert!(r.verify_sources(&bytes).is_err());

    // Even if a listing entry's file offset is relocated to another identical
    // instruction byte (a second `ret`), step-to-line provenance catches it.
    // cmp edi, esi; je +1; ret; ret
    let two_rets = arithmetic(false, &[0x39, 0xf7, 0x74, 1, 0xc3, 0xc3]);
    let mut r = verified_report(&two_rets)?;
    let first_ret = r.graph.root + 4;
    let second_ret_file = r.graph.lines[&(r.graph.root + 5)].file;
    assert_eq!(r.graph.lines[&first_ret].bytes, [0xc3]);
    r.graph.lines.get_mut(&first_ret).unwrap().file = second_ret_file;
    assert!(r.verify_sources(&two_rets).is_err());

    Ok(())
}
