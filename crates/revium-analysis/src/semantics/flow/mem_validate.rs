//! Validation helpers for memory-ordered operations, `AbiCall` provenance,
//! and generalized loop recurrences (`Word32` + `Wide64` + dead-across-latch
//! loop-local temporaries).
use super::*;

pub(super) fn validate_abi_call(
    expr: Op<Use>,
    output: Binding,
    node_start: u64,
    cycles: &[cycle::Cycle],
) -> Result<()> {
    if let Op::AbiCall { arg_count, .. } = expr {
        ensure!(
            output.slot == Slot(0)
                && arg_count <= 6
                && !cycles.iter().any(|c| c.members.contains(&node_start)),
            "invalid ABI call"
        );
    }
    Ok(())
}

/// Validate memory-accessing ops beyond legacy single-write fields.
/// Pointer-chased bases, negative/wide struct offsets (up to 65536), indexed
/// loads/stores, and ordered memory writes are accepted while keeping strict
/// slot/scale/offset bounds.
pub(super) fn validate_memory_op(
    expr: Op<Use>,
    definitions: &Map<usize, (u64, Binding)>,
) -> Result<()> {
    match expr {
        Op::SignedField32To64 { offset, .. }
        | Op::FieldLoadSignedOff { offset, .. }
        | Op::FieldWriteNarrow { offset, .. }
        | Op::FieldWriteImm { offset, .. }
        | Op::FieldRmw { offset, .. }
        | Op::FieldEqualImmNarrow { offset, .. }
        | Op::FieldUnsignedLtImm32 { offset, .. }
        | Op::FieldEqualReg { offset, .. }
        | Op::FieldBinOpReg { offset, .. } => {
            ensure!(
                (-65_536..=65_536).contains(&offset),
                "field offset out of bounds"
            );
        }
        Op::IndexedLoad {
            base, scale, disp, ..
        }
        | Op::IndexedStore {
            base, scale, disp, ..
        }
        | Op::IndexedEqualImm {
            base, scale, disp, ..
        }
        | Op::IndexedEqualReg {
            base, scale, disp, ..
        } => {
            // Static RIP-relative table addresses (`Type::Address64`) must go through
            // bounded read-only table verification (`TableByte` / `TableWord`), never
            // an unbounded `IndexedLoad`.
            if let Use::Def(id) = base {
                ensure!(
                    definitions
                        .get(&id)
                        .is_some_and(|(_, b)| b.ty != Type::Address64),
                    "indexed access on static address requires proven table bounds"
                );
            }
            ensure!(
                matches!(scale, 1 | 2 | 4 | 8) && (-65_536..=65_536).contains(&disp),
                "invalid indexed memory access"
            );
        }
        Op::StaticTableWord {
            table_va, scale, ..
        } => {
            ensure!(table_va != 0 && scale == 4, "invalid static table read");
        }
        _ => {}
    }
    Ok(())
}

/// Validate natural-loop headers and latches.
/// Allows `Word32` and `Wide64` loop recurrences (keeping `Address64` strict),
/// and permits loop-local temporaries that are never live-in at the header.
pub(super) fn validate_loops(
    nodes: &[Node],
    cycles: &[cycle::Cycle],
    index: &Map<u64, usize>,
    outputs: &Map<u64, [Use; COUNT]>,
    definitions: &Map<usize, (u64, Binding)>,
) -> Result<()> {
    for c in cycles {
        let header = &nodes[index[&c.header]];
        let phis: Set<_> = header.phis.iter().map(|p| p.output.slot.0).collect();
        // Verify that no loop body instruction reads an entry `Use::Input(slot)`
        // that is also written inside the loop without a header phi.
        let mut loop_written = Set::new();
        for n in nodes.iter().filter(|n| c.members.contains(&n.start)) {
            for ins in &n.body {
                if ins.output.slot != ZF && ins.output.slot.0 < 16 {
                    loop_written.insert(ins.output.slot.0);
                }
            }
        }
        for n in nodes.iter().filter(|n| c.members.contains(&n.start)) {
            for ins in &n.body {
                let mut bad_input = false;
                ins.expr.map(|v| {
                    if let Use::Input(r) = v
                        && r.0 < 16
                        && loop_written.contains(&r.0)
                        && !phis.contains(&r.0)
                    {
                        bad_input = true;
                    }
                });
                ensure!(!bad_input, "missing recurrence");
            }
        }
        for &last in &c.latches {
            let latch = &nodes[index[&last]];
            ensure!(
                latch.dominators.contains(&c.header),
                "non-dominating header"
            );
            for phi in &header.phis {
                let out = phi.output;
                let v = outputs[&last][out.slot.0 as usize];
                let Use::Def(id) = v else {
                    bail!("missing loop definition")
                };
                let (owner, b) = definitions.get(&id).context("missing loop value")?;
                ensure!(
                    v == phi.incoming[&last]
                        && latch.dominators.contains(owner)
                        && b.slot == out.slot
                        && (b.ty == out.ty
                            || (out.ty == Type::Wide64
                                && matches!(b.ty, Type::Word32 | Type::Wide64)))
                        && matches!(out.ty, Type::Word32 | Type::Wide64),
                    "invalid loop input"
                );
            }
        }
    }
    Ok(())
}
