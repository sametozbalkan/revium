//! Validation helpers for memory-ordered operations, `AbiCall` provenance,
//! and generalized loop recurrences (`Word32` + `Wide64` + dead-across-latch
//! loop-local temporaries).
use super::*;

pub(super) fn validate_abi_call(
    expr: Op<Use>,
    output: Binding,
    node_start: u64,
    cycles: &[cycle::Cycle],
    definitions: &Map<usize, (u64, Binding)>,
) -> Result<()> {
    if let Op::AbiCall {
        args,
        arg_count,
        wide_return,
        provenance,
        fp_args,
        fp_return,
        is_void,
        fp_single_mask,
        pointer_args,
        writes_memory,
        unknown_mem_effects,
        ..
    } = expr
    {
        let expected_slot = if fp_return.is_some() {
            Slot(super::super::stack::XMM_BASE)
        } else {
            Slot(0)
        };
        let arg_mask = if arg_count >= 6 {
            0x3fu8
        } else {
            (1u8 << arg_count) - 1
        };
        ensure!(
            output.slot == expected_slot && arg_count <= 6 && (fp_args & !arg_mask) == 0,
            "invalid ABI call"
        );
        // M8 invariants: prevent forged or contradictory ABI call flags.
        if is_void {
            ensure!(
                provenance == super::super::CallProvenance::VerifiedSummary
                    && fp_return.is_none()
                    && !wide_return
                    && output.slot == Slot(0),
                "invalid void ABI call flags"
            );
        }
        ensure!(
            (fp_single_mask & !fp_args) == 0,
            "fp_single_mask bit set on non-FP argument"
        );
        ensure!(
            (pointer_args & fp_args) == 0,
            "pointer_args bit cannot overlap fp_args"
        );
        ensure!(
            (pointer_args & !arg_mask) == 0,
            "pointer_args bit exceeds arg_count"
        );
        ensure!(
            !unknown_mem_effects || writes_memory,
            "unknown_mem_effects requires writes_memory"
        );
        if provenance != super::super::CallProvenance::VerifiedSummary {
            ensure!(
                writes_memory && unknown_mem_effects,
                "non-verified ABI call must set writes_memory and unknown_mem_effects"
            );
        }
        for (i, arg) in args.iter().enumerate().take(usize::from(arg_count)) {
            let is_fp = (fp_args & (1u8 << i)) != 0;
            match *arg {
                Some(u) => {
                    let (slot, is_fp_ty) = match u {
                        Use::Input(s) => (s, super::super::stack::is_xmm(s)),
                        Use::Def(id) => {
                            let Some((_, b)) = definitions.get(&id) else {
                                bail!("undefined ABI call argument");
                            };
                            (b.slot, matches!(b.ty, Type::Float32 | Type::Float64))
                        }
                    };
                    if is_fp {
                        ensure!(
                            super::super::stack::is_xmm(slot) && is_fp_ty,
                            "ABI call FP argument slot/type mismatch"
                        );
                    } else {
                        ensure!(
                            !super::super::stack::is_xmm(slot) && !is_fp_ty,
                            "ABI call integer argument cannot use XMM slot or FP type"
                        );
                    }
                }
                None => {
                    // Sparse positional placeholder allowed for both GPR and FP slots
                    // (e.g. SysV `edi + xmm1` without `xmm0` emits `0.0 /* clobbered */`).
                }
            }
        }
    }
    let _ = (node_start, cycles);
    Ok(())
}

fn validate_base(base: Use, definitions: &Map<usize, (u64, Binding)>, allow_address: bool) -> bool {
    match base {
        Use::Input(Slot(0..=3 | 6..=15)) => true,
        Use::Def(id) => definitions.get(&id).is_some_and(|(_, b)| {
            b.slot != Slot(4)
                && b.slot.0 < 16
                && (b.ty == Type::Wide64 || (allow_address && b.ty == Type::Address64))
        }),
        _ => false,
    }
}

/// M9: Chase `base` backward through pure copy/pointer-arithmetic ops (up to 16
/// hops) and return `true` if any origin is a static `Address64` (e.g. `.rodata`).
fn originates_from_address64(
    mut base: Use,
    definitions: &Map<usize, (u64, Binding)>,
    exprs: &Map<usize, Op<Use>>,
) -> bool {
    for _ in 0..16 {
        let Use::Def(id) = base else {
            return false;
        };
        if definitions
            .get(&id)
            .is_some_and(|(_, b)| b.ty == Type::Address64)
        {
            return true;
        }
        match exprs.get(&id).copied() {
            Some(Op::Address64(_)) => return true,
            Some(
                Op::Move64(inner)
                | Op::CopyWide(inner)
                | Op::AddImm64(inner, _)
                | Op::SubImm64(inner, _),
            ) => base = inner,
            _ => return false,
        }
    }
    true
}

/// Validate memory-accessing ops beyond legacy single-write fields.
/// Pointer-chased bases, negative/wide struct offsets (up to 65536), indexed
/// loads/stores, and ordered memory writes are accepted while keeping strict
/// slot/scale/offset/width bounds.
pub(super) fn validate_memory_op(
    expr: Op<Use>,
    definitions: &Map<usize, (u64, Binding)>,
    exprs: &Map<usize, Op<Use>>,
) -> Result<()> {
    match expr {
        Op::SignedField32To64 { base, offset }
        | Op::FieldWriteNarrow { base, offset, .. }
        | Op::FieldEqualImmNarrow { base, offset, .. }
        | Op::FieldUnsignedLtImm32 { base, offset, .. } => {
            ensure!(
                validate_base(base, definitions, true) && (-65_536..=65_536).contains(&offset),
                "field access out of bounds"
            );
        }
        Op::FieldLoadSignedOff {
            base, offset, bits, ..
        }
        | Op::FieldWriteImm {
            base, offset, bits, ..
        }
        | Op::FieldRmw {
            base, offset, bits, ..
        } => {
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=65_536).contains(&offset)
                    && matches!(bits, 8 | 16 | 32 | 64),
                "field access width or offset out of bounds"
            );
        }
        Op::FieldLoadExt64 {
            base, offset, bits, ..
        } => {
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=65_536).contains(&offset)
                    && matches!(bits, 8 | 16),
                "64-bit extending field load width or offset out of bounds"
            );
        }
        Op::FieldEqualReg {
            base, offset, bits, ..
        } => {
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=65_536).contains(&offset)
                    && matches!(bits, 8 | 16 | 32 | 64),
                "reg-field op width or offset out of bounds"
            );
        }
        Op::FieldBinOpReg {
            base, offset, bits, ..
        } => {
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=65_536).contains(&offset)
                    && matches!(bits, 32 | 64),
                "reg-field op width or offset out of bounds"
            );
        }
        Op::IndexedLoad {
            base,
            scale,
            disp,
            bits,
            ..
        }
        | Op::IndexedStore {
            base,
            scale,
            disp,
            bits,
            ..
        }
        | Op::IndexedEqualImm {
            base,
            scale,
            disp,
            bits,
            ..
        }
        | Op::IndexedEqualReg {
            base,
            scale,
            disp,
            bits,
            ..
        } => {
            // Static RIP-relative table addresses (`Type::Address64`) must go through
            // bounded read-only table verification (`TableByte` / `TableWord`), never
            // an unbounded `IndexedLoad`.
            ensure!(
                validate_base(base, definitions, false)
                    && matches!(bits, 8 | 16 | 32 | 64)
                    && matches!(scale, 1 | 2 | 4 | 8)
                    && (-65_536..=65_536).contains(&disp),
                "invalid indexed memory access"
            );
        }
        Op::StaticTableWord {
            table_va, scale, ..
        } => {
            ensure!(table_va != 0 && scale == 4, "invalid static table read");
        }
        Op::StaticTableQword { table_va, .. } => {
            ensure!(table_va != 0, "invalid static qword table read");
        }
        Op::FloatBinField {
            base,
            offset,
            double,
            ..
        } => {
            let width = if double { 8 } else { 4 };
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=(65_536 - width)).contains(&offset),
                "float field binop out of bounds"
            );
        }
        Op::ReadRip64 { va }
        | Op::ReadRip32 { va }
        | Op::WriteRip32 { va, .. }
        | Op::WriteRip64 { va, .. } => {
            ensure!(va != 0, "null RIP-relative access");
        }
        Op::WriteFieldSignedOff {
            base, offset, bits, ..
        }
        | Op::FieldEqualImmSignedOff {
            base, offset, bits, ..
        } => {
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=65_536).contains(&offset)
                    && matches!(bits, 32 | 64),
                "signed-offset field access width or offset out of bounds"
            );
        }
        Op::FloatFieldLoad {
            base,
            offset,
            double,
        }
        | Op::FloatFieldStore {
            base,
            offset,
            double,
            ..
        } => {
            let width = if double { 8 } else { 4 };
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=(65_536 - width)).contains(&offset),
                "float field access out of bounds"
            );
        }
        Op::ZeroFillField16 { base, offset } => {
            ensure!(
                validate_base(base, definitions, false)
                    && !originates_from_address64(base, definitions, exprs)
                    && (-65_536..=65_520).contains(&offset),
                "16-byte zero-fill field access out of bounds"
            );
        }
        Op::TestFieldImm {
            base, offset, bits, ..
        }
        | Op::TestFieldReg {
            base, offset, bits, ..
        } => {
            ensure!(
                validate_base(base, definitions, true)
                    && (-65_536..=65_536).contains(&offset)
                    && matches!(bits, 8 | 16 | 32 | 64),
                "test field access width or offset out of bounds"
            );
        }
        Op::TableByte16 { base, span, .. } | Op::TableWord4 { base, span, .. } => {
            ensure!(
                validate_base(base, definitions, true) && span.len == 16,
                "invalid bounded 16-byte table read"
            );
        }
        Op::StackAddr { offset } => {
            ensure!(
                (-65_472..=-1).contains(&offset),
                "stack address offset out of bounds"
            );
        }
        Op::StoreImm64 { offset, .. } => {
            ensure!(
                (-128..=-8).contains(&offset),
                "StoreImm64 offset out of bounds"
            );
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
        // Reject any loop-body instruction (or terminator) reading either:
        // - an entry `Use::Input(slot)` that is written/clobbered inside the loop, OR
        // - a pre-loop `Use::Def(id)` (defined outside `c.members`) for a slot
        //   that is written/clobbered inside the loop without a header phi.
        let mut loop_written = Set::new();
        let mut loop_xmm_clobbered = 0u16;
        for n in nodes.iter().filter(|n| c.members.contains(&n.start)) {
            for &(_, fop, _) in &n.frame {
                if let super::super::FrameOp::PopScratch(r) | super::super::FrameOp::Restore(r) =
                    fop
                    && r < 16
                {
                    loop_written.insert(r);
                }
            }
            for ins in &n.body {
                if ins.output.slot != ZF
                    && (ins.output.slot.0 < 16
                        || super::super::stack::is_xmm(ins.output.slot)
                        || super::super::stack::is_stack_slot(ins.output.slot))
                {
                    loop_written.insert(ins.output.slot.0);
                }
                match ins.expr {
                    Op::CallResult { clobbered_mask, .. } => {
                        loop_written.insert(0);
                        for bit in 0..16u8 {
                            if (clobbered_mask & (1u16 << bit)) != 0 {
                                loop_written.insert(bit);
                            }
                        }
                    }
                    Op::AbiCall {
                        clobbered_mask,
                        xmm_clobbered_mask,
                        fp_return,
                        is_void,
                        ..
                    } => {
                        if !is_void {
                            if fp_return.is_none() {
                                loop_written.insert(0);
                            } else {
                                loop_written.insert(super::super::stack::XMM_BASE);
                            }
                        }
                        let xmm_mask = if !is_void && fp_return.is_some() {
                            xmm_clobbered_mask & !(1u16 << 0)
                        } else {
                            xmm_clobbered_mask
                        };
                        for bit in 0..16u8 {
                            if (clobbered_mask & (1u16 << bit)) != 0 {
                                loop_written.insert(bit);
                            }
                        }
                        loop_xmm_clobbered |= xmm_mask;
                    }
                    Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..) => {
                        loop_written.insert(2);
                    }
                    _ => {}
                }
            }
            if let Exit::Switch { clobbered_mask, .. } = &n.exit {
                for bit in 0..16u8 {
                    if (clobbered_mask & (1u16 << bit)) != 0 {
                        loop_written.insert(bit);
                    }
                }
            }
        }
        let check_loop_use = |v: Use| -> bool {
            match v {
                Use::Input(r) => {
                    ((r.0 < 16 || super::super::stack::is_stack_slot(r))
                        && loop_written.contains(&r.0)
                        && !phis.contains(&r.0))
                        || (super::super::stack::is_xmm(r)
                            && (loop_written.contains(&r.0)
                                || (loop_xmm_clobbered
                                    & (1u16 << (r.0 - super::super::stack::XMM_BASE)))
                                    != 0)
                            && !phis.contains(&r.0))
                }
                Use::Def(id) => {
                    let Some((owner, b)) = definitions.get(&id) else {
                        return false;
                    };
                    if c.members.contains(owner) {
                        return false;
                    }
                    let r = b.slot;
                    ((r.0 < 16 || super::super::stack::is_stack_slot(r))
                        && loop_written.contains(&r.0)
                        && !phis.contains(&r.0))
                        || (super::super::stack::is_xmm(r)
                            && (loop_written.contains(&r.0)
                                || (loop_xmm_clobbered
                                    & (1u16 << (r.0 - super::super::stack::XMM_BASE)))
                                    != 0)
                            && !phis.contains(&r.0))
                }
            }
        };
        for n in nodes.iter().filter(|n| c.members.contains(&n.start)) {
            for ins in &n.body {
                let self_zero = matches!(
                    ins.expr,
                    Op::Xor32(a, b) | Op::Xor64(a, b) | Op::Sub32(a, b) | Op::Sub64(a, b)
                        if a == b
                );
                if self_zero {
                    continue;
                }
                let mut operands = Vec::new();
                ins.expr.map(|v| operands.push(v));
                for (i, v) in operands.into_iter().enumerate() {
                    if i > 0 && matches!(ins.expr, Op::Borrow32(..) | Op::ScaledRemainder32(..)) {
                        continue;
                    }
                    if matches!(ins.expr, Op::MulOverflow64(..)) {
                        continue;
                    }
                    if matches!(ins.expr, Op::SetByteCmp64 { .. }) && matches!(i, 1..=3) {
                        continue;
                    }
                    if matches!(ins.expr, Op::SelectCmp64 { .. } | Op::SelectCmp32 { .. })
                        && matches!(i, 0..=2)
                    {
                        continue;
                    }
                    ensure!(!check_loop_use(v), "missing recurrence");
                }
            }
            if let Exit::Switch { selector, .. } = &n.exit {
                ensure!(!check_loop_use(*selector), "missing recurrence");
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
                let ok_ty = if super::super::stack::is_stack_slot(out.slot) {
                    b.ty == out.ty
                        || (out.ty == Type::Wide64 && matches!(b.ty, Type::Word32 | Type::Wide64))
                } else {
                    (b.ty == out.ty
                        || (out.ty == Type::Wide64 && matches!(b.ty, Type::Word32 | Type::Wide64)))
                        && matches!(out.ty, Type::Word32 | Type::Wide64)
                };
                ensure!(
                    v == phi.incoming[&last]
                        && latch.dominators.contains(owner)
                        && b.slot == out.slot
                        && ok_ty,
                    "invalid loop input"
                );
            }
        }
    }
    Ok(())
}

enum StaticBase {
    Dynamic,
    Static(i128),
    Reject,
}

fn resolve_static_base(
    base: Use,
    exprs: &Map<usize, Op<Use>>,
    phis: &Map<usize, &Phi>,
    offset: i128,
) -> StaticBase {
    // Phase 1: Straight-line walk (no `Phi` yet, up to 16 hops), tracking exact `acc_off`.
    let mut cur = base;
    let mut acc_off = offset;
    let mut straight_seen = Set::new();
    let phi_root = loop {
        let Use::Def(id) = cur else {
            return StaticBase::Dynamic;
        };
        if straight_seen.len() >= 16 || !straight_seen.insert(id) {
            return StaticBase::Reject;
        }
        if phis.contains_key(&id) {
            break id;
        }
        let Some(&op) = exprs.get(&id) else {
            return StaticBase::Dynamic;
        };
        match op {
            Op::Address64(va) => {
                return i128::from(va)
                    .checked_add(acc_off)
                    .map_or(StaticBase::Reject, StaticBase::Static);
            }
            Op::Move64(src) | Op::CopyWide(src) => cur = src,
            Op::AddImm64(src, d) => {
                let Some(next) = acc_off.checked_add(i128::from(d as i64)) else {
                    return StaticBase::Reject;
                };
                acc_off = next;
                cur = src;
            }
            Op::SubImm64(src, d) => {
                let Some(next) = acc_off.checked_sub(i128::from(d as i64)) else {
                    return StaticBase::Reject;
                };
                acc_off = next;
                cur = src;
            }
            _ => return StaticBase::Dynamic,
        }
    };

    // Phase 2: Phi-reachable ancestry DFS (bounded at 64 unique defs, never removing
    // from `visited` so cyclic dynamic loop pointers like `p = phi(arg1, p + 4)`
    // terminate cleanly in O(V) time).
    let mut visited = Set::new();
    visited.insert(phi_root);
    let mut stack = vec![phi_root];
    while let Some(id) = stack.pop() {
        let push = |u: Use, visited: &mut Set<usize>, stack: &mut Vec<usize>| -> bool {
            let Use::Def(dep) = u else {
                return true;
            };
            if visited.insert(dep) {
                if visited.len() > 64 {
                    return false;
                }
                stack.push(dep);
            }
            true
        };
        if let Some(phi) = phis.get(&id) {
            for &inc in phi.incoming.values() {
                if !push(inc, &mut visited, &mut stack) {
                    return StaticBase::Reject;
                }
            }
        } else if let Some(&op) = exprs.get(&id) {
            match op {
                Op::Address64(_) => return StaticBase::Reject,
                Op::Move64(src)
                | Op::CopyWide(src)
                | Op::AddImm64(src, _)
                | Op::SubImm64(src, _)
                    if !push(src, &mut visited, &mut stack) =>
                {
                    return StaticBase::Reject;
                }
                _ => {}
            }
        }
    }
    StaticBase::Dynamic
}

/// Whole-program cross-block check ensuring no memory write reaches a static
/// read-only, executable, unmapped, ambiguous, or >16-hop unresolved
/// `Op::Address64` base (including across `Phi` merges), and that
/// `IndexedStore` / `ZeroFillField16` never write through any static
/// `Address64` base.
pub(in crate::semantics::flow) fn validate_program_static_writes(
    image: &crate::Image<'_>,
    program: &Program,
) -> Result<()> {
    let mut exprs: Map<usize, Op<Use>> = Map::new();
    let mut phis: Map<usize, &Phi> = Map::new();
    for n in &program.nodes {
        for phi in &n.phis {
            phis.insert(phi.output.id, phi);
        }
        for a in &n.body {
            exprs.insert(a.output.id, a.expr);
        }
    }
    let check_fixed = |base: Use, offset: i128, width: usize, site: u64| -> Result<()> {
        match resolve_static_base(base, &exprs, &phis, offset) {
            StaticBase::Dynamic => Ok(()),
            StaticBase::Reject => bail!(
                "write at {site:#x} through unresolved, cyclic, or phi-merged static Address64"
            ),
            StaticBase::Static(target) => {
                let target_va = u64::try_from(target)
                    .map_err(|_| anyhow::anyhow!("static write address overflow at {site:#x}"))?;
                let (backing, _) =
                    crate::semantics::data_ref::classify_va(image, target_va, width.max(1));
                ensure!(
                    matches!(
                        backing,
                        crate::semantics::data_ref::DataBacking::RwFile
                            | crate::semantics::data_ref::DataBacking::ZeroFill
                    ),
                    "write at {site:#x} targets non-writable static address {target_va:#x}"
                );
                Ok(())
            }
        }
    };
    for a in program.nodes.iter().flat_map(|n| &n.body) {
        let site = a.source.va;
        match a.expr {
            Op::IndexedStore { base, .. } | Op::ZeroFillField16 { base, .. } => {
                ensure!(
                    matches!(
                        resolve_static_base(base, &exprs, &phis, 0),
                        StaticBase::Dynamic
                    ),
                    "indexed or zero-fill write at {site:#x} through static Address64"
                );
            }
            Op::WriteField32 { base, offset, .. } => {
                check_fixed(base, i128::from(offset), 4, site)?
            }
            Op::WriteField64 { base, offset, .. } => {
                check_fixed(base, i128::from(offset), 8, site)?
            }
            Op::WriteFieldSignedOff {
                base, offset, bits, ..
            } => check_fixed(base, i128::from(offset), (bits as usize / 8).max(1), site)?,
            Op::FieldWriteImm {
                base, offset, bits, ..
            }
            | Op::FieldRmw {
                base, offset, bits, ..
            } => check_fixed(
                base,
                i128::from(offset),
                (usize::from(bits) / 8).max(1),
                site,
            )?,
            Op::FieldWriteNarrow {
                base,
                offset,
                width,
                ..
            } => check_fixed(
                base,
                i128::from(offset),
                (width.bits() as usize / 8).max(1),
                site,
            )?,
            Op::FloatFieldStore {
                base,
                offset,
                double,
                ..
            } => check_fixed(base, i128::from(offset), if double { 8 } else { 4 }, site)?,
            _ => {}
        }
    }
    Ok(())
}
