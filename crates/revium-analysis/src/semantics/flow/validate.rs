//! Independent validation of derived SSA `Program` invariants.
use super::super::{
    FrameOp, Op, Slot,
    ir::ZF,
    stack::{COUNT, Slots},
};
use super::{
    Binding, Exit, MAX_FLOW_BLOCKS, MAX_FLOW_INSNS, MAX_JUMP_TABLE_CASES, MAX_LOOP_CALL_ITERS,
    Program, Type, Use, cycle, diagnostics, infer, intersection, loop_calls, mem_validate,
};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

fn check_use(v: Use, at: &Set<u64>, defs: &Map<usize, (u64, Binding)>) -> Result<(Slot, Type)> {
    match v {
        Use::Input(r) => {
            if super::super::stack::is_xmm(r) {
                Ok((r, Type::Float64))
            } else {
                ensure!(r.0 < 16, "invalid input");
                Ok((r, Type::Word32))
            }
        }
        Use::Def(id) => {
            let (owner, def) = defs.get(&id).context("undefined value")?;
            ensure!(at.contains(owner), "non-dominating definition");
            Ok((def.slot, def.ty))
        }
    }
}

fn apply_frame_op(fop: FrameOp, after: i64, stack: &mut Slots, clobbered: &mut u16) {
    match fop {
        FrameOp::Establish => {
            *clobbered |= 1u16 << 5;
        }
        FrameOp::Release => stack.invalidate_below(after),
        FrameOp::Restore(r) => {
            if r < 16 {
                *clobbered |= 1u16 << r;
            }
        }
        FrameOp::PopScratch(r) => {
            stack.invalidate_below(after);
            if r < 16 {
                *clobbered |= 1u16 << r;
            }
        }
        _ => {}
    }
}

impl Program {
    // Check uses independently against the end of their predecessor, never
    // against a sibling branch or a future definition in the current block.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.nodes.is_empty(), "empty program");
        ensure!(
            self.nodes.len() <= MAX_FLOW_BLOCKS
                && self.nodes.iter().map(|n| n.body.len()).sum::<usize>() <= MAX_FLOW_INSNS,
            "program exceeds region limits"
        );
        let mut parents: Map<_, Set<u64>> =
            self.nodes.iter().map(|n| (n.start, Set::new())).collect();
        ensure!(parents.len() == self.nodes.len(), "duplicate block");
        for n in &self.nodes {
            for to in n.exit.successors() {
                ensure!(
                    parents
                        .get_mut(&to)
                        .context("missing successor")?
                        .insert(n.start),
                    "duplicate predecessor"
                );
            }
        }
        let cycles = cycle::schedule_cancellable(
            &mut parents,
            self.nodes[0].start,
            MAX_FLOW_BLOCKS,
            &|| false,
        )?;
        let loop_fp = loop_calls::analyze_program(&self.nodes, &cycles, MAX_LOOP_CALL_ITERS)?;
        let mut used_defs = Set::<usize>::new();
        for n in &self.nodes {
            for p in &n.phis {
                for v in p.incoming.values() {
                    if let Use::Def(id) = *v {
                        used_defs.insert(id);
                    }
                }
            }
            for a in &n.body {
                a.expr.map(|v| {
                    if let Use::Def(id) = v {
                        used_defs.insert(id);
                    }
                });
            }
            if let Exit::If {
                condition: Use::Def(id),
                ..
            } = &n.exit
            {
                used_defs.insert(*id);
            } else if let Exit::Switch {
                selector: Use::Def(id),
                ..
            } = &n.exit
            {
                used_defs.insert(*id);
            }
        }
        let mut definitions = Map::<usize, (u64, Binding)>::new();
        let mut all_exprs = Map::<usize, Op<Use>>::new();
        let mut zf_exprs = Map::<usize, Op<Use>>::new();
        let mut unverified_call_def_ids = Set::<usize>::new();
        let mut void_call_def_ids = Set::<usize>::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut clobbered_out = Map::<u64, u16>::new();
        let mut xmm_clobbered_out = Map::<u64, u16>::new();
        let mut remainder_unknown_out = Map::<u64, bool>::new();
        let mut zf_out = Map::<u64, Option<Use>>::new();
        let mut index = Map::new();
        let mut memory = Map::new();
        let has_establish = self.nodes.iter().any(|n| {
            n.frame
                .iter()
                .any(|&(_, fop, _)| matches!(fop, FrameOp::Establish))
        });
        let bp_def_ids: Set<usize> = self
            .nodes
            .iter()
            .flat_map(|n| n.body.iter())
            .filter(|a| a.output.slot == Slot(5))
            .map(|a| a.output.id)
            .collect();
        let mut program_escaped_all = false;
        let mut program_escaped_min: Option<i32> = None;
        // M1: Track SSA defs originating from `Op::StackAddr` and escalate
        // `program_escaped_all` on any unsafe arithmetic, narrowing, negative
        // displacement, or non-call-arg leak.
        let mut stack_addr_defs = Set::<usize>::new();
        for n in &self.nodes {
            for ins in &n.body {
                if let Op::StackAddr { offset } = ins.expr {
                    program_escaped_min =
                        Some(program_escaped_min.map_or(offset, |cur| cur.min(offset)));
                    stack_addr_defs.insert(ins.output.id);
                    continue;
                }
                let mut escapes = false;
                let mut uses_stack_addr = false;
                ins.expr.map(|u| {
                    if matches!(u, Use::Input(Slot(4))) {
                        escapes = true;
                    }
                    if has_establish
                        && (matches!(u, Use::Input(Slot(5)))
                            || matches!(u, Use::Def(id) if bp_def_ids.contains(&id)))
                    {
                        escapes = true;
                    }
                    if matches!(u, Use::Def(id) if stack_addr_defs.contains(&id)) {
                        uses_stack_addr = true;
                    }
                });
                if uses_stack_addr {
                    match ins.expr {
                        Op::Move64(_) | Op::CopyWide(_) => {
                            stack_addr_defs.insert(ins.output.id);
                        }
                        Op::AddImm64(_, imm) if (imm as i64) >= 0 => {
                            stack_addr_defs.insert(ins.output.id);
                        }
                        Op::AbiCall { .. } | Op::CallResult { .. } => {}
                        op => {
                            if let Some((_, off, _)) = op.field_signed() {
                                if off < 0 {
                                    escapes = true;
                                }
                            } else {
                                escapes = true;
                            }
                        }
                    }
                }
                if escapes || ins.output.slot == Slot(4) {
                    program_escaped_all = true;
                }
            }
        }
        let promotable = super::super::stack::promotable_slots(
            self.nodes
                .iter()
                .flat_map(|n| n.body.iter().map(|a| a.expr)),
            program_escaped_all,
            program_escaped_min,
        );
        let has_region_writes = self.nodes.iter().flat_map(|b| &b.body).any(|a| {
            matches!(
                a.expr,
                Op::WriteField32 { .. }
                    | Op::WriteField64 { .. }
                    | Op::FloatFieldStore { .. }
                    | Op::Store32 { .. }
                    | Op::ReadLe32 { .. }
                    | Op::TableByte { .. }
                    | Op::TableByte16 { .. }
                    | Op::TableWord { .. }
                    | Op::TableWord4 { .. }
                    | Op::CallResult { .. }
            )
        });
        for (i, n) in self.nodes.iter().enumerate() {
            let (
                dom,
                mut state,
                mut clobbered,
                mut xmm_clobbered,
                mut remainder_unknown,
                mut zf,
                mut stack,
            ) = diagnostics::at_site(
                (|| -> Result<_> {
                    let pred = &parents[&n.start];
                    ensure!(pred.is_empty() == (i == 0), "bad entry");
                    let mut dom = intersection(pred, &self.nodes, &index)?;
                    dom.insert(n.start);
                    ensure!(dom == n.dominators, "invalid dominators");
                    let mut state: [Use; COUNT] =
                        std::array::from_fn(|i| Use::Input(Slot(i as u8)));
                    let mut clobbered = pred.iter().fold(0u16, |acc, p| {
                        acc | clobbered_out.get(p).copied().unwrap_or(0)
                    });
                    let mut xmm_clobbered = pred.iter().fold(0u16, |acc, p| {
                        acc | xmm_clobbered_out.get(p).copied().unwrap_or(0)
                    });
                    let loop_at_header = cycles.iter().find(|c| c.header == n.start);
                    if let Some(c) = loop_at_header {
                        clobbered |= loop_fp.backedge_gpr_clobbers(c);
                        xmm_clobbered |= loop_fp.backedge_xmm_clobbers(c);
                    }
                    if let Some(first) = pred.first() {
                        state = outputs[first];
                    }
                    let mut slots = Set::new();
                    let mut all_pred = pred.clone();
                    if let Some(c) = loop_at_header {
                        all_pred.extend(&c.latches);
                    }
                    let mut stack = Slots::merge(pred.iter().map(|p| &memory[p]));
                    if let Some(c) = loop_at_header
                        && loop_fp.backedge_stack_escaped(c)
                    {
                        if program_escaped_all {
                            stack.invalidate_all();
                        } else if let Some(min_off) = program_escaped_min {
                            stack.invalidate_from(min_off);
                        }
                    }
                    // M4: At a loop header, invalidate any stack slot written inside the
                    // loop body that does NOT have a header Phi so stale pre-loop values
                    // cannot survive into the loop body or exit.
                    if let Some(c) = loop_at_header {
                        let phi_slots: Set<u8> = n.phis.iter().map(|p| p.output.slot.0).collect();
                        for member_va in &c.members {
                            if let Some(mn) = self.nodes.iter().find(|nd| nd.start == *member_va) {
                                for a in &mn.body {
                                    if super::super::stack::is_stack_slot(a.output.slot)
                                        && !phi_slots.contains(&a.output.slot.0)
                                        && let Some(acc) =
                                            super::super::stack::stack_access_of(a.expr)
                                    {
                                        stack.invalidate_range(acc.offset, acc.width);
                                    }
                                }
                            }
                        }
                    }
                    for p in &n.phis {
                        let is_stack = super::super::stack::is_stack_slot(p.output.slot);
                        ensure!(
                            (p.output.slot.0 < 16 || is_stack)
                                && slots.insert(p.output.slot.0)
                                && all_pred.len() >= 2
                                && p.incoming.keys().eq(all_pred.iter()),
                            "invalid phi predecessors"
                        );
                        ensure!(p.output.id == definitions.len(), "noncanonical merge id");
                        let slot = p.output.slot.0 as usize;
                        if is_stack {
                            let acc = promotable
                                .get(&p.output.slot.0)
                                .context("non-promotable stack phi")?;
                            ensure!(
                                stack.is_clean()
                                    && pred
                                        .iter()
                                        .all(|pr| memory[pr].has_exact(acc.offset, acc.width)),
                                "uninitialized or escaped stack phi"
                            );
                            let expected_ty = match acc.ty_kind {
                                super::super::stack::SlotTypeKind::Word32 => Type::Word32,
                                super::super::stack::SlotTypeKind::Wide64 => Type::Wide64,
                                super::super::stack::SlotTypeKind::Float32 => Type::Float32,
                                super::super::stack::SlotTypeKind::Float64 => Type::Float64,
                            };
                            ensure!(p.output.ty == expected_ty, "invalid stack phi type");
                        }
                        for (from, v) in &p.incoming {
                            if !pred.contains(from) {
                                continue;
                            }
                            ensure!(outputs[from][slot] == *v, "stale phi input");
                            let (in_slot, in_ty) =
                                check_use(*v, &self.nodes[index[from]].dominators, &definitions)?;
                            ensure!(
                                !matches!(*v, Use::Def(id) if void_call_def_ids.contains(&id)),
                                "use of void call result"
                            );
                            ensure!(
                                in_slot == p.output.slot
                                    && (in_ty == p.output.ty
                                        || (p.output.ty == Type::Wide64
                                            && matches!(in_ty, Type::Word32 | Type::Wide64))),
                                "invalid phi type or slot"
                            );
                        }
                        state[slot] = Use::Def(p.output.id);
                        if is_stack && let Some(acc) = promotable.get(&p.output.slot.0) {
                            stack.seed_phi(acc.offset, acc.width, p.output.id);
                        }
                        ensure!(
                            definitions
                                .insert(p.output.id, (n.start, p.output))
                                .is_none(),
                            "duplicate definition"
                        );
                    }
                    let remainder_unknown = pred
                        .iter()
                        .any(|p| remainder_unknown_out.get(p).copied().unwrap_or(false));
                    ensure!(
                        !remainder_unknown || !slots.contains(&2),
                        "unmodeled remainder merge"
                    );
                    for parent in pred {
                        for (i, item) in outputs[parent].iter().take(16).enumerate() {
                            ensure!(
                                (remainder_unknown && i == 2)
                                    || (clobbered & (1u16 << i)) != 0
                                    || slots.contains(&(i as u8))
                                    || *item == state[i],
                                "missing merge"
                            );
                        }
                        for x in 0..16usize {
                            let slot = super::super::stack::XMM_BASE as usize + x;
                            ensure!(
                                (xmm_clobbered & (1u16 << x)) != 0
                                    || slots.contains(&(slot as u8))
                                    || outputs[parent][slot] == state[slot],
                                "missing merge"
                            );
                        }
                    }
                    let zf = if pred.len() == 1 {
                        zf_out.get(pred.first().unwrap()).copied().flatten()
                    } else {
                        None
                    };
                    Ok((
                        dom,
                        state,
                        clobbered,
                        xmm_clobbered,
                        remainder_unknown,
                        zf,
                        stack,
                    ))
                })(),
                n.start,
            )?;
            let mut quotient_in_block = false;
            let mut frame_idx = 0usize;
            for (pos, ins) in n.body.iter().enumerate() {
                diagnostics::at_site(
                    (|| -> Result<()> {
                        while frame_idx < n.frame.len() && n.frame[frame_idx].0.va < ins.source.va {
                            let (_, fop, after) = n.frame[frame_idx];
                            ensure!(
                                !cycles.iter().any(|c| c.members.contains(&n.start)),
                                "frame operation inside loop"
                            );
                            apply_frame_op(fop, after, &mut stack, &mut clobbered);
                            frame_idx += 1;
                        }
                        ensure!(
                            ins.output.id == definitions.len(),
                            "noncanonical definition id"
                        );
                        ensure!(
                            ins.source.len > 0
                                && ins.source.len <= 15
                                && ins.source.va >= n.start
                                && ins.source.va <= n.end.va
                                && (pos == 0 || n.body[pos - 1].source.va < ins.source.va),
                            "invalid instruction order"
                        );
                        if let Op::IsZero(v) = ins.expr {
                            ensure!(
                                pos > 0
                                    && pos + 1 == n.body.len()
                                    && matches!(
                                        n.body[pos - 1].expr,
                                        Op::SubImmediate(..) | Op::AndImmediate(..)
                                    )
                                    && v == Use::Def(n.body[pos - 1].output.id)
                                    && matches!(n.exit,Exit::If{condition,..} if condition==Use::Def(ins.output.id)),
                                "invalid arithmetic guard"
                            );
                        }
                        if let Op::MulOverflow64(a, b) = ins.expr {
                            let prev = pos
                                .checked_sub(1)
                                .map(|i| &n.body[i])
                                .context("missing Mul64 before overflow branch")?;
                            ensure!(
                                prev.expr == Op::Mul64(a, b)
                                    && prev.source.va.checked_add(u64::from(prev.source.len))
                                        == Some(ins.source.va)
                                    && pos + 1 == n.body.len()
                                    && matches!(n.exit, Exit::If { condition, .. } if condition == Use::Def(ins.output.id)),
                                "invalid MulOverflow64 predicate"
                            );
                        }
                        if let Op::SetByteCmp64 { cmp, lhs, rhs, .. } = ins.expr {
                            let Use::Def(cid) = cmp else {
                                bail!("derived cmp consumer missing comparison def");
                            };
                            let pair = zf_exprs.get(&cid).copied().and_then(cmp64_operands);
                            ensure!(
                                zf == Some(cmp) && pair == Some((lhs, rhs)),
                                "derived cmp consumer operands do not match active comparison"
                            );
                        }
                        if let Op::SelectCmp64 {
                            cmp,
                            lhs,
                            rhs,
                            cmp_32,
                            cmp_is_test,
                            pred,
                            ..
                        } = ins.expr
                        {
                            let Use::Def(cid) = cmp else {
                                bail!("derived cmp consumer missing comparison def");
                            };
                            let zexpr = zf_exprs.get(&cid).copied();
                            let pair = match (cmp_32, cmp_is_test) {
                                (false, false) => zexpr.and_then(cmp64_operands),
                                (true, false) => zexpr.and_then(cmp32_operands),
                                (false, true) => {
                                    ensure!(
                                        lhs == rhs
                                            && matches!(
                                                pred,
                                                crate::semantics::ir::CmpPred::Eq
                                                    | crate::semantics::ir::CmpPred::SubSignNeg
                                                    | crate::semantics::ir::CmpPred::SignedLt
                                            ),
                                        "invalid derived 64-bit self-test predicate"
                                    );
                                    zexpr.and_then(test64_operands)
                                }
                                (true, true) => {
                                    ensure!(
                                        lhs == rhs
                                            && matches!(
                                                pred,
                                                crate::semantics::ir::CmpPred::Eq
                                                    | crate::semantics::ir::CmpPred::SubSignNeg
                                                    | crate::semantics::ir::CmpPred::SignedLt
                                            ),
                                        "invalid derived 32-bit self-test predicate"
                                    );
                                    zexpr.and_then(test32_operands)
                                }
                            };
                            ensure!(
                                zf == Some(cmp) && pair == Some((lhs, rhs)),
                                "derived cmp consumer operands do not match active comparison"
                            );
                        }
                        if let Op::SelectCmp32 { cmp, lhs, rhs, .. } = ins.expr {
                            let Use::Def(cid) = cmp else {
                                bail!("derived cmp32 consumer missing comparison def");
                            };
                            let pair = zf_exprs.get(&cid).copied().and_then(cmp32_operands);
                            ensure!(
                                zf == Some(cmp) && pair == Some((lhs, rhs)),
                                "derived cmp32 consumer operands do not match active comparison"
                            );
                        }
                        // These derived values may refer to the overwritten input of
                        // the producer, but only through its exact checked operands.
                        if let Op::Borrow32(d, x, y) | Op::ScaledRemainder32(d, x, y, _) = ins.expr
                        {
                            let prev = pos
                                .checked_sub(1)
                                .map(|i| &n.body[i])
                                .context("missing paired operation")?;
                            ensure!(
                                d == Use::Def(prev.output.id)
                                    && prev.source.va.checked_add(u64::from(prev.source.len))
                                        == Some(ins.source.va),
                                "nonadjacent paired operation"
                            );
                            match ins.expr {
                                Op::Borrow32(..) => ensure!(
                                    prev.expr == Op::Sub32(x, y)
                                        && pos + 1 == n.body.len()
                                        && matches!(n.exit,Exit::If{condition,..} if condition==Use::Def(ins.output.id)),
                                    "invalid borrow predicate"
                                ),
                                Op::ScaledRemainder32(_, _, _, k) => ensure!(
                                    ins.output.slot == Slot(2)
                                        && matches!(k, 2 | 3 | 5 | 9)
                                        && matches!(prev.expr,Op::Quotient32(a,_,b) if a==x && b==y),
                                    "invalid remainder projection"
                                ),
                                _ => unreachable!(),
                            }
                        }
                        let self_zero = matches!(
                            ins.expr,
                            Op::Xor32(a, b) | Op::Xor64(a, b) | Op::Sub32(a, b) | Op::Sub64(a, b)
                                if a == b
                        );
                        let mut operands = vec![];
                        ins.expr.map(|v| operands.push(v));
                        if let Op::StackLoadBarrier {
                            offset,
                            width,
                            barrier,
                        } = ins.expr
                        {
                            let Use::Def(cid) = barrier else {
                                bail!("StackLoadBarrier missing call barrier definition");
                            };
                            ensure!(
                                unverified_call_def_ids.contains(&cid),
                                "StackLoadBarrier barrier is not an unverified call definition"
                            );
                            ensure!(
                                stack.last_barrier_def() == Some(cid),
                                "StackLoadBarrier barrier does not match active call barrier"
                            );
                            ensure!(
                                stack.load(offset, width).is_none(),
                                "StackLoadBarrier used on live non-clobbered stack slot"
                            );
                            ensure!(
                                ins.output.slot.0 < 16 && ins.output.slot != Slot(4),
                                "StackLoadBarrier destination must be a GPR"
                            );
                            let (owner, _) = definitions.get(&cid).context("undefined barrier")?;
                            ensure!(dom.contains(owner), "non-dominating StackLoadBarrier");
                            ensure!(
                                (-128..=-width.size()).contains(&offset),
                                "StackLoadBarrier offset out of bounds"
                            );
                            ensure!(
                                program_escaped_all
                                    || program_escaped_min.is_some_and(|m| {
                                        i64::from(offset) + i64::from(width.size()) > i64::from(m)
                                    }),
                                "StackLoadBarrier used on non-escaped stack slot"
                            );
                        } else {
                            for (i, v) in operands.into_iter().enumerate() {
                                let (slot, ty) = check_use(v, &dom, &definitions)?;
                                ensure!(
                                    !matches!(v, Use::Def(id) if void_call_def_ids.contains(&id)),
                                    "use of void call result"
                                );
                                if i > 0
                                    && matches!(
                                        ins.expr,
                                        Op::Borrow32(..) | Op::ScaledRemainder32(..)
                                    )
                                {
                                    continue;
                                }
                                if matches!(ins.expr, Op::MulOverflow64(..)) {
                                    continue;
                                }
                                if matches!(ins.expr, Op::SetByteCmp64 { .. }) && matches!(i, 1..=3)
                                {
                                    continue;
                                }
                                if matches!(
                                    ins.expr,
                                    Op::SelectCmp64 { .. } | Op::SelectCmp32 { .. }
                                ) && matches!(i, 0..=2)
                                {
                                    continue;
                                }
                                ensure!(
                                    self_zero || !remainder_unknown || slot != Slot(2),
                                    "unmodeled division or multiplication remainder"
                                );
                                ensure!(
                                    self_zero
                                        || slot.0 >= 16
                                        || (clobbered & (1u16 << slot.0)) == 0,
                                    "use of call-clobbered register"
                                );
                                ensure!(
                                    !super::super::stack::is_xmm(slot)
                                        || (xmm_clobbered
                                            & (1u16 << (slot.0 - super::super::stack::XMM_BASE)))
                                            == 0,
                                    "use of call-clobbered xmm register"
                                );
                                if i == 0
                                    && matches!(ins.expr, Op::SelectPred32 { .. })
                                    && slot == ZF
                                {
                                    ensure!(
                                        ty == Type::Bool && zf == Some(v),
                                        "stale select predicate condition"
                                    );
                                    continue;
                                }
                                if i == 0
                                    && matches!(
                                        ins.expr,
                                        Op::Select32(..) | Op::Select64(..) | Op::BorrowMask64(..)
                                    )
                                    && slot == ZF
                                {
                                    ensure!(
                                        ty == Type::Bool && zf == Some(v),
                                        "stale select condition"
                                    );
                                    if let Use::Def(cid) = v
                                        && let Some(&zexpr) = zf_exprs.get(&cid)
                                    {
                                        ensure!(
                                            !zexpr.is_float_cmp() && !zexpr.is_bit_test(),
                                            "select or borrow cannot consume float or bit-test flags"
                                        );
                                    }
                                    continue;
                                }
                                if i == 1 && matches!(ins.expr, Op::SetByte { pred: None, .. }) {
                                    ensure!(
                                        ty == Type::Bool && slot == ZF && zf == Some(v),
                                        "stale setcc condition"
                                    );
                                    continue;
                                }
                                if matches!(
                                    ins.expr,
                                    Op::SetByte { pred: Some(_), .. }
                                        | Op::SelectPred64 { .. }
                                        | Op::SelectPredCmp32 { .. }
                                ) {
                                    bail!("trace-only derived predicate op in Program");
                                }
                                if matches!(ins.expr, Op::Upper32(..) | Op::CopyWide(..)) {
                                    ensure!(ty == Type::Wide64, "missing wide product");
                                }
                                ensure!(
                                    ty != Type::Bool && state.get(slot.0 as usize) == Some(&v),
                                    "stale or non-word operand"
                                );
                            }
                        }
                        if matches!(ins.expr, Op::ScaledRemainder32(..))
                            || ins.output.slot == Slot(2)
                        {
                            remainder_unknown = false;
                        }
                        if matches!(ins.expr, Op::Quotient32(..)) {
                            quotient_in_block = true;
                            remainder_unknown = true;
                        } else if matches!(ins.expr, Op::Mul64(..) | Op::Div64(..)) {
                            remainder_unknown = true;
                        }
                        let raw = ins.expr.map(|v| match v {
                            Use::Input(r) => r,
                            Use::Def(id) => definitions[&id].1.slot,
                        });
                        if let Op::SelectBelow32(x, y, _, old) = ins.expr {
                            let prev = pos
                                .checked_sub(1)
                                .map(|i| &n.body[i])
                                .context("missing previous selection")?;
                            ensure!(
                                matches!(prev.expr,Op::Select32(Use::Def(c),_,_) if n.body[..pos-1].iter().any(|a|a.output.id==c && a.expr==Op::UnsignedLe32(x,y)))
                                    && prev.output.slot != ins.output.slot
                                    && state.get(ins.output.slot.0 as usize) == Some(&old),
                                "invalid second comparison consumer"
                            );
                        }
                        if let Op::InsertLow(dst, ..) | Op::InsertLane64 { dst, .. } = raw {
                            ensure!(dst == ins.output.slot, "invalid partial write");
                        }
                        if let Op::InsertLane64 {
                            dst_shift,
                            src_shift,
                            bits,
                            ..
                        } = ins.expr
                        {
                            ensure!(
                                (bits == 8
                                    && matches!(dst_shift, 0 | 8)
                                    && matches!(src_shift, 0 | 8))
                                    || (bits == 16 && dst_shift == 0 && src_shift == 0),
                                "invalid InsertLane64 shift or width"
                            );
                        }
                        if let Op::RotateLeftImm64(_, n) | Op::RotateRightImm64(_, n) = ins.expr {
                            ensure!(n < 64, "invalid 64-bit rotate count");
                        }
                        if let Op::ScaledIndex64(_, scale, _) = ins.expr {
                            ensure!(
                                matches!(scale, 1 | 2 | 4 | 8),
                                "invalid ScaledIndex64 scale"
                            );
                        }
                        if let Op::Quotient32(lo, hi, d) | Op::Div64(lo, hi, d) = raw {
                            ensure!(
                                lo == Slot(0) && hi == Slot(2) && !matches!(d.0, 0 | 2 | 4 | 16..),
                                "invalid division operands"
                            );
                        }
                        check_loop_write(&cycles, n.start, raw, ins.output.slot, &promotable)?;
                        if loop_calls::is_pointer_memory_op(ins.expr)
                            && cycles.iter().any(|c| {
                                c.members.contains(&n.start)
                                    && loop_fp
                                        .by_header
                                        .get(&c.header)
                                        .is_some_and(|s| s.has_unverified_call)
                            })
                        {
                            bail!("pointer memory access inside loop with unverified ABI call");
                        }
                        if let Op::CallResult { arg_count, .. } = ins.expr {
                            ensure!(
                                ins.output.slot == Slot(0) && arg_count <= 4,
                                "invalid summarized call"
                            );
                        }
                        mem_validate::validate_abi_call(
                            ins.expr,
                            ins.output,
                            n.start,
                            &cycles,
                            &definitions,
                        )?;
                        mem_validate::validate_memory_op(ins.expr, &definitions, &all_exprs)?;
                        if let Some((base, offset, bits)) = ins.expr.field() {
                            let max_offset = 65_536 - (bits / 8).max(4);
                            let valid_base = match base {
                                Use::Input(Slot(0..=3 | 6..=15)) => true,
                                Use::Def(id) => definitions.get(&id).is_some_and(|(_, b)| {
                                    b.slot != Slot(4)
                                        && b.slot.0 < 16
                                        && matches!(b.ty, Type::Wide64 | Type::Address64)
                                }),
                                _ => false,
                            };
                            ensure!(
                                valid_base && offset <= max_offset,
                                "field base changed or memory conflicts"
                            );
                        }
                        let _ = has_region_writes;
                        ensure!(
                            stack.accept_ssa(raw, Some(ins.output.slot), ins.output.id),
                            "invalid memory use"
                        );
                        // M3: Mirror abi_calls/lift.rs — indirect/non-stack writes invalidate
                        // escaped stack slots (or all slots when `program_escaped_all`).
                        if ins.expr.is_memory_write()
                            && super::super::stack::stack_access_of(ins.expr).is_none()
                        {
                            if program_escaped_all {
                                stack.invalidate_all();
                            } else if let Some(min_off) = program_escaped_min {
                                stack.invalidate_from(min_off);
                            }
                        }
                        ensure!(
                            infer(ins.expr)? == ins.output.ty
                                && (ins.output.slot == ZF) == (ins.output.ty == Type::Bool),
                            "incorrect type"
                        );
                        let value = Use::Def(ins.output.id);
                        if ins.expr.flags_unknown()
                            && !(matches!(ins.expr, Op::Select32(..))
                                && pos > 0
                                && matches!(n.body[pos - 1].expr, Op::IndexedEqualReg { .. }))
                        {
                            zf = None;
                        }
                        if let Op::CallResult { clobbered_mask, .. } = ins.expr {
                            clobbered = (clobbered | clobbered_mask) & !(1u16 << 0);
                        } else if let Op::AbiCall {
                            clobbered_mask,
                            xmm_clobbered_mask,
                            fp_return,
                            provenance,
                            is_void,
                            writes_memory,
                            unknown_mem_effects,
                            ..
                        } = ins.expr
                        {
                            if is_void {
                                void_call_def_ids.insert(ins.output.id);
                                clobbered |= clobbered_mask;
                                xmm_clobbered |= xmm_clobbered_mask;
                            } else {
                                clobbered = (clobbered | clobbered_mask)
                                    & if fp_return.is_none() {
                                        !(1u16 << 0)
                                    } else {
                                        u16::MAX
                                    };
                                xmm_clobbered = (xmm_clobbered | xmm_clobbered_mask)
                                    & if fp_return.is_some() {
                                        !(1u16 << 0)
                                    } else {
                                        u16::MAX
                                    };
                            }
                            if provenance != super::super::CallProvenance::VerifiedSummary
                                || writes_memory
                                || unknown_mem_effects
                            {
                                unverified_call_def_ids.insert(ins.output.id);
                                if program_escaped_all {
                                    stack.invalidate_all();
                                    stack.set_barrier_def(ins.output.id);
                                } else if let Some(min_off) = program_escaped_min {
                                    stack.invalidate_from(min_off);
                                    stack.set_barrier_def(ins.output.id);
                                }
                            }
                        } else if ins.output.slot.0 < 16 {
                            clobbered &= !(1u16 << ins.output.slot.0);
                        } else if super::super::stack::is_xmm(ins.output.slot) {
                            xmm_clobbered &=
                                !(1u16 << (ins.output.slot.0 - super::super::stack::XMM_BASE));
                        }
                        if ins.output.slot == ZF {
                            zf = Some(value);
                            zf_exprs.insert(ins.output.id, ins.expr);
                        } else if !matches!(ins.expr, Op::AbiCall { is_void: true, .. }) {
                            *state
                                .get_mut(ins.output.slot.0 as usize)
                                .context("invalid slot")? = value;
                        }
                        ensure!(
                            definitions
                                .insert(ins.output.id, (n.start, ins.output))
                                .is_none(),
                            "duplicate definition"
                        );
                        all_exprs.insert(ins.output.id, ins.expr);
                        Ok(())
                    })(),
                    ins.source.va,
                )?;
            }
            while frame_idx < n.frame.len() {
                let (_, fop, after) = n.frame[frame_idx];
                if cycles.iter().any(|c| c.members.contains(&n.start)) {
                    return Err(diagnostics::stop_at(
                        n.frame[frame_idx].0.va,
                        "frame operation inside loop",
                    ));
                }
                apply_frame_op(fop, after, &mut stack, &mut clobbered);
                frame_idx += 1;
            }
            diagnostics::at_site(
                (|| -> Result<()> {
                    match &n.exit {
                        Exit::If { condition, .. } => ensure!(
                            Some(*condition) == zf
                                && !matches!(*condition, Use::Def(id) if void_call_def_ids.contains(&id))
                                && check_use(*condition, &dom, &definitions)? == (ZF, Type::Bool),
                            "invalid condition"
                        ),
                        Exit::Switch {
                            selector,
                            default,
                            cases,
                            table,
                            source,
                            clobbered_mask,
                            ..
                        } => {
                            let (sel_slot, sel_ty) = check_use(*selector, &dom, &definitions)?;
                            ensure!(
                                !matches!(*selector, Use::Def(id) if void_call_def_ids.contains(&id)),
                                "use of void call result"
                            );
                            ensure!(
                                sel_slot.0 < 16
                                    && matches!(sel_ty, Type::Word32 | Type::Wide64)
                                    && (clobbered & (1u16 << sel_slot.0)) == 0,
                                "invalid switch selector"
                            );
                            ensure!(
                                cases.len() >= 2 && cases.len() <= MAX_JUMP_TABLE_CASES,
                                "switch case count out of bounds"
                            );
                            ensure!(
                                table.len > 0
                                    && source.len > 0
                                    && source.va >= n.start
                                    && source.va <= n.end.va,
                                "invalid switch span"
                            );
                            ensure!(parents.contains_key(default), "missing switch default");
                            if let Err(msg) =
                                super::switch_lower::validate_switch_keys(cases, None, n.start)
                            {
                                bail!("{msg}");
                            }
                            for &(_, target) in cases {
                                ensure!(parents.contains_key(&target), "missing switch target");
                            }
                            // Dispatch instructions write scratch GPRs (e.g. table base / offset)
                            // after reading the selector; propagate those clobbers to successors.
                            clobbered |= *clobbered_mask;
                        }
                        Exit::Return(Some(v)) => {
                            let v = *v;
                            let (ret_slot, _) = check_use(v, &dom, &definitions)?;
                            ensure!(
                                !matches!(v, Use::Def(id) if void_call_def_ids.contains(&id)),
                                "use of void call result"
                            );
                            let gpr_live =
                                !matches!(state[0], Use::Input(_)) && (clobbered & 1) == 0;
                            let xmm_live = !matches!(
                                state[super::super::stack::XMM_BASE as usize],
                                Use::Input(_)
                            ) && (xmm_clobbered & 1) == 0;
                            let gpr_consumed =
                                matches!(state[0], Use::Def(id) if used_defs.contains(&id));
                            let ok_gpr = gpr_live && v == state[0] && ret_slot == Slot(0);
                            let ok_xmm = xmm_live
                                && (!gpr_live || gpr_consumed)
                                && v == state[super::super::stack::XMM_BASE as usize]
                                && ret_slot == Slot(super::super::stack::XMM_BASE);
                            ensure!(
                                matches!(v, Use::Def(_)) && (ok_gpr || ok_xmm),
                                "invalid exit observation"
                            );
                        }
                        Exit::Return(None) => {
                            let gpr_live =
                                !matches!(state[0], Use::Input(_)) && (clobbered & 1) == 0;
                            let xmm_live = !matches!(
                                state[super::super::stack::XMM_BASE as usize],
                                Use::Input(_)
                            ) && (xmm_clobbered & 1) == 0;
                            ensure!(!gpr_live && !xmm_live, "missing exit observation");
                        }
                        Exit::NoReturn => ensure!(
                            n.body.last().is_some_and(|a| matches!(
                                a.expr,
                                Op::AbiCall { noreturn: true, .. }
                            )),
                            "invalid noreturn exit"
                        ),
                        Exit::Trap => ensure!(
                            n.end.len >= 2 && n.body.last().is_none_or(|a| a.source.va < n.end.va),
                            "invalid trap exit"
                        ),
                        _ => (),
                    }
                    Ok(())
                })(),
                n.end.va,
            )?;
            memory.insert(n.start, stack);
            outputs.insert(n.start, state);
            clobbered_out.insert(n.start, clobbered);
            xmm_clobbered_out.insert(n.start, xmm_clobbered);
            remainder_unknown_out.insert(n.start, remainder_unknown || quotient_in_block);
            zf_out.insert(n.start, zf);
            index.insert(n.start, i);
        }
        self.validate_bounded_reads_and_division()?;
        self.validate_call()?;
        mem_validate::validate_loops(&self.nodes, &cycles, &index, &outputs, &definitions)?;
        Ok(())
    }
}

fn cmp64_operands(expr: Op<Use>) -> Option<(Use, Use)> {
    match expr {
        Op::Equal64(a, b)
        | Op::SignedLt64(a, b)
        | Op::SignedLe64(a, b)
        | Op::UnsignedLt64(a, b)
        | Op::UnsignedLe64(a, b)
        | Op::SubSignLtZero64(a, b) => Some((a, b)),
        _ => None,
    }
}

fn cmp32_operands(expr: Op<Use>) -> Option<(Use, Use)> {
    match expr {
        Op::Equal32(a, b)
        | Op::SignedLt32(a, b)
        | Op::SignedLe32(a, b)
        | Op::UnsignedLt32(a, b)
        | Op::UnsignedLe32(a, b)
        | Op::SubSignLtZero32(a, b) => Some((a, b)),
        _ => None,
    }
}

fn test64_operands(expr: Op<Use>) -> Option<(Use, Use)> {
    match expr {
        Op::Test64(a, b) => Some((a, b)),
        Op::SignLtZero64(a) => Some((a, a)),
        _ => None,
    }
}

fn test32_operands(expr: Op<Use>) -> Option<(Use, Use)> {
    match expr {
        Op::Test32(a, b) => Some((a, b)),
        Op::SignLtZero32(a) => Some((a, a)),
        _ => None,
    }
}

/// Unwrap an in-place biased switch selector (`sub reg, base_key` / `add reg, -base_key`)
/// when `jt.base_key != 0`, recovering the pre-bias `Use` and ensuring case keys carry
/// the exact `base_key` offset. Searches both the dispatch block `body` and dominating
/// prior `nodes`, walking through lossless 32/64-bit copy/zero-extend moves only.
/// Strictly requires `bound_bias_va` match when `base_key != 0`.
#[allow(clippy::too_many_arguments)]
pub(in crate::semantics::flow) fn unwrap_biased_switch(
    graph: &crate::structure::Structure,
    branch_va: u64,
    dominators: &Set<u64>,
    prior_nodes: &[super::Node],
    body: &[super::Assign],
    selector: Use,
    cases: &[(u32, u64)],
    bound_bias_va: Option<u64>,
    already_pre_bias: bool,
) -> Result<(Use, Vec<(u32, u64)>)> {
    if already_pre_bias {
        return Ok((selector, cases.to_vec()));
    }
    let Some(jt) = graph.jump_tables.iter().find(|t| t.branch_va == branch_va) else {
        return Ok((selector, cases.to_vec()));
    };
    if jt.base_key == 0 {
        return Ok((selector, cases.to_vec()));
    }
    let Some(bias_va) = bound_bias_va else {
        bail!(
            "biased switch missing bound_bias_va for base_key {}",
            jt.base_key
        );
    };
    let Some(&(first_key, _)) = cases.first() else {
        bail!("empty biased switch cases");
    };
    let shifted_cases = if first_key == 0 {
        let mut out = Vec::with_capacity(cases.len());
        for &(k, target) in cases {
            let sk = jt
                .base_key
                .checked_add(k)
                .context("biased switch key overflow")?;
            out.push((sk, target));
        }
        out
    } else if first_key == jt.base_key {
        cases.to_vec()
    } else {
        bail!(
            "biased switch first key {first_key} disagrees with base_key {}",
            jt.base_key
        );
    };
    let find_assign = |id: usize| -> Option<&super::Assign> {
        if let Some(a) = body.iter().find(|a| a.output.id == id) {
            return Some(a);
        }
        for n in prior_nodes {
            if dominators.contains(&n.start)
                && let Some(a) = n.body.iter().find(|a| a.output.id == id)
            {
                return Some(a);
            }
        }
        None
    };
    let mut cur = selector;
    for _ in 0..8 {
        let Use::Def(sel_id) = cur else {
            bail!(
                "cannot unwrap biased switch selector for base_key {}",
                jt.base_key
            );
        };
        let Some(assign) = find_assign(sel_id) else {
            bail!("biased switch selector definition does not dominate dispatch block");
        };
        if assign.source.va == bias_va {
            match assign.expr {
                Op::SubImmediate(pre, k) if k == jt.base_key => return Ok((pre, shifted_cases)),
                Op::SubImm64(pre, k) if k == u64::from(jt.base_key) => {
                    return Ok((pre, shifted_cases));
                }
                Op::AddImmediate(pre, k) if k.wrapping_neg() == jt.base_key => {
                    return Ok((pre, shifted_cases));
                }
                Op::AddImm64(pre, k) if k.wrapping_neg() == u64::from(jt.base_key) => {
                    return Ok((pre, shifted_cases));
                }
                _ => bail!(
                    "biased switch op at {bias_va:#x} does not match base_key {}",
                    jt.base_key
                ),
            }
        }
        match assign.expr {
            Op::Copy32(inner) | Op::Move64(inner) | Op::CopyWide(inner) => {
                cur = inner;
            }
            _ => bail!(
                "cannot unwrap biased switch selector op for base_key {}",
                jt.base_key
            ),
        }
    }
    bail!(
        "biased switch selector unwrap depth exceeded for base_key {}",
        jt.base_key
    )
}

// Shared `mem2reg` stack-slot Phi emitter used by all three SSA builders.
#[allow(clippy::too_many_arguments)]
pub(in crate::semantics::flow) fn emit_stack_phis(
    start: u64,
    preds: &Set<u64>,
    promotable: &Map<u8, super::super::stack::SlotAccess>,
    stack_written: &Map<u64, Set<u8>>,
    outputs: &Map<u64, [Use; COUNT]>,
    memory: &Map<u64, Slots>,
    state: &mut [Use; COUNT],
    stack: &mut Slots,
    bindings: &mut Vec<Binding>,
    mut used_defs: Option<&mut Set<usize>>,
    phis: &mut Vec<super::Phi>,
) -> Result<()> {
    if !stack.is_clean() || preds.is_empty() {
        return Ok(());
    }
    for (&slot_u8, &acc) in promotable {
        let s = Slot(slot_u8);
        if !preds
            .iter()
            .all(|p| memory[p].has_exact(acc.offset, acc.width))
        {
            continue;
        }
        let slot_idx = slot_u8 as usize;
        let incoming: Map<_, _> = preds.iter().map(|p| (*p, outputs[p][slot_idx])).collect();
        let Some(&first) = incoming.values().next() else {
            continue;
        };
        let carried = stack_written
            .get(&start)
            .is_some_and(|set| set.contains(&slot_u8));
        if !carried && incoming.values().all(|v| *v == first) {
            state[slot_idx] = first;
            continue;
        }
        let expected_ty = match acc.ty_kind {
            super::super::stack::SlotTypeKind::Word32 => Type::Word32,
            super::super::stack::SlotTypeKind::Wide64 => Type::Wide64,
            super::super::stack::SlotTypeKind::Float32 => Type::Float32,
            super::super::stack::SlotTypeKind::Float64 => Type::Float64,
        };
        let compatible = incoming.values().all(|v| match *v {
            Use::Def(id) => {
                let t = bindings[id].ty;
                t == expected_ty
                    || (expected_ty == Type::Wide64 && matches!(t, Type::Word32 | Type::Wide64))
            }
            Use::Input(_) => false,
        });
        if !compatible {
            continue;
        }
        let output = Binding {
            id: bindings.len(),
            slot: s,
            ty: expected_ty,
        };
        state[slot_idx] = Use::Def(output.id);
        stack.seed_phi(acc.offset, acc.width, output.id);
        bindings.push(output);
        if let Some(used) = used_defs.as_deref_mut() {
            for v in incoming.values() {
                if let Use::Def(id) = *v {
                    used.insert(id);
                }
            }
        }
        phis.push(super::Phi { output, incoming });
    }
    Ok(())
}

// A value written before a loop is invariant only if no path around the
// back edge can change its storage or the stack base.
// Promoted non-escaped, uniform-width, non-overlapping stack slots may be
// mutated inside a natural loop because their header `Phi` captures the
// loop-carried state and zero-iteration exit value.
pub(in crate::semantics::flow) fn check_loop_write(
    cycles: &[cycle::Cycle],
    start: u64,
    raw: Op<Slot>,
    slot: Slot,
    promotable: &Map<u8, super::super::stack::SlotAccess>,
) -> Result<()> {
    let in_loop = cycles.iter().any(|c| c.members.contains(&start));
    if in_loop {
        let promoted_ok = match raw {
            Op::Store32 { offset, .. }
            | Op::StoreImm32 { offset, .. }
            | Op::StackRmw32 { offset, .. }
            | Op::StackRmwImm32 { offset, .. }
            | Op::Store64 { offset, .. }
            | Op::StoreImm64 { offset, .. } => {
                super::super::stack::slot(offset).is_some_and(|s| promotable.contains_key(&s.0))
            }
            _ => false,
        };
        ensure!(
            !(slot == Slot(4)
                || (!promoted_ok
                    && matches!(
                        raw,
                        Op::Store32 { .. }
                            | Op::Store64 { .. }
                            | Op::StoreImm32 { .. }
                            | Op::StoreImm64 { .. }
                            | Op::StackRmw32 { .. }
                            | Op::StackRmwImm32 { .. }
                            | Op::StackRmw64 { .. }
                            | Op::FloatStoreStack { .. }
                            | Op::ZeroFillStack16 { .. }
                            | Op::PushArg { .. }
                            | Op::Frame { .. }
                    ))),
            "stack mutation inside loop"
        );
        ensure!(
            !super::super::stack::is_xmm(slot),
            "unsupported XMM write in loop"
        );
    }
    Ok(())
}
