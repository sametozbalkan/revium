//! Closed-region SSA `Program` builder.
use super::super::{
    Op, Slot, Trace,
    ir::ZF,
    stack::{COUNT, Slots},
};
use super::{
    Assign, Binding, Exit, FlowBudget, Node, Phi, Program, Type, Use, calls, cycle, diagnostics,
    infer, intersection, switch_lower, validate::check_loop_write,
};
use crate::structure::{Kind, Structure};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

impl Program {
    pub(in crate::semantics::flow) fn build(
        graph: &Structure,
        traces: &Map<u64, Trace>,
    ) -> Result<Self> {
        Self::build_with_budget_cancellable(graph, traces, FlowBudget::default(), &|| false)
    }

    pub(in crate::semantics::flow) fn build_with_budget_cancellable(
        graph: &Structure,
        traces: &Map<u64, Trace>,
        budget: FlowBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        let budget = budget.clamped();
        if cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        ensure!(
            graph.blocks.len() <= budget.max_blocks && graph.lines.len() <= budget.max_insns,
            "region exceeds {} blocks or {} instructions",
            budget.max_blocks,
            budget.max_insns
        );
        ensure!(
            !graph.local_only,
            "local listing only, callees not expanded"
        );
        if let Some(&gap_va) = graph.gaps.keys().next() {
            return Err(diagnostics::stop_at(gap_va, "missing target"));
        }
        let calls = calls::identify(graph, traces)?;
        let by_site: Map<_, _> = calls.iter().map(|c| (c.site.va, c)).collect();
        let by_target: Map<_, _> = calls.iter().map(|c| (c.target, c)).collect();
        let mut parents: Map<_, Set<u64>> =
            graph.blocks.iter().map(|b| (b.start, Set::new())).collect();
        let mut children = Map::new();
        let mut switches: Map<u64, (switch_lower::LoweredSwitch, bool)> = Map::new();
        for (block_idx, b) in graph.blocks.iter().enumerate() {
            if block_idx % 64 == 0 && cancelled() {
                return Err(diagnostics::stop_no_site("analysis cancelled"));
            }
            let t = traces
                .get(&b.start)
                .ok_or_else(|| diagnostics::stop_at(b.start, "trace missing"))?;
            if !t.valid() {
                return Err(diagnostics::stop_at(b.start, "invalid trace"));
            }
            let last = t
                .steps
                .last()
                .ok_or_else(|| diagnostics::stop_at(b.start, "empty trace"))?;
            let block_vas: Vec<u64> = graph
                .lines
                .range(b.start..=b.last)
                .map(|(&va, _)| va)
                .collect();
            let sw = if !graph.jump_tables.is_empty() {
                switch_lower::match_block_switch(
                    graph,
                    b.start,
                    &block_vas,
                    budget.max_jump_table_cases,
                )
            } else {
                None
            };
            if let Some(sw) = sw {
                let edges = graph
                    .outgoing(b.last)
                    .filter(|e| e.kind != Kind::Data)
                    .map(|e| (e.kind, e.to))
                    .collect::<Vec<_>>();
                let case_targets: Set<u64> = sw.cases.iter().map(|&(_, dst)| dst).collect();
                let mut allowed = case_targets.clone();
                allowed.insert(sw.default);
                if edges
                    .iter()
                    .any(|&(k, to)| k != Kind::Jump || to.is_none_or(|dst| !allowed.contains(&dst)))
                    || !case_targets
                        .iter()
                        .all(|&dst| edges.contains(&(Kind::Jump, Some(dst))))
                {
                    return Err(diagnostics::stop_at(
                        b.last,
                        "switch edges disagree with verified jump table",
                    ));
                }
                let default_edge = edges.contains(&(Kind::Jump, Some(sw.default)))
                    && !case_targets.contains(&sw.default);
                let mut targets = Vec::with_capacity(sw.cases.len() + usize::from(default_edge));
                for &(_, dst) in &sw.cases {
                    if !targets.contains(&dst) {
                        targets.push(dst);
                    }
                }
                if default_edge && !targets.contains(&sw.default) {
                    targets.push(sw.default);
                }
                for &va in &targets {
                    parents
                        .get_mut(&va)
                        .ok_or_else(|| diagnostics::stop_at(b.last, "target is not a leader"))?
                        .insert(b.start);
                }
                children.insert(b.start, targets);
                switches.insert(b.start, (sw, default_edge));
                continue;
            }
            if matches!(last.raw, Op::Opaque(_)) {
                return Err(diagnostics::stop_at(
                    last.source.va,
                    format!("opaque effect at {:#x}", last.source.va),
                ));
            }
            let edges = graph
                .outgoing(b.last)
                .filter(|e| e.kind != Kind::Data)
                .map(|e| (e.kind, e.to))
                .collect::<Vec<_>>();
            let call = by_site.get(&b.last);
            let expected = match last.raw {
                Op::DirectCall(target) => vec![
                    (Kind::Call, Some(target)),
                    (
                        Kind::Next,
                        Some(
                            call.ok_or_else(|| diagnostics::stop_at(b.last, "unproven call"))?
                                .resume,
                        ),
                    ),
                ],
                Op::Return => vec![],
                Op::Jump(v) => vec![(Kind::Jump, Some(v))],
                Op::Branch { taken, other, .. }
                | Op::CarryBranch { taken, other, .. }
                | Op::FloatCmpBranch { taken, other, .. }
                | Op::BorrowBranch { taken, other, .. }
                | Op::OverflowBranch { taken, other, .. }
                | Op::ResultBranch { taken, other, .. }
                | Op::ResultBranch64 { taken, other, .. }
                | Op::SignBranch64 { taken, other, .. } => {
                    if taken == other {
                        return Err(diagnostics::stop_at(
                            last.source.va,
                            "both guarded edges target the same block",
                        ));
                    }
                    vec![(Kind::Taken, Some(taken)), (Kind::Next, Some(other))]
                }
                _ => vec![(Kind::Next, b.last.checked_add(last.source.len as u64))],
            };
            if !(expected.len() == edges.len() && expected.iter().all(|pair| edges.contains(pair)))
            {
                return Err(diagnostics::stop_at(
                    b.last,
                    "control edges disagree with block terminator",
                ));
            }
            // The listing retains the call and fall-through edges. The value
            // schedule follows the leaf first and resumes at its unique return.
            let expected = if let Some(c) = call {
                vec![(Kind::Call, Some(c.target))]
            } else if let Some(c) = by_target.get(&b.start) {
                vec![(Kind::Next, Some(c.resume))]
            } else {
                expected
            };
            let mut targets = vec![];
            for (_, dst) in expected {
                let va =
                    dst.ok_or_else(|| diagnostics::stop_at(b.last, "unresolved destination"))?;
                parents
                    .get_mut(&va)
                    .ok_or_else(|| diagnostics::stop_at(b.last, "target is not a leader"))?
                    .insert(b.start);
                targets.push(va);
            }
            children.insert(b.start, targets);
        }
        if !parents.get(&graph.root).is_some_and(Set::is_empty) {
            return Err(diagnostics::stop_at(graph.root, "cycle at entry"));
        }
        let cycles =
            cycle::schedule_cancellable(&mut parents, graph.root, budget.max_blocks, cancelled)?;
        let mut written = Map::<u64, Set<u8>>::new();
        for c in &cycles {
            let slots = written.entry(c.header).or_default();
            for start in &c.members {
                let sw = switches.get(start).map(|(s, _)| s);
                for s in &traces[start].steps {
                    if sw.is_some_and(|sw| sw.dispatch_vas.contains(&s.source.va)) {
                        continue;
                    }
                    if let Some(r) = s.destination {
                        slots.insert(r.0);
                    }
                    if matches!(s.raw, Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..)) {
                        slots.insert(2);
                    }
                }
                if let Some(s) = sw {
                    for bit in 0..16u8 {
                        if (s.clobbered_regs & (1u16 << bit)) != 0 {
                            slots.insert(bit);
                        }
                    }
                }
            }
        }
        let mut escaped_all = false;
        let mut escaped_min_offset: Option<i32> = None;
        for t in traces.values() {
            for s in &t.steps {
                if let Op::StackAddr { offset } = s.raw {
                    escaped_min_offset =
                        Some(escaped_min_offset.map_or(offset, |cur| cur.min(offset)));
                }
                let mut reads_rsp = false;
                s.raw.map(|r| reads_rsp |= r == Slot(4));
                if reads_rsp || s.destination == Some(Slot(4)) {
                    escaped_all = true;
                }
            }
        }
        let promotable = super::super::stack::promotable_slots(
            traces.values().flat_map(|t| t.steps.iter().map(|s| s.raw)),
            escaped_all,
            escaped_min_offset,
        );
        let mut todo = Set::from([graph.root]);
        let mut nodes = vec![];
        let mut index = Map::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut memory = Map::new();
        let mut bindings = Vec::<Binding>::new();
        let mut used_defs = Set::<usize>::new();
        let mut visited_steps = 0usize;
        while let Some(start) = todo.pop_first() {
            if visited_steps.is_multiple_of(64) && cancelled() {
                return Err(diagnostics::stop_no_site("analysis cancelled"));
            }
            visited_steps += 1;
            let preds = &parents[&start];
            let mut dominators = intersection(preds, &nodes, &index)?;
            dominators.insert(start);
            let mut state: [Use; COUNT] = std::array::from_fn(|i| Use::Input(Slot(i as u8)));
            let mut stack = Slots::merge(preds.iter().map(|p| &memory[p]));
            if let Some(first) = preds.first() {
                state[17..].copy_from_slice(&outputs[first][17..]);
                if preds.len() > 1 {
                    for x in 0..16usize {
                        let slot = super::super::stack::XMM_BASE as usize + x;
                        let first_val = outputs[first][slot];
                        if preds.iter().any(|p| outputs[p][slot] != first_val) {
                            return Err(diagnostics::stop_at(
                                start,
                                "unsupported divergent XMM register merge",
                            ));
                        }
                    }
                }
            }
            let mut phis = vec![];
            let carried = |i: usize| written.get(&start).is_some_and(|s| s.contains(&(i as u8)));
            let remainder_unknown = preds.iter().any(|va| {
                traces[va]
                    .steps
                    .iter()
                    .any(|s| matches!(s.raw, Op::Quotient32(..)))
            });
            for (i, value) in state.iter_mut().enumerate().take(16) {
                if i == 2 && remainder_unknown {
                    continue;
                }
                let incoming: Map<_, _> = preds.iter().map(|p| (*p, outputs[p][i])).collect();
                let Some(&first) = incoming.values().next() else {
                    continue;
                };
                if !carried(i) && incoming.values().all(|v| *v == first) {
                    *value = first;
                    continue;
                }
                let ty = |v: &Use| match v {
                    Use::Input(_) => Type::Word32,
                    Use::Def(id) => bindings[*id].ty,
                };
                let chosen = ty(&first);
                let final_ty = if incoming.values().all(|v| ty(v) == chosen) {
                    chosen
                } else if incoming
                    .values()
                    .all(|v| matches!(ty(v), Type::Word32 | Type::Wide64))
                {
                    Type::Wide64
                } else {
                    return Err(diagnostics::stop_at(start, "incompatible join types"));
                };
                if written.contains_key(&start) && !matches!(final_ty, Type::Word32 | Type::Wide64)
                {
                    return Err(diagnostics::stop_at(
                        start,
                        "unsupported address recurrence",
                    ));
                }
                let output = Binding {
                    id: bindings.len(),
                    slot: Slot(i as u8),
                    ty: final_ty,
                };
                *value = Use::Def(output.id);
                bindings.push(output);
                for v in incoming.values() {
                    if let Use::Def(id) = *v {
                        used_defs.insert(id);
                    }
                }
                phis.push(Phi { output, incoming });
            }
            super::validate::emit_stack_phis(
                start,
                preds,
                &promotable,
                &written,
                &outputs,
                &memory,
                &mut state,
                &mut stack,
                &mut bindings,
                Some(&mut used_defs),
                &mut phis,
            )?;
            let mut flag = None;
            let mut flag_is_bt = false;
            let mut flag_is_fp = false;
            let mut flag_fp_expr: Option<Op<Use>> = None;
            let mut body: Vec<Assign> = vec![];
            let mut marker = None;
            let mut frame = vec![];
            let mut padding = vec![];
            let trace = &traces[&start];
            let sw = switches.get(&start);
            let end = sw.map(|(s, _)| s.source).unwrap_or(
                trace
                    .steps
                    .last()
                    .ok_or_else(|| diagnostics::stop_at(start, "missing terminator"))?
                    .source,
            );
            let mut exit = None;
            for step in &trace.steps {
                if sw.is_some_and(|(s, _)| s.dispatch_vas.contains(&step.source.va)) {
                    continue;
                }
                diagnostics::at_site(
                    (|| -> Result<()> {
                        match step.raw {
                            Op::Frame {
                                action,
                                after,
                                closed,
                                ..
                            } => {
                                ensure!(
                                    closed && (graph.blocks.len() == 1 || !calls.is_empty()),
                                    "frame evidence only at {:#x}",
                                    step.source.va
                                );
                                frame.push((step.source, action, after));
                            }
                            Op::Padding => padding.push(step.source),
                            Op::EntryMarker => {
                                ensure!(
                                    graph.functions.contains_key(&step.source.va),
                                    "unexpected entry"
                                );
                                marker = Some(step.source);
                            }
                            Op::BorrowBranch {
                                word,
                                taken,
                                other,
                                on_borrow: on_true,
                            }
                            | Op::ResultBranch {
                                word,
                                taken,
                                other,
                                on_equal: on_true,
                            }
                            | Op::ResultBranch64 {
                                word,
                                taken,
                                other,
                                on_equal: on_true,
                            }
                            | Op::SignBranch64 {
                                word,
                                taken,
                                other,
                                on_negative: on_true,
                            } => {
                                let expr = match step.raw {
                                    Op::BorrowBranch { .. } => {
                                        let Some(Op::Sub32(x, y)) = body.last().map(|a| a.expr)
                                        else {
                                            bail!("missing subtraction")
                                        };
                                        Op::Borrow32(state[word.0 as usize], x, y)
                                    }
                                    Op::ResultBranch64 { .. } => {
                                        Op::EqualImm64(state[word.0 as usize], 0)
                                    }
                                    Op::SignBranch64 { .. } => {
                                        Op::SignLtZero64(state[word.0 as usize])
                                    }
                                    _ => Op::IsZero(state[word.0 as usize]),
                                };
                                exit = Some(emit_bool_branch(
                                    expr,
                                    step.source,
                                    on_true,
                                    taken,
                                    other,
                                    &mut bindings,
                                    &mut body,
                                ));
                            }
                            Op::OverflowBranch {
                                taken,
                                other,
                                on_overflow,
                                ..
                            } => {
                                let Some(Op::Mul64(a, b)) = body.last().map(|a| a.expr) else {
                                    bail!("missing multiplication")
                                };
                                exit = Some(emit_bool_branch(
                                    Op::MulOverflow64(a, b),
                                    step.source,
                                    on_overflow,
                                    taken,
                                    other,
                                    &mut bindings,
                                    &mut body,
                                ));
                            }
                            Op::CmpBranch { .. } => {
                                bail!("derived comparison branch requires ABI builder")
                            }
                            Op::CarryBranch {
                                taken,
                                other,
                                on_carry,
                                ..
                            } => {
                                ensure!(flag_is_bt, "carry branch requires bit test");
                                let (yes, no) = if on_carry {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If {
                                    condition: flag.context("unknown carry flag")?,
                                    yes,
                                    no,
                                });
                            }
                            Op::FloatCmpBranch {
                                pred,
                                taken,
                                other,
                                on_true,
                                ..
                            } => {
                                ensure!(flag_is_fp, "float branch requires ucomi comparison");
                                let rewrite = match (flag, flag_fp_expr) {
                                    (
                                        Some(Use::Def(fid)),
                                        Some(Op::FloatCmp32 {
                                            pred: p, lhs, rhs, ..
                                        }),
                                    ) if p != pred => {
                                        Some((fid, Op::FloatCmp32 { pred, lhs, rhs }))
                                    }
                                    (
                                        Some(Use::Def(fid)),
                                        Some(Op::FloatCmp64 {
                                            pred: p, lhs, rhs, ..
                                        }),
                                    ) if p != pred => {
                                        Some((fid, Op::FloatCmp64 { pred, lhs, rhs }))
                                    }
                                    (
                                        Some(Use::Def(fid)),
                                        Some(Op::FloatCmpConst32 {
                                            pred: p,
                                            lhs,
                                            span,
                                            bits,
                                        }),
                                    ) if p != pred => Some((
                                        fid,
                                        Op::FloatCmpConst32 {
                                            pred,
                                            lhs,
                                            span,
                                            bits,
                                        },
                                    )),
                                    (
                                        Some(Use::Def(fid)),
                                        Some(Op::FloatCmpConst64 {
                                            pred: p,
                                            lhs,
                                            span,
                                            bits,
                                        }),
                                    ) if p != pred => Some((
                                        fid,
                                        Op::FloatCmpConst64 {
                                            pred,
                                            lhs,
                                            span,
                                            bits,
                                        },
                                    )),
                                    _ => None,
                                };
                                let condition = if let Some((fid, new_expr)) = rewrite {
                                    let in_place = if !used_defs.contains(&fid) {
                                        body.iter().position(|a| a.output.id == fid)
                                    } else {
                                        None
                                    };
                                    if let Some(idx) = in_place {
                                        body[idx].expr = new_expr;
                                        flag_fp_expr = Some(new_expr);
                                        Use::Def(fid)
                                    } else {
                                        let output = Binding {
                                            id: bindings.len(),
                                            slot: ZF,
                                            ty: Type::Bool,
                                        };
                                        bindings.push(output);
                                        body.push(Assign {
                                            output,
                                            source: step.source,
                                            expr: new_expr,
                                        });
                                        Use::Def(output.id)
                                    }
                                } else {
                                    flag.context("unknown float flag")?
                                };
                                if let Use::Def(id) = condition {
                                    used_defs.insert(id);
                                }
                                let (yes, no) = if on_true {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If { condition, yes, no });
                            }
                            Op::Branch {
                                taken,
                                other,
                                on_equal,
                                ..
                            } => {
                                ensure!(
                                    !flag_is_bt && !flag_is_fp,
                                    "integer branch cannot consume bit test or float flags"
                                );
                                let (yes, no) = if on_equal {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If {
                                    condition: flag.context("unknown zero flag")?,
                                    yes,
                                    no,
                                });
                            }
                            Op::DirectCall(target) => exit = Some(Exit::Next(target)),
                            Op::Return => {
                                let gpr_live = !matches!(state[0], Use::Input(_));
                                let xmm_live = !matches!(
                                    state[super::super::stack::XMM_BASE as usize],
                                    Use::Input(_)
                                );
                                let gpr_consumed =
                                    matches!(state[0], Use::Def(id) if used_defs.contains(&id));
                                exit = Some(if let Some(c) = by_target.get(&start) {
                                    Exit::Next(c.resume)
                                } else if xmm_live && (!gpr_live || gpr_consumed) {
                                    Exit::Return(Some(
                                        state[super::super::stack::XMM_BASE as usize],
                                    ))
                                } else if gpr_live {
                                    Exit::Return(Some(state[0]))
                                } else {
                                    Exit::Return(None)
                                })
                            }
                            Op::Jump(va) => exit = Some(Exit::Next(va)),
                            Op::Opaque(_) => bail!("opaque path"),
                            raw => {
                                let slot = step.destination.context("missing output")?;
                                let raw = match raw {
                                    Op::StackInput { offset, width } => {
                                        let (base, _) = stack
                                            .load(offset, width)
                                            .context("no common stack definition")?;
                                        let source = super::super::stack::slot(base)
                                            .context("invalid stack offset")?;
                                        if super::super::stack::is_xmm(slot) {
                                            Op::FloatReloadStack {
                                                offset,
                                                base,
                                                source,
                                                double: width == super::super::Width::Qword,
                                            }
                                        } else {
                                            Op::Reload {
                                                offset,
                                                width,
                                                base,
                                                source,
                                            }
                                        }
                                    }
                                    other => other,
                                };
                                check_loop_write(&cycles, start, raw, slot, &promotable)?;
                                ensure!(
                                    stack.accept_ssa(raw, Some(slot), bindings.len()),
                                    "ambiguous stack access"
                                );
                                if raw.is_memory_write()
                                    && super::super::stack::stack_access_of(raw).is_none()
                                {
                                    if escaped_all {
                                        stack.invalidate_all();
                                    } else if let Some(min_off) = escaped_min_offset {
                                        stack.invalidate_from(min_off);
                                    }
                                }
                                let mut valid = true;
                                let expr = raw.map(|s| {
                                    if s == ZF
                                        && matches!(
                                            raw,
                                            Op::Select32(..)
                                                | Op::Select64(..)
                                                | Op::SelectPred32 { .. }
                                                | Op::SetByte { .. }
                                                | Op::BorrowMask64(..)
                                        )
                                    {
                                        return flag.unwrap_or_else(|| {
                                            valid = false;
                                            Use::Input(s)
                                        });
                                    }
                                    state.get(s.0 as usize).copied().unwrap_or_else(|| {
                                        valid = false;
                                        Use::Input(s)
                                    })
                                });
                                ensure!(valid, "unknown register");
                                let expr = if let Op::ScaleRemainder(q, k) = expr {
                                    let Some(Op::Quotient32(x, _, y)) = body.last().map(|a| a.expr)
                                    else {
                                        bail!("missing division")
                                    };
                                    Op::ScaledRemainder32(q, x, y, k)
                                } else {
                                    expr
                                };
                                let output = Binding {
                                    id: bindings.len(),
                                    slot,
                                    ty: infer(expr)?,
                                };
                                let value = Use::Def(output.id);
                                if raw.flags_unknown() {
                                    flag = None;
                                    flag_is_bt = false;
                                    flag_is_fp = false;
                                    flag_fp_expr = None;
                                }
                                if slot == ZF {
                                    flag = Some(value);
                                    flag_is_bt = raw.is_bit_test();
                                    flag_is_fp = raw.is_float_cmp();
                                    flag_fp_expr = flag_is_fp.then_some(expr);
                                } else {
                                    *state
                                        .get_mut(slot.0 as usize)
                                        .context("invalid destination")? = value;
                                }
                                bindings.push(output);
                                expr.map(|v| {
                                    if let Use::Def(id) = v {
                                        used_defs.insert(id);
                                    }
                                });
                                body.push(Assign {
                                    output,
                                    source: step.source,
                                    expr,
                                });
                            }
                        }
                        Ok(())
                    })(),
                    step.source.va,
                )?;
            }
            let exit = if let Some((s, default_edge)) = sw {
                ensure!(s.selector_reg.0 < 16, "invalid switch selector register");
                let raw_selector = state[s.selector_reg.0 as usize];
                let (selector, cases) = super::validate::unwrap_biased_switch(
                    graph,
                    s.source.va,
                    &dominators,
                    &nodes,
                    &body,
                    raw_selector,
                    &s.cases,
                    s.bound_bias_va,
                    s.already_pre_bias,
                )?;
                if let Use::Def(id) = selector {
                    used_defs.insert(id);
                }
                if s.clobbers_flags {
                    flag = None;
                    flag_is_bt = false;
                    flag_is_fp = false;
                    flag_fp_expr = None;
                }
                let _ = (flag, flag_is_bt, flag_is_fp, flag_fp_expr);
                Exit::Switch {
                    selector,
                    default: s.default,
                    cases,
                    table: s.table,
                    source: s.source,
                    clobbered_mask: s.clobbered_regs,
                    default_edge: *default_edge,
                }
            } else {
                exit.or_else(|| children[&start].first().copied().map(Exit::Next))
                    .ok_or_else(|| diagnostics::stop_at(end.va, "missing exit"))?
            };
            memory.insert(start, stack);
            outputs.insert(start, state);
            index.insert(start, nodes.len());
            nodes.push(Node {
                padding,
                frame,
                marker,
                start,
                dominators,
                phis,
                body,
                exit,
                end,
            });
            for next in &children[&start] {
                if !index.contains_key(next) && parents[next].iter().all(|p| index.contains_key(p))
                {
                    todo.insert(*next);
                }
            }
        }
        if nodes.len() != parents.len() {
            let missing = parents.keys().find(|va| !index.contains_key(*va)).copied();
            return Err(match missing {
                Some(va) => diagnostics::stop_at(va, "cycle or disconnected region"),
                None => diagnostics::stop_no_site("cycle or disconnected region"),
            });
        }
        for c in &cycles {
            for phi in &mut nodes[index[&c.header]].phis {
                for &latch in &c.latches {
                    phi.incoming
                        .insert(latch, outputs[&latch][phi.output.slot.0 as usize]);
                }
            }
        }
        let mut calls = calls.into_iter();
        let result = Self {
            nodes,
            call: calls.next(),
            extra_calls: calls.collect(),
            ro_strings: Map::new(),
        };
        result.validate()?;
        if !switches.is_empty() {
            let block_starts: Set<u64> = result.nodes.iter().map(|n| n.start).collect();
            for n in &result.nodes {
                if let Exit::Switch {
                    default,
                    cases,
                    table,
                    source,
                    ..
                } = &n.exit
                {
                    switch_lower::validate_switch_exit(
                        graph,
                        n.start,
                        *default,
                        cases,
                        *table,
                        *source,
                        &block_starts,
                        budget.max_jump_table_cases,
                    )?;
                }
            }
        }
        Ok(result)
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_bool_branch(
    expr: Op<Use>,
    source: super::super::Span,
    on_true: bool,
    taken: u64,
    other: u64,
    bindings: &mut Vec<Binding>,
    body: &mut Vec<Assign>,
) -> Exit {
    let output = Binding {
        id: bindings.len(),
        slot: ZF,
        ty: Type::Bool,
    };
    let condition = Use::Def(output.id);
    bindings.push(output);
    body.push(Assign {
        output,
        source,
        expr,
    });
    let (yes, no) = if on_true {
        (taken, other)
    } else {
        (other, taken)
    };
    Exit::If { condition, yes, no }
}
