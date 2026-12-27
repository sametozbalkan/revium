//! Bridge R4.17 verified `CallSummary` records into closed `Flow`/`Program`
//! SSA when legacy straight-line leaf expansion cannot apply (e.g. shared
//! callees, nested call chains, >4 direct calls, or `local_only` graphs).
//!
//! Strictly fail-closed:
//! - Every direct call in the caller's reachable blocks MUST have
//!   `SummaryStatus::Verified`, a verified return value, and no
//!   `unknown_barrier`.
//! - Non-preserved registers are marked clobbered immediately after each call;
//!   any read of a clobbered register before redefinition fails closed.
//! - Indirect calls, recursion, partial callees, and exhausted budgets stay
//!   `Flow::Partial`.
use super::*;
use crate::Image;
use crate::semantics::{SummaryBudget, SummaryStatus, stack};
use std::collections::VecDeque;

/// Attempt to build a verified `Program` for the caller's own blocks using
/// R4.17 `CallSummary` records for direct calls.
#[allow(dead_code)]
pub(super) fn build_with_summaries(
    image: &Image<'_>,
    graph: &Structure,
    traces: &Map<u64, Trace>,
) -> Result<Program> {
    build_with_summaries_budget_cancellable(image, graph, traces, FlowBudget::default(), &|| false)
}

pub(super) fn build_with_summaries_budget_cancellable(
    image: &Image<'_>,
    graph: &Structure,
    traces: &Map<u64, Trace>,
    budget: FlowBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<Program> {
    let mut no_ret = None;
    let mut no_sum = None;
    build_with_summaries_shared(
        image,
        graph,
        traces,
        budget,
        SummaryBudget::default(),
        None,
        &mut no_ret,
        &mut no_sum,
        cancelled,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_with_summaries_shared(
    image: &Image<'_>,
    graph: &Structure,
    traces: &Map<u64, Trace>,
    budget: FlowBudget,
    summary_budget: SummaryBudget,
    boundaries: Option<&crate::functions::BoundaryIndex>,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Program> {
    let budget = budget.clamped();
    if cancelled() {
        return Err(diagnostics::stop_no_site("analysis cancelled"));
    }
    let has_direct_call = graph.edges.iter().any(|e| e.kind == Kind::Call);
    ensure!(has_direct_call, "no direct calls to summarize");

    // 1. Collect ONLY the caller's intra-function blocks by following
    //    Next / Jump / Taken edges and call continuations (never entering callees).
    let block_map: Map<u64, &crate::structure::Block> =
        graph.blocks.iter().map(|b| (b.start, b)).collect();
    let mut caller_set = Set::new();
    let mut switches: Map<u64, (switch_lower::LoweredSwitch, bool)> = Map::new();
    let mut total_insns = 0usize;
    let mut queue = VecDeque::from([graph.root]);
    while let Some(va) = queue.pop_front() {
        if caller_set.len() % 64 == 0 && cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        if !caller_set.insert(va) {
            continue;
        }
        let b = block_map
            .get(&va)
            .ok_or_else(|| diagnostics::stop_at(va, "missing caller block"))?;
        let t = traces
            .get(&va)
            .ok_or_else(|| diagnostics::stop_at(va, "missing caller trace"))?;
        if !t.valid() {
            return Err(diagnostics::stop_at(va, "invalid caller trace"));
        }
        total_insns += t.steps.len();
        ensure!(
            caller_set.len() <= budget.max_blocks && total_insns <= budget.max_insns,
            "region exceeds {} blocks or {} instructions",
            budget.max_blocks,
            budget.max_insns
        );
        let last = t
            .steps
            .last()
            .ok_or_else(|| diagnostics::stop_at(va, "empty caller trace"))?;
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
            let edges: Vec<_> = graph
                .outgoing(b.last)
                .filter(|e| e.kind != Kind::Data)
                .map(|e| (e.kind, e.to))
                .collect();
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
            queue.push_back(sw.default);
            for &(_, dst) in &sw.cases {
                queue.push_back(dst);
            }
            switches.insert(va, (sw, default_edge));
            continue;
        }
        if matches!(last.raw, Op::Opaque(_)) {
            return Err(diagnostics::stop_at(
                last.source.va,
                format!("opaque effect at {:#x}", last.source.va),
            ));
        }
        let edges: Vec<_> = graph
            .outgoing(b.last)
            .filter(|e| e.kind != Kind::Data)
            .map(|e| (e.kind, e.to))
            .collect();
        match last.raw {
            Op::DirectCall(target) => {
                let resume = last
                    .source
                    .va
                    .checked_add(u64::from(last.source.len))
                    .ok_or_else(|| {
                        diagnostics::stop_at(last.source.va, "call continuation overflow")
                    })?;
                if !(edges.contains(&(Kind::Call, Some(target)))
                    && edges.contains(&(Kind::Next, Some(resume)))
                    && edges.len() == 2)
                {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "call edges disagree with terminator",
                    ));
                }
                queue.push_back(resume);
            }
            Op::Return => {
                if !edges.is_empty() {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "return has outgoing edge",
                    ));
                }
            }
            Op::Jump(dst) => {
                if edges != [(Kind::Jump, Some(dst))] {
                    return Err(diagnostics::stop_at(last.source.va, "bad jump edge"));
                }
                queue.push_back(dst);
            }
            Op::Branch { taken, other, .. }
            | Op::BorrowBranch { taken, other, .. }
            | Op::ResultBranch { taken, other, .. } => {
                if taken == other {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "both guarded edges target the same block",
                    ));
                }
                if !(edges.len() == 2
                    && edges.contains(&(Kind::Taken, Some(taken)))
                    && edges.contains(&(Kind::Next, Some(other))))
                {
                    return Err(diagnostics::stop_at(
                        last.source.va,
                        "branch edges disagree with terminator",
                    ));
                }
                queue.push_back(taken);
                queue.push_back(other);
            }
            _ => {
                let next = b.last.checked_add(u64::from(last.source.len));
                if edges != [(Kind::Next, next)] {
                    return Err(diagnostics::stop_at(b.last, "bad fall-through edge"));
                }
                queue.push_back(
                    next.ok_or_else(|| diagnostics::stop_at(b.last, "unresolved fall-through"))?,
                );
            }
        }
    }
    ensure!(
        caller_set.len() <= budget.max_blocks && total_insns <= budget.max_insns,
        "region exceeds {} blocks or {} instructions",
        budget.max_blocks,
        budget.max_insns
    );
    // Reject unresolved gaps inside the caller's own blocks.
    for &va in &caller_set {
        let b = block_map[&va];
        if let Some((&gap_va, _)) = graph.gaps.range(b.start..=b.last).next() {
            return Err(diagnostics::stop_at(gap_va, "missing target in caller"));
        }
    }

    // 2. Analyze direct calls via R4.17 interprocedural summary engine.
    let ip = match sum_cache.as_deref_mut() {
        Some(sc) => image.analyze_interprocedural_staged(
            Some(revium_core::Va(graph.root)),
            graph.local_only.then_some(graph),
            summary_budget,
            sc,
            boundaries,
            ret_cache,
            cancelled,
        )?,
        None => image.analyze_interprocedural(Some(revium_core::Va(graph.root)), summary_budget)?,
    };
    if cancelled() {
        return Err(diagnostics::stop_no_site("analysis cancelled"));
    }
    let summary_by_callee: Map<u64, _> = ip.summaries.iter().map(|s| (s.callee, s)).collect();
    let mut call_summaries = Map::new();
    for site in &ip.calls {
        if let Some(target) = site.target
            && let Some(&summary) = summary_by_callee.get(&target)
        {
            call_summaries.insert(site.site, summary);
        }
    }

    // Build caller-only predecessor / successor maps.
    let mut parents: Map<u64, Set<u64>> = caller_set.iter().map(|&va| (va, Set::new())).collect();
    let mut children: Map<u64, Vec<u64>> = Map::new();
    for &va in &caller_set {
        let b = block_map[&va];
        let succs = if let Some((sw, default_edge)) = switches.get(&va) {
            let mut out = Vec::with_capacity(sw.cases.len() + usize::from(*default_edge));
            for &(_, dst) in &sw.cases {
                if !out.contains(&dst) {
                    out.push(dst);
                }
            }
            if *default_edge && !out.contains(&sw.default) {
                out.push(sw.default);
            }
            out
        } else {
            let last = traces[&va].steps.last().unwrap();
            match last.raw {
                Op::DirectCall(_) => vec![last.source.va + u64::from(last.source.len)],
                Op::Return => vec![],
                Op::Jump(dst) => vec![dst],
                Op::Branch { taken, other, .. }
                | Op::BorrowBranch { taken, other, .. }
                | Op::ResultBranch { taken, other, .. } => vec![taken, other],
                _ => vec![b.last + u64::from(last.source.len)],
            }
        };
        for &dst in &succs {
            parents
                .get_mut(&dst)
                .ok_or_else(|| diagnostics::stop_at(va, "caller target not a leader"))?
                .insert(va);
        }
        children.insert(va, succs);
    }
    if !parents.get(&graph.root).is_some_and(Set::is_empty) {
        return Err(diagnostics::stop_at(graph.root, "cycle at entry"));
    }

    let cycles =
        cycle::schedule_cancellable(&mut parents, graph.root, budget.max_blocks, cancelled)?;

    // Build per-block call clobber effects and validate all calls inside natural loops
    // strictly before running the bounded fixed-point clobber propagation.
    let mut verified_clean_callees = Set::new();
    let mut block_effects: Map<u64, loop_calls::BlockEffect> = Map::new();
    for &va in &caller_set {
        let sw = switches.get(&va).map(|(s, _)| s);
        let in_loop = cycles.iter().any(|c| c.members.contains(&va));
        let mut eff = loop_calls::BlockEffect::default();
        for step in &traces[&va].steps {
            if sw.is_some_and(|s| s.dispatch_vas.contains(&step.source.va)) {
                continue;
            }
            if matches!(step.raw, Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..)) {
                eff.gpr_clobbers |= 1u16 << 2;
            }
            if let Op::DirectCall(target) = step.raw {
                let resume = step
                    .source
                    .va
                    .checked_add(u64::from(step.source.len))
                    .ok_or_else(|| {
                        diagnostics::stop_at(step.source.va, "call continuation overflow")
                    })?;
                if caller_set.contains(&target) || target == resume {
                    return Err(diagnostics::stop_at(
                        step.source.va,
                        format!("call targets caller block at {:#x}", step.source.va),
                    ));
                }
                let summary = call_summaries
                    .get(&step.source.va)
                    .copied()
                    .ok_or_else(|| diagnostics::stop_at(step.source.va, "missing call summary"))?;
                if summary.status != SummaryStatus::Verified
                    || summary.memory.kind != "None"
                    || summary.rsp_delta != Some(0)
                {
                    return Err(diagnostics::stop_at(
                        step.source.va,
                        format!(
                            "unverified, unbalanced, or memory-accessing call at {:#x}",
                            step.source.va
                        ),
                    ));
                }
                if in_loop && !verified_clean_callees.contains(&target) {
                    callee_tree_is_pure_shared(
                        image,
                        target,
                        &summary_by_callee,
                        &mut verified_clean_callees,
                        step.source.va,
                        boundaries,
                        ret_cache,
                        cancelled,
                    )?;
                }
                let preserved = summary.preserved_mask();
                let call_clobbered = (!preserved) & !((1u16 << 0) | (1u16 << 4));
                eff.has_call = true;
                eff.gpr_clobbers |= call_clobbered;
            }
        }
        if let Some(s) = sw {
            eff.gpr_clobbers |= s.clobbered_regs;
        }
        block_effects.insert(va, eff);
    }
    let loop_fp = loop_calls::analyze(
        &caller_set,
        &children,
        &cycles,
        &block_effects,
        budget.max_fixpoint_iters,
    )?;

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
                if matches!(s.raw, Op::DirectCall(_)) {
                    slots.insert(0);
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
                escaped_min_offset = Some(escaped_min_offset.map_or(offset, |cur| cur.min(offset)));
            }
            let mut reads_rsp = false;
            s.raw.map(|r| reads_rsp |= r == Slot(4));
            if reads_rsp || s.destination == Some(Slot(4)) {
                escaped_all = true;
            }
        }
    }
    let promotable = stack::promotable_slots(
        traces.values().flat_map(|t| t.steps.iter().map(|s| s.raw)),
        escaped_all,
        escaped_min_offset,
    );

    let mut todo = Set::from([graph.root]);
    let mut nodes = Vec::new();
    let mut index = Map::new();
    let mut outputs = Map::<u64, [Use; COUNT]>::new();
    let mut clobbered_out = Map::<u64, u16>::new();
    let mut memory = Map::new();
    let mut bindings = Vec::<Binding>::new();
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
        let mut clobbered: u16 = preds.iter().fold(0u16, |acc, p| {
            acc | clobbered_out.get(p).copied().unwrap_or(0)
        });
        if let Some(c) = cycles.iter().find(|c| c.header == start) {
            clobbered |= loop_fp.backedge_gpr_clobbers(c);
        }
        let mut stack = Slots::merge(preds.iter().map(|p| &memory[p]));
        if let Some(first) = preds.first() {
            state[17..].copy_from_slice(&outputs[first][17..]);
            if preds.len() > 1 {
                for x in 0..16usize {
                    let slot = stack::XMM_BASE as usize + x;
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
        let mut phis = Vec::new();
        let carried = |i: usize| written.get(&start).is_some_and(|s| s.contains(&(i as u8)));
        let remainder_unknown = preds.iter().any(|va| {
            traces[va]
                .steps
                .iter()
                .any(|s| matches!(s.raw, Op::Quotient32(..)))
        });
        for (i, value) in state.iter_mut().enumerate().take(16) {
            if (i == 2 && remainder_unknown) || (clobbered & (1u16 << i)) != 0 {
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
            if written.contains_key(&start) && !matches!(final_ty, Type::Word32 | Type::Wide64) {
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
            None,
            &mut phis,
        )?;

        let mut flag = None;
        let mut body: Vec<Assign> = Vec::new();
        let mut marker = None;
        let mut frame = Vec::new();
        let mut padding = Vec::new();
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
                            ensure!(closed, "frame evidence only at {:#x}", step.source.va);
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
                        Op::DirectCall(target) => {
                            let resume = step
                                .source
                                .va
                                .checked_add(u64::from(step.source.len))
                                .context("call continuation overflow")?;
                            ensure!(
                                !caller_set.contains(&target) && target != resume,
                                "call targets caller block at {:#x}",
                                step.source.va
                            );
                            let summary = call_summaries
                                .get(&step.source.va)
                                .copied()
                                .context("missing call summary")?;
                            ensure!(
                                summary.status == SummaryStatus::Verified
                                    && summary.memory.kind == "None"
                                    && summary.rsp_delta == Some(0),
                                "unverified, unbalanced, or memory-accessing call at {:#x}",
                                step.source.va
                            );
                            // Fail closed: require clean LLIL lifting of the callee (and any
                            // nested callees) and reject arbitrary/uninitialized stack reads
                            // or `rsp`/`esp` value reads even when no external memory effect
                            // was classified.
                            if !verified_clean_callees.contains(&target) {
                                callee_tree_is_pure_shared(
                                    image,
                                    target,
                                    &summary_by_callee,
                                    &mut verified_clean_callees,
                                    step.source.va,
                                    boundaries,
                                    ret_cache,
                                    cancelled,
                                )?;
                            }
                            ensure!(
                                matches!(
                                    summary.return_kind,
                                    crate::semantics::ReturnKind::Gpr { .. }
                                ),
                                "non-GPR return kind handled by abi_calls at {:#x}",
                                step.source.va
                            );
                            let ret = summary
                                .return_value
                                .as_ref()
                                .filter(|r| r.verified)
                                .context("unverified call return")?;
                            ensure!(summary.inputs.len() <= 4, "too many call arguments");

                            let mut sorted_inputs = summary.inputs.clone();
                            sorted_inputs.sort_by_key(|inp| {
                                (inp.argument_position.unwrap_or(99), inp.register.clone())
                            });
                            let mut args = [None, None, None, None];
                            let mut wide_args = 0u8;
                            for (idx, inp) in sorted_inputs.iter().enumerate() {
                                ensure!(
                                    inp.reg_class == crate::semantics::RegClass::Gpr
                                        && inp.slot < 16
                                        && inp.slot != 4,
                                    "unsupported call argument register"
                                );
                                let slot = Slot(inp.slot);
                                ensure!(
                                    (clobbered & (1u16 << slot.0)) == 0,
                                    "clobbered call argument"
                                );
                                let arg_val = state[slot.0 as usize];
                                if inp.width_bits > 32
                                    || matches!(
                                        arg_val,
                                        Use::Def(id) if matches!(bindings[id].ty, Type::Wide64 | Type::Address64)
                                    )
                                {
                                    wide_args |= 1u8 << idx;
                                }
                                args[idx] = Some(arg_val);
                            }
                            let wide_return = ret.width_bits > 32;
                            let preserved = summary.preserved_mask();
                            let call_clobbered = (!preserved) & !((1u16 << 0) | (1u16 << 4));
                            let output = Binding {
                                id: bindings.len(),
                                slot: Slot(0),
                                ty: if wide_return {
                                    Type::Wide64
                                } else {
                                    Type::Word32
                                },
                            };
                            let expr = Op::CallResult {
                                target,
                                args,
                                arg_count: sorted_inputs.len() as u8,
                                wide_args,
                                wide_return,
                                clobbered_mask: call_clobbered,
                            };
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr,
                            });
                            state[0] = Use::Def(output.id);
                            flag = None;
                            clobbered = (clobbered | call_clobbered) & !(1u16 << 0);
                            exit = Some(Exit::Next(resume));
                        }
                        Op::BorrowBranch {
                            word,
                            taken,
                            other,
                            on_borrow: on_equal,
                        }
                        | Op::ResultBranch {
                            word,
                            taken,
                            other,
                            on_equal,
                        } => {
                            ensure!(
                                (clobbered & (1u16 << word.0)) == 0,
                                "clobbered branch operand"
                            );
                            let output = Binding {
                                id: bindings.len(),
                                slot: ZF,
                                ty: Type::Bool,
                            };
                            let condition = Use::Def(output.id);
                            bindings.push(output);
                            body.push(Assign {
                                output,
                                source: step.source,
                                expr: if matches!(step.raw, Op::BorrowBranch { .. }) {
                                    let Some(Op::Sub32(x, y)) = body.last().map(|a| a.expr) else {
                                        bail!("missing subtraction")
                                    };
                                    Op::Borrow32(state[word.0 as usize], x, y)
                                } else {
                                    Op::IsZero(state[word.0 as usize])
                                },
                            });
                            let (yes, no) = if on_equal {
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
                        Op::Return => {
                            exit = Some(Exit::Return(match state[0] {
                                Use::Input(_) => None,
                                v if (clobbered & 1) == 0 => Some(v),
                                _ => None,
                            }));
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
                                    Op::Reload {
                                        offset,
                                        width,
                                        base,
                                        source: stack::slot(base)
                                            .context("invalid stack offset")?,
                                    }
                                }
                                other => other,
                            };
                            check_loop_write(&cycles, start, raw, slot, &promotable)?;
                            ensure!(
                                stack.accept_ssa(raw, Some(slot), bindings.len()),
                                "ambiguous stack access"
                            );
                            if raw.is_memory_write() && stack::stack_access_of(raw).is_none() {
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
                                    )
                                {
                                    return flag.unwrap_or_else(|| {
                                        valid = false;
                                        Use::Input(s)
                                    });
                                }
                                if s.0 < 16 && (clobbered & (1u16 << s.0)) != 0 {
                                    valid = false;
                                    return Use::Input(s);
                                }
                                state.get(s.0 as usize).copied().unwrap_or_else(|| {
                                    valid = false;
                                    Use::Input(s)
                                })
                            });
                            ensure!(valid, "unknown or call-clobbered register");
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
                            }
                            if slot == ZF {
                                flag = Some(value);
                            } else {
                                if slot.0 < 16 {
                                    clobbered &= !(1u16 << slot.0);
                                }
                                *state
                                    .get_mut(slot.0 as usize)
                                    .context("invalid destination")? = value;
                            }
                            bindings.push(output);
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
            ensure!(
                s.selector_reg.0 < 16 && (clobbered & (1u16 << s.selector_reg.0)) == 0,
                "invalid or clobbered switch selector register"
            );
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
            clobbered |= s.clobbered_regs;
            if s.clobbers_flags {
                flag = None;
            }
            let _ = flag;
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
        clobbered_out.insert(start, clobbered);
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
            if !index.contains_key(next) && parents[next].iter().all(|p| index.contains_key(p)) {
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
    let result = Program {
        nodes,
        call: None,
        extra_calls: Vec::new(),
        ro_strings: Map::new(),
    };
    result.validate()?;
    if !switches.is_empty() {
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
                    &caller_set,
                    budget.max_jump_table_cases,
                )?;
            }
        }
    }
    Ok(result)
}

/// Transitively verify that `root_callee` and all of its `nested_calls` are
/// `SummaryStatus::Verified`, pure (`memory.kind == "None"`), stack-balanced
/// (`rsp_delta == Some(0)`), and free of LLIL memory/`rsp` reads.
#[allow(clippy::too_many_arguments)]
pub(super) fn callee_tree_is_pure_shared(
    image: &Image<'_>,
    root_callee: u64,
    summary_by_callee: &Map<u64, &crate::semantics::CallSummary>,
    verified_clean: &mut Set<u64>,
    call_site_va: u64,
    boundaries: Option<&crate::functions::BoundaryIndex>,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    const MAX_CALLEES: usize = 16;
    let mut visited = Set::new();
    let mut work = VecDeque::from([root_callee]);
    while let Some(target) = work.pop_front() {
        if cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        if verified_clean.contains(&target) || !visited.insert(target) {
            continue;
        }
        ensure!(
            visited.len() <= MAX_CALLEES,
            "nested callee verification budget exceeded at {call_site_va:#x}"
        );
        let nested_summary = summary_by_callee.get(&target).copied().ok_or_else(|| {
            diagnostics::stop_at(
                call_site_va,
                format!("missing summary for nested callee {target:#x}"),
            )
        })?;
        ensure!(
            nested_summary.status == SummaryStatus::Verified
                && nested_summary.memory.kind == "None"
                && nested_summary.rsp_delta == Some(0),
            "unverified, unbalanced, or memory-accessing nested callee {target:#x} from {call_site_va:#x}"
        );
        let callee_graph = image.function_structure_with_shared_state(
            Some(revium_core::Va(target)),
            crate::structure::ExpansionBudget::local_default(),
            boundaries,
            ret_cache,
            cancelled,
        )?;
        let callee_llil = crate::semantics::llil::lift_graph(&callee_graph)?;
        ensure!(
            !llil_reads_memory(&callee_llil) && !llil_reads_rsp(&callee_llil),
            "call at {call_site_va:#x} to callee {target:#x} reads memory or stack pointer"
        );
        for &sub in &nested_summary.nested_calls {
            if !verified_clean.contains(&sub) && !visited.contains(&sub) {
                work.push_back(sub);
            }
        }
    }
    verified_clean.extend(visited);
    Ok(())
}

pub(super) fn llil_reads_memory(llil: &crate::semantics::llil::LlilReport) -> bool {
    use crate::semantics::llil::{FloatOperand, LlilKind};
    llil.blocks.iter().flat_map(|b| &b.ops).any(|op| {
        matches!(
            &op.kind,
            LlilKind::Load { .. }
                | LlilKind::MemBinOp { .. }
                | LlilKind::MemCompare { .. }
                | LlilKind::MemTest { .. }
                | LlilKind::BinOpFromMem { .. }
                | LlilKind::FloatLoad { .. }
                | LlilKind::FloatBinOp {
                    rhs: FloatOperand::Mem(_),
                    ..
                }
                | LlilKind::FloatCompare {
                    rhs: FloatOperand::Mem(_),
                    ..
                }
                | LlilKind::FloatToIntTrunc {
                    src: FloatOperand::Mem(_),
                    ..
                }
        )
    })
}

/// Returns `true` when a `CallSummary` is verified, stack-balanced, and has no
/// unproven memory write barrier (suitable for verified call bridging).
pub(crate) fn summary_permits_verified_call(summary: &crate::semantics::CallSummary) -> bool {
    summary.status == SummaryStatus::Verified
        && summary.rsp_delta == Some(0)
        && !summary.modref.unknown_mem_mod
}

/// Returns `true` if `llil` escapes `rsp` as a value (copy, `lea`, push, store,
/// or arithmetic into another register), while allowing ordinary local frame
/// accesses `[rsp + disp]`.
pub(crate) fn llil_escapes_rsp(llil: &crate::semantics::llil::LlilReport) -> bool {
    use crate::semantics::llil::{LlilKind, LlilOperand, MemExpr};
    let reads_rsp_op = |v: &LlilOperand| matches!(v, LlilOperand::Reg(r) if r.slot == 4);
    let index_reads_rsp = |addr: &MemExpr| addr.index.is_some_and(|(s, _)| s == 4);
    llil.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .any(|op| match &op.kind {
            LlilKind::Move { dst, src }
            | LlilKind::ZeroExt { dst, src }
            | LlilKind::SignExt { dst, src }
            | LlilKind::UnaryOp { dst, src, .. }
            | LlilKind::CondMove { dst, src, .. } => dst.slot != 4 && src.slot == 4,
            LlilKind::EffectiveAddr { dst, addr } => {
                dst.slot != 4 && (addr.base == Some(4) || index_reads_rsp(addr))
            }
            LlilKind::Store { src, addr, .. } => reads_rsp_op(src) || index_reads_rsp(addr),
            LlilKind::Push { src, .. } => reads_rsp_op(src),
            LlilKind::Load { addr, .. }
            | LlilKind::FloatLoad { addr, .. }
            | LlilKind::FloatStore { addr, .. }
            | LlilKind::VectorStore { addr, .. } => index_reads_rsp(addr),
            LlilKind::MemBinOp { addr, rhs, .. }
            | LlilKind::MemCompare { addr, rhs, .. }
            | LlilKind::MemTest { addr, rhs, .. } => index_reads_rsp(addr) || reads_rsp_op(rhs),
            LlilKind::BinOpFromMem { dst, addr, .. } => dst.slot == 4 || index_reads_rsp(addr),
            LlilKind::BinOp { dst, lhs, rhs, .. } => {
                dst.slot != 4 && (reads_rsp_op(lhs) || reads_rsp_op(rhs))
            }
            LlilKind::CarryBinOp { dst, rhs, .. } => dst.slot == 4 || reads_rsp_op(rhs),
            LlilKind::WideningMul { src, .. } => reads_rsp_op(src),
            LlilKind::DivRem { divisor, .. } => reads_rsp_op(divisor),
            LlilKind::IntToFloat { src, .. } => reads_rsp_op(src),
            LlilKind::Compare { lhs, rhs, .. } => reads_rsp_op(lhs) || reads_rsp_op(rhs),
            LlilKind::BitTest { base, bit, .. } => reads_rsp_op(base) || reads_rsp_op(bit),
            _ => false,
        })
}

pub(super) fn llil_reads_rsp(llil: &crate::semantics::llil::LlilReport) -> bool {
    use crate::semantics::llil::{FloatOperand, LlilKind, LlilOperand, MemExpr};
    let reads_rsp_op = |v: &LlilOperand| matches!(v, LlilOperand::Reg(r) if r.slot == 4);
    let addr_reads_rsp =
        |addr: &MemExpr| addr.base == Some(4) || addr.index.is_some_and(|(s, _)| s == 4);
    llil.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .any(|op| match &op.kind {
            LlilKind::Move { dst, src }
            | LlilKind::ZeroExt { dst, src }
            | LlilKind::SignExt { dst, src }
            | LlilKind::UnaryOp { dst, src, .. }
            | LlilKind::CondMove { dst, src, .. } => dst.slot != 4 && src.slot == 4,
            LlilKind::Load { addr, .. }
            | LlilKind::FloatStore { addr, .. }
            | LlilKind::FloatLoad { addr, .. }
            | LlilKind::VectorStore { addr, .. } => addr_reads_rsp(addr),
            LlilKind::Store { src, .. } | LlilKind::Push { src, .. } => reads_rsp_op(src),
            LlilKind::MemBinOp { addr, rhs, .. }
            | LlilKind::MemCompare { addr, rhs, .. }
            | LlilKind::MemTest { addr, rhs, .. } => addr_reads_rsp(addr) || reads_rsp_op(rhs),
            LlilKind::BinOpFromMem { dst, addr, .. } => dst.slot == 4 || addr_reads_rsp(addr),
            LlilKind::FloatBinOp {
                rhs: FloatOperand::Mem(addr),
                ..
            }
            | LlilKind::FloatCompare {
                rhs: FloatOperand::Mem(addr),
                ..
            }
            | LlilKind::FloatToIntTrunc {
                src: FloatOperand::Mem(addr),
                ..
            } => addr_reads_rsp(addr),
            LlilKind::BinOp { dst, lhs, rhs, .. } => {
                dst.slot != 4 && (reads_rsp_op(lhs) || reads_rsp_op(rhs))
            }
            LlilKind::CarryBinOp { dst, rhs, .. } => dst.slot == 4 || reads_rsp_op(rhs),
            LlilKind::WideningMul { src, .. } => reads_rsp_op(src),
            LlilKind::DivRem { divisor, .. } => reads_rsp_op(divisor),
            LlilKind::IntToFloat { src, .. } => reads_rsp_op(src),
            LlilKind::Compare { lhs, rhs, .. } => reads_rsp_op(lhs) || reads_rsp_op(rhs),
            LlilKind::BitTest { base, bit, .. } => reads_rsp_op(base) || reads_rsp_op(bit),
            LlilKind::EffectiveAddr { dst, addr } => dst.slot != 4 && addr_reads_rsp(addr),
            _ => false,
        })
}

#[cfg(test)]
mod m5_tests {
    use super::llil_reads_rsp;
    use crate::semantics::llil::{LlilBlock, LlilReport, lift_instruction};

    fn report_of(insns: &[&[u8]]) -> LlilReport {
        let mut va = 0x40_1000u64;
        let ops = insns
            .iter()
            .map(|bytes| {
                let op = lift_instruction(va, 0, bytes).expect("decode");
                va += bytes.len() as u64;
                op
            })
            .collect();
        LlilReport {
            blocks: vec![LlilBlock {
                start: 0x40_1000,
                ops,
                total_instructions: insns.len(),
                lifted_instructions: insns.len(),
                opaque_instructions: 0,
                continued_after_opaque: 0,
                barriers: Vec::new(),
            }],
            total_instructions: insns.len(),
            lifted_instructions: insns.len(),
            opaque_instructions: 0,
            continued_after_opaque: 0,
            barriers: Vec::new(),
        }
    }

    #[test]
    fn llil_reads_rsp_catches_push_store_and_mem_ops() {
        // push rsp; pop rax; ret
        assert!(llil_reads_rsp(&report_of(&[&[0x54], &[0x58], &[0xc3]])));
        // sub rsp, 8; mov [rsp], rsp; add rsp, 8; ret
        assert!(llil_reads_rsp(&report_of(&[
            &[0x48, 0x83, 0xec, 0x08],
            &[0x48, 0x89, 0x24, 0x24],
            &[0x48, 0x83, 0xc4, 0x08],
            &[0xc3],
        ])));
        // Local frame spill mov [rsp], eax; ret should NOT count as leaking rsp.
        assert!(!llil_reads_rsp(&report_of(&[
            &[0x48, 0x83, 0xec, 0x08],
            &[0x89, 0x04, 0x24],
            &[0x48, 0x83, 0xc4, 0x08],
            &[0xc3],
        ])));
        // test [rdi], rsp; add rsp, [rdi]; sbb rsp, 8
        assert!(llil_reads_rsp(&report_of(&[&[0x48, 0x85, 0x27]])));
        assert!(llil_reads_rsp(&report_of(&[&[0x48, 0x03, 0x27]])));
        assert!(llil_reads_rsp(&report_of(&[&[0x48, 0x83, 0xdc, 0x08]])));
    }
}
