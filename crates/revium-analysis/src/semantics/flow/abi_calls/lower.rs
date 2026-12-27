//! Fixed-point loop-call integration and caller-only SSA node lowering.
use super::super::super::ir::CallSymbol;
use super::super::super::stack::{self, COUNT, Slots};
use super::super::super::{FrameOp, Op, Slot};
use super::super::abi_frame::AbiFramePlan;
use super::super::{
    Assign, Binding, Exit, FlowBudget, Node, Phi, Program, Type, Use, diagnostics, fp_abi,
    intersection, switch_lower,
};
use super::args::{ResolvedCall, emit_non_tail_call, emit_tail_call};
use super::helpers::{FlagOrigin, lower_branch_step, lower_inherited_jcc_node};
use super::lift::{lift_caller_blocks, lower_raw_step};
use super::resolve::{
    analyze_loop_calls, build_cfg_and_cycles, collect_caller_blocks, is_got_tail_stub,
    resolve_direct_target,
};
use crate::Image;
use crate::structure::{Block, Structure};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

#[allow(clippy::too_many_arguments)]
pub(super) fn build_abi_program_shared(
    image: &Image<'_>,
    graph: &Structure,
    budget: FlowBudget,
    summary_budget: crate::semantics::SummaryBudget,
    shared_boundaries: Option<&crate::functions::BoundaryIndex>,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Program> {
    let budget = budget.clamped();
    if cancelled() {
        return Err(diagnostics::stop_no_site("analysis cancelled"));
    }
    let pe = image.header.is_none();
    let owned_boundaries;
    let boundaries = match shared_boundaries {
        Some(b) => b,
        None => {
            owned_boundaries = crate::functions::BoundaryIndex::from_image(image);
            &owned_boundaries
        }
    };
    let plt_thunks = boundaries.plt_thunks();
    let import_slots = boundaries.import_slots();
    let block_map: Map<u64, &Block> = graph.blocks.iter().map(|b| (b.start, b)).collect();

    // 1. Collect caller-only blocks.
    let collected = collect_caller_blocks(
        image, graph, boundaries, &block_map, pe, budget, ret_cache, cancelled,
    )?;
    let caller_set = collected.caller_set;
    let switches = collected.switches;
    let tail_vas = collected.tail_vas;
    let noreturn_vas = collected.noreturn_vas;
    let trap_vas = collected.trap_vas;
    let bounded_indirect_sites = collected.bounded_indirect_sites;

    // 2. Analyze caller-only ABI frame (balanced saves/restores + stack escape check).
    let frame = AbiFramePlan::analyze(graph, &caller_set, &tail_vas, &noreturn_vas, &trap_vas, pe);
    if !frame.balanced {
        let reason = frame
            .stop_reason
            .unwrap_or_else(|| "unbalanced caller frame".to_string());
        return Err(match frame.stop_site {
            Some(va) => diagnostics::stop_at(va, reason),
            None => diagnostics::stop_no_site(reason),
        });
    }
    fp_abi::check_xmm_callee_saves(graph, &caller_set, pe)?;

    // 3. Lift caller-only blocks using the normalized ABI frame plan.
    let lifted = lift_caller_blocks(
        image,
        graph,
        &block_map,
        &caller_set,
        &switches,
        &frame,
        import_slots,
        &tail_vas,
        &bounded_indirect_sites,
        pe,
        cancelled,
    )?;
    let traces = lifted.traces;
    let inherited_jcc = lifted.inherited_jcc;
    let call_targets = lifted.call_targets;

    // 4. Build caller-only predecessor/successor maps and check cycles.
    let cfg = build_cfg_and_cycles(
        graph.root,
        &block_map,
        &caller_set,
        &switches,
        &inherited_jcc,
        &traces,
        &noreturn_vas,
        &tail_vas,
        budget.max_blocks,
        cancelled,
    )?;
    let (parents, children, cycles) = (cfg.parents, cfg.children, cfg.cycles);

    // 5. Resolve call targets and run bounded fixed-point loop-call propagation.
    let loop_analysis = analyze_loop_calls(
        image,
        pe,
        plt_thunks,
        &caller_set,
        &call_targets,
        &bounded_indirect_sites,
        &switches,
        &traces,
        &children,
        &cycles,
        &frame,
        budget.max_fixpoint_iters,
        summary_budget,
        Some(boundaries),
        ret_cache,
        sum_cache,
        cancelled,
    )?;
    let (resolved_targets, resolved_indirect, loop_fp, written) = (
        loop_analysis.resolved_targets,
        loop_analysis.resolved_indirect,
        loop_analysis.loop_fp,
        loop_analysis.written,
    );

    let mut stack_written = Map::<u64, Set<u8>>::new();
    for c in &cycles {
        let slots = stack_written.entry(c.header).or_default();
        for start in &c.members {
            if let Some(tr) = traces.get(start) {
                for s in &tr.steps {
                    if let Some(r) = s.destination
                        && stack::is_stack_slot(r)
                    {
                        slots.insert(r.0);
                    }
                }
            }
        }
    }
    let promotable = stack::promotable_slots(
        traces.values().flat_map(|t| t.steps.iter().map(|s| s.raw)),
        frame.escaped_all,
        frame.escaped_min_offset,
    );

    // 6. Emit caller-only SSA nodes with strict clobber and stack-escape tracking.
    let mut todo = Set::from([graph.root]);
    let mut nodes = Vec::new();
    let mut index = Map::new();
    let mut outputs = Map::<u64, [Use; COUNT]>::new();
    let mut clobbered_out = Map::<u64, u16>::new();
    let mut xmm_clobbered_out = Map::<u64, u16>::new();
    let mut read_gpr_inputs_out = Map::<u64, u16>::new();
    let mut flag_out = Map::<u64, Option<Use>>::new();
    let mut flag_origin_out = Map::<u64, Option<FlagOrigin>>::new();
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
        let mut clobbered: u16 = preds.iter().fold(0u16, |acc, p| {
            acc | clobbered_out.get(p).copied().unwrap_or(0)
        });
        let mut xmm_clobbered: u16 = preds.iter().fold(0u16, |acc, p| {
            acc | xmm_clobbered_out.get(p).copied().unwrap_or(0)
        });
        let mut read_gpr_inputs: u16 = preds.iter().fold(0u16, |acc, p| {
            acc | read_gpr_inputs_out.get(p).copied().unwrap_or(0)
        });
        let mut stack = Slots::merge(preds.iter().map(|p| &memory[p]));
        if let Some(c) = cycles.iter().find(|c| c.header == start) {
            clobbered |= loop_fp.backedge_gpr_clobbers(c);
            xmm_clobbered |= loop_fp.backedge_xmm_clobbers(c);
            if loop_fp.backedge_stack_escaped(c) {
                if frame.escaped_all {
                    stack.invalidate_all();
                } else if let Some(min_off) = frame.escaped_min_offset {
                    stack.invalidate_from(min_off);
                }
            }
        }
        if let Some(first) = preds.first() {
            state[17..].copy_from_slice(&outputs[first][17..]);
            if preds.len() > 1 {
                for x in 0..16usize {
                    if (xmm_clobbered & (1u16 << x)) != 0 {
                        continue;
                    }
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
        for (i, value) in state.iter_mut().enumerate().take(16) {
            if (clobbered & (1u16 << i)) != 0 {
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
                Use::Input(_) => Type::Wide64,
                Use::Def(id) => bindings[*id].ty,
            };
            let chosen_ty = ty(&first);
            let all_same = incoming.values().all(|v| ty(v) == chosen_ty);
            let final_ty = if all_same {
                chosen_ty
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
            for v in incoming.values() {
                if let Use::Def(id) = *v {
                    used_defs.insert(id);
                }
            }
            phis.push(Phi { output, incoming });
        }
        super::super::validate::emit_stack_phis(
            start,
            preds,
            &promotable,
            &stack_written,
            &outputs,
            &memory,
            &mut state,
            &mut stack,
            &mut bindings,
            Some(&mut used_defs),
            &mut phis,
        )?;

        let mut flag = if preds.len() == 1 {
            flag_out.get(preds.first().unwrap()).copied().flatten()
        } else {
            None
        };
        let mut flag_origin = if preds.len() == 1 {
            flag_origin_out
                .get(preds.first().unwrap())
                .copied()
                .flatten()
        } else {
            None
        };
        if let Some(&(jcc_span, cc, taken, other)) = inherited_jcc.get(&start) {
            let (node, cond, origin) = lower_inherited_jcc_node(
                start,
                jcc_span,
                cc,
                taken,
                other,
                flag_origin,
                dominators,
                phis,
                &mut bindings,
            )?;
            index.insert(start, nodes.len());
            outputs.insert(start, state);
            clobbered_out.insert(start, clobbered);
            xmm_clobbered_out.insert(start, xmm_clobbered);
            read_gpr_inputs_out.insert(start, read_gpr_inputs);
            flag_out.insert(start, Some(cond));
            flag_origin_out.insert(start, Some(origin));
            memory.insert(start, stack);
            nodes.push(node);
            for &next in &children[&start] {
                if !index.contains_key(&next)
                    && parents[&next].iter().all(|p| index.contains_key(p))
                {
                    todo.insert(next);
                }
            }
            continue;
        }
        let mut body: Vec<Assign> = Vec::new();
        let mut marker = None;
        let mut frame_rows = Vec::new();
        let mut padding = Vec::new();
        let trace = &traces[&start];
        let sw = switches.get(&start);
        let in_loop = cycles.iter().any(|c| c.members.contains(&start));
        let end = match sw {
            Some((s, _)) => s.source,
            None => {
                trace
                    .steps
                    .last()
                    .ok_or_else(|| diagnostics::stop_at(start, "missing terminator"))?
                    .source
            }
        };
        let mut exit = None;

        for step in &trace.steps {
            diagnostics::at_site(
                (|| -> Result<()> {
                    match step.raw {
                        Op::Frame { action, after, .. } => {
                            ensure!(!in_loop, "frame operation inside loop");
                            match action {
                                FrameOp::Establish => {
                                    clobbered |= 1u16 << 5;
                                }
                                FrameOp::Release => stack.invalidate_below(after),
                                FrameOp::Restore(r) => {
                                    if r < 16 {
                                        clobbered |= 1u16 << r;
                                    }
                                }
                                FrameOp::PopScratch(r) => {
                                    stack.invalidate_below(after);
                                    if r < 16 {
                                        clobbered |= 1u16 << r;
                                    }
                                }
                                _ => {}
                            }
                            flag = None;
                            flag_origin = None;
                            frame_rows.push((step.source, action, after));
                        }
                        Op::Padding => padding.push(step.source),
                        Op::EntryMarker => marker = Some(step.source),
                        Op::DirectCall(target) => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let info = resolved_indirect
                                .get(&step.source.va)
                                .unwrap_or(&resolved_targets[&target]);
                            exit = Some(emit_non_tail_call(
                                info,
                                step.source,
                                is_nr,
                                pe,
                                in_loop,
                                &traces,
                                plt_thunks,
                                &mut state,
                                &mut clobbered,
                                &mut xmm_clobbered,
                                read_gpr_inputs,
                                frame.escaped_all,
                                frame.escaped_min_offset,
                                &mut stack,
                                &mut bindings,
                                &mut used_defs,
                                &mut body,
                            )?);
                            flag = None;
                            flag_origin = None;
                        }
                        Op::ImportCallSlot {
                            slot_va,
                            import_name,
                        } => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let info = ResolvedCall::external_import(slot_va, import_name, pe);
                            exit = Some(emit_non_tail_call(
                                &info,
                                step.source,
                                is_nr,
                                pe,
                                in_loop,
                                &traces,
                                plt_thunks,
                                &mut state,
                                &mut clobbered,
                                &mut xmm_clobbered,
                                read_gpr_inputs,
                                frame.escaped_all,
                                frame.escaped_min_offset,
                                &mut stack,
                                &mut bindings,
                                &mut used_defs,
                                &mut body,
                            )?);
                            flag = None;
                            flag_origin = None;
                        }
                        Op::ImportTailSlot {
                            slot_va,
                            import_name,
                        } => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let info = ResolvedCall::external_import(slot_va, import_name, pe);
                            exit = Some(emit_tail_call(
                                &info,
                                step.source,
                                is_nr,
                                pe,
                                &state,
                                clobbered,
                                xmm_clobbered,
                                read_gpr_inputs,
                                &mut bindings,
                                &mut used_defs,
                                &mut body,
                            )?);
                        }
                        Op::Jump(dst) if tail_vas.contains(&step.source.va) => {
                            let is_nr = noreturn_vas.contains(&step.source.va);
                            let info = if let Some(name) = plt_thunks
                                .get(&dst)
                                .cloned()
                                .or_else(|| boundaries.got_stub_import(image, dst).map(|(_, n)| n))
                                .or_else(|| is_got_tail_stub(graph, &block_map, dst, import_slots))
                            {
                                ResolvedCall::external_import(dst, CallSymbol::new(&name), pe)
                            } else if let Some(cached) = resolved_targets.get(&dst) {
                                cached.clone()
                            } else {
                                resolve_direct_target(
                                    image,
                                    dst,
                                    pe,
                                    plt_thunks,
                                    summary_budget,
                                    Some(boundaries),
                                    ret_cache,
                                    sum_cache,
                                    cancelled,
                                )
                            };
                            exit = Some(emit_tail_call(
                                &info,
                                step.source,
                                is_nr,
                                pe,
                                &state,
                                clobbered,
                                xmm_clobbered,
                                read_gpr_inputs,
                                &mut bindings,
                                &mut used_defs,
                                &mut body,
                            )?);
                        }
                        Op::Jump(dst) => exit = Some(Exit::Next(dst)),
                        Op::Trap => exit = Some(Exit::Trap),
                        Op::Return => {
                            let gpr_live =
                                !matches!(state[0], Use::Input(_)) && (clobbered & 1) == 0;
                            let xmm_live =
                                !matches!(state[stack::XMM_BASE as usize], Use::Input(_))
                                    && (xmm_clobbered & 1) == 0;
                            let gpr_consumed =
                                matches!(state[0], Use::Def(id) if used_defs.contains(&id));
                            exit = Some(if xmm_live && (!gpr_live || gpr_consumed) {
                                Exit::Return(Some(state[stack::XMM_BASE as usize]))
                            } else if gpr_live {
                                Exit::Return(Some(state[0]))
                            } else {
                                Exit::Return(None)
                            });
                        }
                        Op::Branch { .. }
                        | Op::CarryBranch { .. }
                        | Op::FloatCmpBranch { .. }
                        | Op::CmpBranch { .. }
                        | Op::ResultBranch { .. }
                        | Op::ResultBranch64 { .. }
                        | Op::SignBranch64 { .. }
                        | Op::OverflowBranch { .. }
                        | Op::BorrowBranch { .. } => {
                            exit = Some(lower_branch_step(
                                step.raw,
                                step.source,
                                &state,
                                clobbered,
                                &mut flag,
                                &mut flag_origin,
                                &mut bindings,
                                &mut used_defs,
                                &mut body,
                            )?);
                        }
                        Op::Opaque(_) => bail!("opaque path"),
                        raw => {
                            let slot = step.destination.context("missing output")?;
                            let body_len_before = body.len();
                            lower_raw_step(
                                raw,
                                slot,
                                step.source,
                                start,
                                &cycles,
                                frame.escaped_all,
                                frame.escaped_min_offset,
                                &promotable,
                                &mut stack,
                                &mut state,
                                &mut clobbered,
                                &mut xmm_clobbered,
                                &mut flag,
                                &mut flag_origin,
                                &mut bindings,
                                &mut used_defs,
                                &mut body,
                            )?;
                            for a in &body[body_len_before..] {
                                a.expr.map(|u| {
                                    if let Use::Input(s) = u
                                        && s.0 < 16
                                    {
                                        read_gpr_inputs |= 1u16 << s.0;
                                    }
                                });
                            }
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
            let (selector, cases) = super::super::validate::unwrap_biased_switch(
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
            clobbered |= s.clobbered_regs;
            if s.clobbers_flags {
                flag = None;
                flag_origin = None;
            }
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
                .ok_or_else(|| diagnostics::stop_at(end.va, "missing block exit"))?
        };
        index.insert(start, nodes.len());
        outputs.insert(start, state);
        clobbered_out.insert(start, clobbered);
        xmm_clobbered_out.insert(start, xmm_clobbered);
        read_gpr_inputs_out.insert(start, read_gpr_inputs);
        flag_out.insert(start, flag);
        flag_origin_out.insert(start, flag_origin);
        memory.insert(start, stack);
        nodes.push(Node {
            padding,
            frame: frame_rows,
            marker,
            start,
            dominators,
            phis,
            body,
            exit,
            end,
        });
        for &next in &children[&start] {
            if !index.contains_key(&next) && parents[&next].iter().all(|p| index.contains_key(p)) {
                todo.insert(next);
            }
        }
    }

    if nodes.len() != caller_set.len() {
        let missing = caller_set
            .iter()
            .find(|va| !index.contains_key(*va))
            .copied();
        return Err(match missing {
            Some(va) => diagnostics::stop_at(va, "unreachable caller block"),
            None => diagnostics::stop_no_site("unreachable caller block"),
        });
    }
    let mut program = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes,
    };
    for c in &cycles {
        let header = &mut program.nodes[index[&c.header]];
        for phi in &mut header.phis {
            for &latch in &c.latches {
                phi.incoming
                    .insert(latch, outputs[&latch][phi.output.slot.0 as usize]);
            }
        }
    }
    program.validate()?;
    if !switches.is_empty() {
        for n in &program.nodes {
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
    Ok(program)
}
