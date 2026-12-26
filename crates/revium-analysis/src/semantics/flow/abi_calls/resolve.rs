//! Import maps, direct/PLT/GOT target resolution, caller block collection, and CFG building.
use super::super::super::ir::{CallProvenance, CallSymbol};
use super::super::super::{Op, Slot, Span, Trace, display};
use super::super::abi_frame::AbiFramePlan;
use super::super::{
    FlowBudget, cycle, diagnostics, fp_abi, loop_calls, summary_bridge, switch_lower,
};
use super::args::{ResolvedCall, abi_arg_slots, volatile_mask};
use crate::Image;
use crate::semantics::{SummaryBudget, SummaryStatus};
use crate::structure::{Block, Kind, Structure};
use anyhow::Result;
use iced_x86::{Code, ConditionCode, Decoder, DecoderOptions, Register};
use std::collections::{BTreeMap as Map, BTreeSet as Set, VecDeque};

/// Extract R4.18.2 import maps:
/// - `plt_thunks`: PLT stub VA -> clean import name (e.g. `"free"`).
/// - `import_slots`: GOT/IAT slot VA -> clean import name (e.g. `"realloc"`, `"GetTickCount"`).
pub(crate) fn import_maps(image: &Image<'_>) -> (Map<u64, String>, Map<u64, String>) {
    let mut plt_thunks = Map::new();
    let mut import_slots = Map::new();
    if let Ok(report) = image.symbols_report() {
        for imp in &report.imports {
            let raw_name = imp
                .name
                .as_deref()
                .map(|s| s.strip_suffix("@plt").unwrap_or(s).to_owned())
                .unwrap_or_else(|| {
                    if let Some(ord) = imp.ordinal {
                        format!("ord_{ord}")
                    } else {
                        format!("import_{:x}", imp.slot_va)
                    }
                });
            if let Some(tva) = imp.thunk_va {
                plt_thunks.insert(tva, raw_name.clone());
            }
            if imp.slot_va != 0 {
                import_slots.insert(imp.slot_va, raw_name);
            }
        }
    }
    (plt_thunks, import_slots)
}

pub(super) struct CallerCollection {
    pub(super) caller_set: Set<u64>,
    pub(super) switches: Map<u64, (switch_lower::LoweredSwitch, bool)>,
    pub(super) tail_vas: Set<u64>,
    pub(super) noreturn_vas: Set<u64>,
    pub(super) trap_vas: Set<u64>,
}

/// 1. Collect caller-only blocks (stopping at proven noreturn calls, hardware traps,
///    and verified PLT/GOT/IAT/sibling tail-calls while including cold fragments).
#[allow(clippy::too_many_arguments)]
pub(super) fn collect_caller_blocks(
    image: &Image<'_>,
    graph: &Structure,
    boundaries: &crate::functions::BoundaryIndex,
    block_map: &Map<u64, &Block>,
    pe: bool,
    budget: FlowBudget,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Result<CallerCollection> {
    let mut prover = crate::functions::ReturnabilityProver::new(image, boundaries);
    let plt_thunks = boundaries.plt_thunks();
    let import_slots = boundaries.import_slots();

    let mut caller_set = Set::new();
    let mut switches: Map<u64, (switch_lower::LoweredSwitch, bool)> = Map::new();
    let mut tail_vas = Set::new();
    let mut noreturn_vas = Set::new();
    let mut trap_vas = Set::new();
    let mut tail_targets = Set::new();
    let mut queue = VecDeque::from([graph.root]);
    let mut total_insns = 0usize;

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
        let count = graph.lines.range(b.start..=b.last).count();
        total_insns += count;
        if caller_set.len() > budget.max_blocks || total_insns > budget.max_insns {
            return Err(diagnostics::stop_at(
                va,
                format!(
                    "region exceeds {} blocks or {} instructions",
                    budget.max_blocks, budget.max_insns
                ),
            ));
        }
        if let Some((&gap_va, _)) = graph.gaps.range(b.start..=b.last).next() {
            return Err(diagnostics::stop_at(gap_va, "missing target in caller"));
        }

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

        let last_line = &graph.lines[&b.last];
        let last_ins =
            Decoder::with_ip(64, &last_line.bytes, b.last, DecoderOptions::NONE).decode();
        if last_ins.is_invalid() {
            return Err(diagnostics::stop_at(b.last, "invalid terminator"));
        }

        // Architectural hardware trap (`ud2`, Win64 `int 0x29`).
        if crate::functions::is_hardware_trap(&last_ins, pe) {
            trap_vas.insert(b.last);
            continue;
        }
        // Ambiguous stop (`int3`, `hlt`) — fail closed immediately.
        if let Some(ambig) = crate::functions::is_ambiguous_stop(&last_ins) {
            return Err(diagnostics::stop_at(b.last, ambig));
        }

        // Check for cold fragment vs direct PLT/GOT/sibling tail-jump.
        // Always derive `is_cold` from `BoundaryIndex` (never trust serialized `graph.boundaries`).
        if matches!(last_ins.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64) {
            let dst = last_ins.near_branch_target();
            let is_cold = boundaries
                .classify_cold_fragment(image, graph.root, dst, false)
                .is_some();
            if is_cold {
                queue.push_back(dst);
                continue;
            }
            if plt_thunks.contains_key(&dst)
                || boundaries.got_stub_import(image, dst).is_some()
                || is_got_tail_stub(graph, block_map, dst, import_slots).is_some()
                || boundaries
                    .is_verified_sibling_entry(graph.root, dst)
                    .is_some()
            {
                let (ret, _) = prover
                    .prove_direct_target_cached(dst, ret_cache, cancelled)
                    .ok_or_else(|| diagnostics::stop_no_site("analysis cancelled"))?;
                tail_vas.insert(b.last);
                tail_targets.insert(dst);
                if matches!(
                    ret,
                    crate::functions::Returnability::ImportedKnownAbiNoReturn
                        | crate::functions::Returnability::ProvenBodyNoReturn
                ) {
                    noreturn_vas.insert(b.last);
                }
                continue;
            }
            queue.push_back(dst);
            continue;
        }
        if last_ins.code() == Code::Jmp_rm64
            && last_ins.memory_base() == Register::RIP
            && last_ins.memory_index() == Register::None
            && import_slots.contains_key(&last_ins.ip_rel_memory_address())
        {
            let slot = last_ins.ip_rel_memory_address();
            tail_vas.insert(b.last);
            if let Some((_, crate::functions::Returnability::ImportedKnownAbiNoReturn)) =
                prover.prove_import_slot(slot)
            {
                noreturn_vas.insert(b.last);
            }
            continue;
        }
        if last_ins.code() == Code::Retnq {
            continue;
        }
        if last_ins.code() == Code::Call_rel32_64 {
            let dst = last_ins.near_branch_target();
            let (ret, _) = prover
                .prove_direct_target_cached(dst, ret_cache, cancelled)
                .ok_or_else(|| diagnostics::stop_no_site("analysis cancelled"))?;
            if matches!(
                ret,
                crate::functions::Returnability::ImportedKnownAbiNoReturn
                    | crate::functions::Returnability::ProvenBodyNoReturn
            ) {
                noreturn_vas.insert(b.last);
                continue;
            }
            let resume = b
                .last
                .checked_add(last_line.bytes.len() as u64)
                .ok_or_else(|| diagnostics::stop_at(b.last, "call continuation overflow"))?;
            if !block_map.contains_key(&resume)
                && graph
                    .boundaries
                    .get(&b.last)
                    .is_some_and(|n| n.kind == crate::structure::BoundaryKind::AmbiguousExit)
            {
                return Err(diagnostics::stop_at(
                    b.last,
                    "uncertain call continuation crosses function boundary",
                ));
            }
            queue.push_back(resume);
            continue;
        }
        if last_ins.code() == Code::Call_rm64
            && last_ins.memory_base() == Register::RIP
            && last_ins.memory_index() == Register::None
            && import_slots.contains_key(&last_ins.ip_rel_memory_address())
        {
            let slot = last_ins.ip_rel_memory_address();
            if let Some((_, crate::functions::Returnability::ImportedKnownAbiNoReturn)) =
                prover.prove_import_slot(slot)
            {
                noreturn_vas.insert(b.last);
                continue;
            }
            let resume = b
                .last
                .checked_add(last_line.bytes.len() as u64)
                .ok_or_else(|| diagnostics::stop_at(b.last, "call continuation overflow"))?;
            if !block_map.contains_key(&resume)
                && graph
                    .boundaries
                    .get(&b.last)
                    .is_some_and(|n| n.kind == crate::structure::BoundaryKind::AmbiguousExit)
            {
                return Err(diagnostics::stop_at(
                    b.last,
                    "uncertain call continuation crosses function boundary",
                ));
            }
            queue.push_back(resume);
            continue;
        }
        for edge in graph.outgoing(b.last) {
            if matches!(edge.kind, Kind::Data | Kind::Call) {
                continue;
            }
            let dst = edge
                .to
                .ok_or_else(|| diagnostics::stop_at(b.last, "unresolved caller edge"))?;
            queue.push_back(dst);
        }
    }
    if let Some(&target) = tail_targets.iter().find(|t| caller_set.contains(t)) {
        return Err(diagnostics::stop_at(
            target,
            "tail-call target is also reachable inside caller",
        ));
    }

    Ok(CallerCollection {
        caller_set,
        switches,
        tail_vas,
        noreturn_vas,
        trap_vas,
    })
}

pub(super) struct CallerCfg {
    pub(super) parents: Map<u64, Set<u64>>,
    pub(super) children: Map<u64, Vec<u64>>,
    pub(super) cycles: Vec<cycle::Cycle>,
}

/// 4. Build caller-only predecessor/successor maps and check cycles.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_cfg_and_cycles(
    root: u64,
    block_map: &Map<u64, &Block>,
    caller_set: &Set<u64>,
    switches: &Map<u64, (switch_lower::LoweredSwitch, bool)>,
    inherited_jcc: &Map<u64, (Span, ConditionCode, u64, u64)>,
    traces: &Map<u64, Trace>,
    noreturn_vas: &Set<u64>,
    tail_vas: &Set<u64>,
    max_blocks: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<CallerCfg> {
    let mut parents: Map<u64, Set<u64>> = caller_set.iter().map(|&va| (va, Set::new())).collect();
    let mut children: Map<u64, Vec<u64>> = Map::new();
    for &va in caller_set {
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
        } else if let Some(&(_, _, taken, other)) = inherited_jcc.get(&va) {
            if taken == other {
                return Err(diagnostics::stop_at(
                    va,
                    "both guarded edges target the same block",
                ));
            }
            vec![taken, other]
        } else {
            let last = traces[&va]
                .steps
                .last()
                .ok_or_else(|| diagnostics::stop_at(va, "empty trace"))?;
            match last.raw {
                Op::DirectCall(_) | Op::ImportCallSlot { .. } => {
                    if noreturn_vas.contains(&b.last) {
                        vec![]
                    } else {
                        vec![last.source.va + u64::from(last.source.len)]
                    }
                }
                Op::Return | Op::ImportTailSlot { .. } | Op::Trap => vec![],
                Op::Jump(dst) => {
                    if tail_vas.contains(&b.last) {
                        vec![]
                    } else {
                        vec![dst]
                    }
                }
                Op::Branch { taken, other, .. }
                | Op::CmpBranch { taken, other, .. }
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
                    vec![taken, other]
                }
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
    if !parents.get(&root).is_some_and(Set::is_empty) {
        return Err(diagnostics::stop_at(root, "cycle at entry"));
    }
    let cycles = cycle::schedule_cancellable(&mut parents, root, max_blocks, cancelled)?;
    Ok(CallerCfg {
        parents,
        children,
        cycles,
    })
}

pub(super) fn is_got_tail_stub(
    graph: &Structure,
    block_map: &Map<u64, &Block>,
    dst: u64,
    import_slots: &Map<u64, String>,
) -> Option<String> {
    let b = block_map.get(&dst)?;
    let lines: Vec<_> = graph.lines.range(b.start..=b.last).collect();
    if lines.is_empty() || lines.len() > 2 {
        return None;
    }
    let last = lines.last()?.1;
    let ins = Decoder::with_ip(64, &last.bytes, last.va, DecoderOptions::NONE).decode();
    if ins.code() == Code::Jmp_rm64
        && ins.memory_base() == Register::RIP
        && ins.memory_index() == Register::None
    {
        return import_slots.get(&ins.ip_rel_memory_address()).cloned();
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_direct_target(
    image: &Image<'_>,
    target: u64,
    pe: bool,
    plt_thunks: &Map<u64, String>,
    summary_budget: SummaryBudget,
    boundaries: Option<&crate::functions::BoundaryIndex>,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> ResolvedCall {
    if let Some(name) = plt_thunks.get(&target) {
        return ResolvedCall::external_import(target, CallSymbol::new(name), pe);
    }
    if cancelled() {
        return ResolvedCall {
            target,
            provenance: CallProvenance::UnverifiedInternalAbi,
            import_name: None,
            clobbered_mask: volatile_mask(pe),
            required_input_mask: 0,
            wide_return: true,
            arg_count: abi_arg_slots(pe).len() as u8,
            wide_args: 0x3f,
        };
    }
    // Check if the internal callee is small and machine-verified via R4.17 CallSummary
    // (proving exact preserved/clobbered registers, e.g. GCC IPA-RA state checks).
    if let Ok(callee_graph) = image.function_structure_with_shared_state(
        Some(revium_core::Va(target)),
        crate::structure::ExpansionBudget::local_default(),
        boundaries,
        ret_cache,
        cancelled,
    ) && callee_graph.lines.len() <= 64
    {
        let summary_opt = match sum_cache.as_deref_mut() {
            Some(sc) => crate::semantics::summaries::summarize_single_callee_cached(
                image,
                target,
                summary_budget,
                sc,
                boundaries,
                ret_cache,
                cancelled,
            ),
            None => Some(crate::semantics::summaries::summarize_single_callee(
                image,
                target,
                summary_budget,
            )),
        };
        let Some(summary) = summary_opt else {
            return ResolvedCall {
                target,
                provenance: CallProvenance::UnverifiedInternalAbi,
                import_name: None,
                clobbered_mask: volatile_mask(pe),
                required_input_mask: 0,
                wide_return: true,
                arg_count: abi_arg_slots(pe).len() as u8,
                wide_args: 0x3f,
            };
        };
        let is_read_only_mem = summary.memory.kind == "None"
            || (summary.memory.kind == "Proven"
                && summary.memory.effects.iter().all(|e| e.direction == "read"));
        let has_verified_return = summary.return_value.as_ref().is_some_and(|r| r.verified);
        let reads_rsp = crate::semantics::llil::lift_graph(&callee_graph)
            .ok()
            .is_none_or(|llil| summary_bridge::llil_reads_rsp(&llil));
        let nested_clean = if summary.nested_calls.is_empty() {
            true
        } else {
            let ip_res = match sum_cache.as_deref_mut() {
                Some(sc) => image.analyze_interprocedural_staged(
                    Some(revium_core::Va(target)),
                    Some(&callee_graph),
                    summary_budget,
                    sc,
                    boundaries,
                    ret_cache,
                    cancelled,
                ),
                None => {
                    image.analyze_interprocedural(Some(revium_core::Va(target)), summary_budget)
                }
            };
            if let Ok(ip) = ip_res {
                let by_callee: Map<u64, _> = ip.summaries.iter().map(|s| (s.callee, s)).collect();
                let mut verified_clean = Set::new();
                summary_bridge::callee_tree_is_pure_shared(
                    image,
                    target,
                    &by_callee,
                    &mut verified_clean,
                    target,
                    boundaries,
                    ret_cache,
                    cancelled,
                )
                .is_ok()
            } else {
                false
            }
        };
        if summary.status == SummaryStatus::Verified
            && summary.rsp_delta == Some(0)
            && is_read_only_mem
            && has_verified_return
            && !reads_rsp
            && nested_clean
        {
            let arg_slots = abi_arg_slots(pe);
            let mut arg_count = 0u8;
            let mut wide_args = 0u8;
            let mut required_input_mask = 0u16;
            for inp in &summary.inputs {
                if inp.slot < 16 {
                    required_input_mask |= 1u16 << inp.slot;
                }
            }
            for (i, &reg_slot) in arg_slots.iter().enumerate() {
                let name = display::slot(Slot(reg_slot));
                if let Some(inp) = summary.inputs.iter().find(|x| x.register == name) {
                    arg_count = (i as u8) + 1;
                    if inp.width_bits == 64 {
                        wide_args |= 1u8 << i;
                    }
                }
            }
            return ResolvedCall {
                target,
                provenance: CallProvenance::VerifiedSummary,
                import_name: None,
                clobbered_mask: summary.clobbered_mask(),
                required_input_mask,
                wide_return: summary
                    .return_value
                    .as_ref()
                    .is_some_and(|r| r.width_bits == 64),
                arg_count,
                wide_args,
            };
        }
    }
    ResolvedCall {
        target,
        provenance: CallProvenance::UnverifiedInternalAbi,
        import_name: None,
        clobbered_mask: volatile_mask(pe),
        required_input_mask: 0,
        wide_return: true,
        arg_count: abi_arg_slots(pe).len() as u8,
        wide_args: 0x3f,
    }
}

pub(super) struct LoopCallAnalysis {
    pub(super) resolved_targets: Map<u64, ResolvedCall>,
    pub(super) loop_fp: loop_calls::LoopCallFixpoint,
    pub(super) written: Map<u64, Set<u8>>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_loop_calls(
    image: &Image<'_>,
    pe: bool,
    plt_thunks: &Map<u64, String>,
    caller_set: &Set<u64>,
    call_targets: &Set<u64>,
    switches: &Map<u64, (switch_lower::LoweredSwitch, bool)>,
    traces: &Map<u64, Trace>,
    children: &Map<u64, Vec<u64>>,
    cycles: &[cycle::Cycle],
    frame: &AbiFramePlan,
    max_fixpoint_iters: usize,
    summary_budget: SummaryBudget,
    boundaries: Option<&crate::functions::BoundaryIndex>,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Result<LoopCallAnalysis> {
    // Resolve each direct internal call target (PLT -> VerifiedSummary -> UnverifiedInternalAbi).
    let mut resolved_targets = Map::new();
    for &target in call_targets {
        if cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        resolved_targets.insert(
            target,
            resolve_direct_target(
                image,
                target,
                pe,
                plt_thunks,
                summary_budget,
                boundaries,
                ret_cache,
                sum_cache,
                cancelled,
            ),
        );
    }

    // Build per-block call clobber/escape effects and run bounded fixed-point
    // propagation across forward edges AND loop back-edges.
    // Note: `AbiFramePlan::analyze` already enforces exact `FrameState` equality
    // (including zero `sp` drift and balanced saves) across every loop back-edge.
    let mut block_effects: Map<u64, loop_calls::BlockEffect> = Map::new();
    for &va in caller_set {
        let in_loop = cycles.iter().any(|c| c.members.contains(&va));
        let mut eff = loop_calls::BlockEffect::default();
        if let Some(tr) = traces.get(&va) {
            for step in &tr.steps {
                if in_loop && matches!(step.raw, Op::Frame { .. } | Op::PushArg { .. }) {
                    return Err(diagnostics::stop_at(
                        step.source.va,
                        "frame operation inside loop",
                    ));
                }
                match step.raw {
                    Op::DirectCall(target) => {
                        let info = &resolved_targets[&target];
                        eff.has_call = true;
                        eff.gpr_clobbers |= info.clobbered_mask & !(1u16 << 0);
                        eff.xmm_clobbers |= fp_abi::xmm_clobbered_mask(pe);
                        if info.provenance != CallProvenance::VerifiedSummary {
                            eff.mem_write = true;
                            eff.has_unverified_call = true;
                            if frame.stack_escaped {
                                eff.stack_escape = true;
                            }
                        }
                    }
                    Op::ImportCallSlot { .. } => {
                        eff.has_call = true;
                        eff.has_unverified_call = true;
                        eff.gpr_clobbers |= volatile_mask(pe) & !(1u16 << 0);
                        eff.xmm_clobbers |= fp_abi::xmm_clobbered_mask(pe);
                        eff.mem_write = true;
                        if frame.stack_escaped {
                            eff.stack_escape = true;
                        }
                    }
                    Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..) => {
                        eff.gpr_clobbers |= 1u16 << 2;
                    }
                    op if op.is_memory_write() => {
                        eff.mem_write = true;
                        if frame.stack_escaped
                            && crate::semantics::stack::stack_access_of(op).is_none()
                        {
                            eff.stack_escape = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        if let Some((s, _)) = switches.get(&va) {
            eff.gpr_clobbers |= s.clobbered_regs;
        }
        block_effects.insert(va, eff);
    }
    let loop_fp = loop_calls::analyze(
        caller_set,
        children,
        cycles,
        &block_effects,
        max_fixpoint_iters,
    )?;

    // Fail closed if any natural loop containing an unverified ABI call
    // accesses non-stack pointer/field memory (or writable globals) that may
    // alias memory mutated by the call across iterations.
    for c in cycles {
        if loop_fp
            .by_header
            .get(&c.header)
            .is_some_and(|s| s.has_unverified_call)
        {
            for &m in &c.members {
                if let Some(tr) = traces.get(&m) {
                    for step in &tr.steps {
                        if loop_calls::is_pointer_memory_op(step.raw) {
                            return Err(diagnostics::stop_at(
                                step.source.va,
                                "pointer memory access inside loop with unverified ABI call",
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut written = Map::<u64, Set<u8>>::new();
    for c in cycles {
        let slots = written.entry(c.header).or_default();
        for start in &c.members {
            if let Some(tr) = traces.get(start) {
                for s in &tr.steps {
                    if let Some(r) = s.destination
                        && r.0 < 16
                    {
                        slots.insert(r.0);
                    }
                    if matches!(s.raw, Op::DirectCall(_) | Op::ImportCallSlot { .. }) {
                        slots.insert(0);
                    }
                    if matches!(s.raw, Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..)) {
                        slots.insert(2);
                    }
                }
            }
            if let Some((s, _)) = switches.get(start) {
                for bit in 0..16u8 {
                    if (s.clobbered_regs & (1u16 << bit)) != 0 {
                        slots.insert(bit);
                    }
                }
            }
        }
    }
    Ok(LoopCallAnalysis {
        resolved_targets,
        loop_fp,
        written,
    })
}
