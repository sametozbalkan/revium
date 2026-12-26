use super::callee_flow::{CalleeFlowOutput, analyze_callee_flow};
use super::store::{StagedSummaryCache, SummaryStore};
use super::types::{
    ANALYSIS_VERSION, CallSummary, SummaryBudget, SummaryInput, SummaryMemory, SummaryReturn,
    SummaryStatus, abi_argument_position, abi_name,
};
use crate::functions::{BoundaryIndex, SharedRetContext};
use crate::semantics::{
    Slot, Span, display, frames,
    llil::{self, mask_to_reg_names},
};
use crate::structure::ExpansionBudget;
use crate::{Image, structure::Kind};
use revium_core::Va;
use std::collections::{BTreeMap, BTreeSet};

/// Result of summarizing one callee, paired with its call-tree height.
pub(super) struct CalleeOutcome {
    pub(super) summary: CallSummary,
    pub(super) subtree_depth: usize,
}

/// Summarize one specific callee target directly (used by `abi_calls` to query
/// machine-verified IPA-RA summaries without spending budget on unrelated siblings).
pub(crate) fn summarize_single_callee(
    image: &Image<'_>,
    callee_va: u64,
    budget: SummaryBudget,
) -> CallSummary {
    let pe = image.header.is_none();
    let mut store = SummaryStore::new("", pe);
    let mut ephemeral = BTreeMap::new();
    let mut visiting = Vec::new();
    let mut recursive_nodes = BTreeSet::new();
    summarize_callee(
        image,
        callee_va,
        pe,
        budget,
        &mut store,
        &mut ephemeral,
        &mut visiting,
        &mut recursive_nodes,
        0,
    )
}

/// Summarize one specific callee using an atomic [`StagedSummaryCache`] and shared
/// immutable boundary/returnability state. Returns `None` if `cancelled()` fires,
/// without mutating any cache.
#[allow(clippy::too_many_arguments)]
pub(crate) fn summarize_single_callee_cached(
    image: &Image<'_>,
    callee_va: u64,
    budget: SummaryBudget,
    cache: &mut StagedSummaryCache<'_>,
    boundaries: Option<&BoundaryIndex>,
    ret_cache: &mut Option<&mut SharedRetContext<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Option<CallSummary> {
    if cancelled() {
        return None;
    }
    let root_key = (
        callee_va,
        budget.max_blocks,
        budget.max_lines,
        budget.max_depth,
        budget.max_callees,
    );
    if !cache.is_legacy()
        && let Some((cached, from_base)) = cache.peek_root_with_source(root_key)
    {
        if from_base {
            cache.record_hit();
        }
        return Some(cached);
    }
    let pe = image.header.is_none();
    let mut ephemeral = BTreeMap::new();
    let mut query_budget_used = BTreeSet::new();
    let mut visiting = Vec::new();
    let mut recursive_nodes = BTreeSet::new();
    let out = summarize_callee_cached(
        image,
        callee_va,
        pe,
        budget,
        cache,
        boundaries,
        ret_cache,
        &mut ephemeral,
        &mut query_budget_used,
        &mut visiting,
        &mut recursive_nodes,
        0,
        cancelled,
    )?;
    if !cache.is_legacy() {
        cache.insert_root(root_key, out.summary.clone());
    }
    Some(out.summary)
}

/// Returns true if adding `callee` and `deps` to `used` stays within `max_callees`.
fn fits_callee_budget(used: &BTreeSet<u64>, callee: u64, deps: &[u64], max_callees: usize) -> bool {
    let mut count = used.len();
    if !used.contains(&callee) {
        count += 1;
        if count > max_callees {
            return false;
        }
    }
    for &dep in deps {
        if !used.contains(&dep) {
            count += 1;
            if count > max_callees {
                return false;
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn summarize_callee_cached(
    image: &Image<'_>,
    callee_va: u64,
    pe: bool,
    budget: SummaryBudget,
    cache: &mut StagedSummaryCache<'_>,
    boundaries: Option<&BoundaryIndex>,
    ret_cache: &mut Option<&mut SharedRetContext<'_>>,
    ephemeral: &mut BTreeMap<u64, CallSummary>,
    query_budget_used: &mut BTreeSet<u64>,
    visiting: &mut Vec<u64>,
    recursive_nodes: &mut BTreeSet<u64>,
    depth: usize,
    cancelled: &dyn Fn() -> bool,
) -> Option<CalleeOutcome> {
    if cancelled() {
        return None;
    }
    let abi = abi_name(pe);

    if let Some(pos) = visiting.iter().position(|&va| va == callee_va) {
        for &node in &visiting[pos..] {
            recursive_nodes.insert(node);
        }
        return Some(CalleeOutcome {
            summary: CallSummary::conservative(
                callee_va,
                abi,
                SummaryStatus::Recursive,
                format!("Recursive call cycle involving {callee_va:#x}"),
                vec![callee_va],
                Vec::new(),
                Vec::new(),
                0,
                Vec::new(),
            ),
            subtree_depth: 0,
        });
    }

    if depth > budget.max_depth {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::BudgetExhausted,
            format!("Interprocedural call depth exceeded {}", budget.max_depth),
            vec![callee_va],
            Vec::new(),
            Vec::new(),
            0,
            Vec::new(),
        );
        ephemeral.insert(callee_va, s.clone());
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: 0,
        });
    }

    if let Some((cached, from_base)) =
        cache.peek_with_source(callee_va, budget.max_blocks, budget.max_lines)
    {
        let accepted = if cache.is_legacy() {
            true
        } else {
            let depth_ok = depth.saturating_add(cached.subtree_depth) <= budget.max_depth;
            let budget_ok = fits_callee_budget(
                query_budget_used,
                callee_va,
                &cached.summary.dependencies,
                budget.max_callees,
            );
            // M2: reject cache hit if FIFO eviction dropped any transitive dependency.
            let deps_present = cached.summary.dependencies.iter().all(|&dep| {
                cache
                    .peek(dep, budget.max_blocks, budget.max_lines)
                    .is_some()
            });
            depth_ok && budget_ok && deps_present
        };
        if accepted {
            if from_base {
                cache.record_hit();
            }
            query_budget_used.insert(callee_va);
            query_budget_used.extend(cached.summary.dependencies.iter().copied());
            return Some(CalleeOutcome {
                summary: cached.summary,
                subtree_depth: cached.subtree_depth,
            });
        }
        if from_base {
            cache.record_miss();
        }
    } else {
        cache.record_miss();
    }

    if !query_budget_used.contains(&callee_va) && query_budget_used.len() >= budget.max_callees {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::BudgetExhausted,
            format!("Callee summary budget exceeded {}", budget.max_callees),
            vec![callee_va],
            Vec::new(),
            Vec::new(),
            0,
            Vec::new(),
        );
        ephemeral.insert(callee_va, s.clone());
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: 0,
        });
    }

    let graph = match image.function_structure_with_shared_state(
        Some(Va(callee_va)),
        ExpansionBudget::local_default(),
        boundaries,
        ret_cache,
        cancelled,
    ) {
        Ok(g) => g,
        Err(_) => {
            if cancelled() {
                return None;
            }
            let s = CallSummary::conservative(
                callee_va,
                abi,
                SummaryStatus::Unresolved,
                format!("Callee target {callee_va:#x} could not be decoded"),
                vec![callee_va],
                Vec::new(),
                Vec::new(),
                0,
                Vec::new(),
            );
            query_budget_used.insert(callee_va);
            cache.insert(budget.max_blocks, budget.max_lines, s.clone(), 0);
            return Some(CalleeOutcome {
                summary: s,
                subtree_depth: 0,
            });
        }
    };

    if cancelled() {
        return None;
    }

    if graph.blocks.len() > budget.max_blocks || graph.lines.len() > budget.max_lines {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::BudgetExhausted,
            format!(
                "Callee {callee_va:#x} exceeds {} blocks or {} lines",
                budget.max_blocks, budget.max_lines
            ),
            vec![callee_va],
            Vec::new(),
            Vec::new(),
            0,
            Vec::new(),
        );
        query_budget_used.insert(callee_va);
        cache.insert(budget.max_blocks, budget.max_lines, s.clone(), 0);
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: 0,
        });
    }

    let Ok(llil_report) = llil::lift_graph(&graph) else {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::Partial,
            format!("LLIL lifting failed for {callee_va:#x}"),
            vec![callee_va],
            Vec::new(),
            Vec::new(),
            0,
            Vec::new(),
        );
        query_budget_used.insert(callee_va);
        cache.insert(budget.max_blocks, budget.max_lines, s.clone(), 0);
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: 0,
        });
    };

    let source_spans: Vec<Span> = llil_report
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter().map(|op| op.source))
        .collect();
    let opaque_barriers = llil_report.opaque_instructions;
    let frame = frames::analyze(&graph, pe);

    visiting.push(callee_va);
    let mut nested_calls = BTreeSet::new();
    let mut dependencies = BTreeSet::new();
    let mut sub_summaries: BTreeMap<u64, CallSummary> = BTreeMap::new();
    let mut has_unresolved_call = false;
    let mut has_budget_exhausted_sub = false;
    let mut has_partial_sub = false;
    let mut has_recursive_sub = false;
    let mut max_sub_depth = 0usize;

    for edge in graph.edges.iter().filter(|e| e.kind == Kind::Call) {
        let Some(target) = edge.to else {
            has_unresolved_call = true;
            continue;
        };
        if !nested_calls.insert(target) {
            continue;
        }
        let Some(sub_out) = summarize_callee_cached(
            image,
            target,
            pe,
            budget,
            cache,
            boundaries,
            ret_cache,
            ephemeral,
            query_budget_used,
            visiting,
            recursive_nodes,
            depth + 1,
            cancelled,
        ) else {
            visiting.pop();
            return None;
        };
        max_sub_depth = max_sub_depth.max(sub_out.subtree_depth + 1);
        let sub = sub_out.summary;
        dependencies.insert(target);
        dependencies.extend(sub.dependencies.iter().copied());
        match sub.status {
            SummaryStatus::Verified => {}
            SummaryStatus::Recursive => has_recursive_sub = true,
            SummaryStatus::BudgetExhausted => has_budget_exhausted_sub = true,
            SummaryStatus::Unresolved => has_unresolved_call = true,
            SummaryStatus::Partial => has_partial_sub = true,
        }
        sub_summaries.insert(target, sub);
    }
    visiting.pop();

    let nested_vec: Vec<u64> = nested_calls.into_iter().collect();
    let deps_vec: Vec<u64> = dependencies.into_iter().collect();

    if recursive_nodes.contains(&callee_va) || has_recursive_sub {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::Recursive,
            format!("Recursive call cycle at {callee_va:#x}"),
            vec![callee_va],
            nested_vec,
            deps_vec,
            opaque_barriers,
            source_spans,
        );
        // Never persist cycle-derived Recursive summaries across callers (Hazard C).
        ephemeral.insert(callee_va, s.clone());
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: max_sub_depth,
        });
    }

    if has_budget_exhausted_sub {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::BudgetExhausted,
            format!("Nested callee from {callee_va:#x} exceeded summary budget"),
            vec![callee_va],
            nested_vec,
            deps_vec,
            opaque_barriers,
            source_spans,
        );
        ephemeral.insert(callee_va, s.clone());
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: max_sub_depth,
        });
    }

    if !graph.gaps.is_empty() || has_unresolved_call {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            if has_unresolved_call {
                SummaryStatus::Unresolved
            } else {
                SummaryStatus::Partial
            },
            if has_unresolved_call {
                "Callee performs an unresolved or indirect call"
            } else {
                "Callee graph has decoding gaps"
            },
            vec![callee_va],
            nested_vec,
            deps_vec,
            opaque_barriers,
            source_spans,
        );
        query_budget_used.insert(callee_va);
        cache.insert(
            budget.max_blocks,
            budget.max_lines,
            s.clone(),
            max_sub_depth,
        );
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: max_sub_depth,
        });
    }

    if has_partial_sub || opaque_barriers > 0 {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::Partial,
            if opaque_barriers > 0 {
                format!("Callee has {opaque_barriers} opaque barrier(s)")
            } else {
                "Callee calls a partially analyzed function".into()
            },
            llil_report.barriers.iter().map(|b| b.va).collect(),
            nested_vec,
            deps_vec,
            opaque_barriers,
            source_spans,
        );
        query_budget_used.insert(callee_va);
        cache.insert(
            budget.max_blocks,
            budget.max_lines,
            s.clone(),
            max_sub_depth,
        );
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: max_sub_depth,
        });
    }

    let Some(flow) = analyze_callee_flow(callee_va, pe, &graph, &llil_report, &sub_summaries)
    else {
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::BudgetExhausted,
            "Callee dataflow iteration limit reached",
            vec![callee_va],
            nested_vec,
            deps_vec,
            opaque_barriers,
            source_spans,
        );
        query_budget_used.insert(callee_va);
        cache.insert(
            budget.max_blocks,
            budget.max_lines,
            s.clone(),
            max_sub_depth,
        );
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: max_sub_depth,
        });
    };
    let CalleeFlowOutput {
        first_reads,
        ptr_reads,
        ptr_writes,
        mem_effects,
        unknown_mem_sites,
        unknown_mem_reason,
        clobbers_flags,
        return_sites,
        return_writers,
        return_wide,
        return_kind,
        return_may_be_entry,
        has_indirect_jump,
        all_returns_balanced,
        final_clobbered_unsaved,
        has_unmodeled_xmm_effect,
        has_conservative_barrier,
    } = flow;

    let _ = frame;
    if has_unmodeled_xmm_effect || has_conservative_barrier {
        let barrier_sites = if unknown_mem_sites.is_empty() {
            vec![callee_va]
        } else {
            unknown_mem_sites.into_iter().collect()
        };
        let reason = unknown_mem_reason.unwrap_or_else(|| {
            if has_unmodeled_xmm_effect {
                "Scalar/vector float operation requires XMM summary modeling".into()
            } else {
                "Instruction effect requires conservative summary barrier".into()
            }
        });
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::Partial,
            reason,
            barrier_sites,
            nested_vec,
            deps_vec,
            opaque_barriers,
            source_spans,
        );
        query_budget_used.insert(callee_va);
        cache.insert(
            budget.max_blocks,
            budget.max_lines,
            s.clone(),
            max_sub_depth,
        );
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: max_sub_depth,
        });
    }
    if return_sites.is_empty() || has_indirect_jump || !all_returns_balanced {
        let reason = if return_sites.is_empty() {
            "Callee has no modeled return path"
        } else if has_indirect_jump {
            "Callee contains an indirect jump"
        } else {
            "Callee stack frame or register save/restore is not balanced across all returns"
        };
        let s = CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::Partial,
            reason,
            vec![callee_va],
            nested_vec,
            deps_vec,
            opaque_barriers,
            source_spans,
        );
        query_budget_used.insert(callee_va);
        cache.insert(
            budget.max_blocks,
            budget.max_lines,
            s.clone(),
            max_sub_depth,
        );
        return Some(CalleeOutcome {
            summary: s,
            subtree_depth: max_sub_depth,
        });
    }

    let mut inputs = Vec::new();
    for slot in 0..16u8 {
        if let Some((width_bits, span)) = first_reads[slot as usize] {
            inputs.push(SummaryInput {
                register: display::slot(Slot(slot)).into(),
                slot,
                argument_position: abi_argument_position(slot, pe),
                width_bits,
                first_read: span.va,
                first_read_span: span,
                pointer_read: ptr_reads[slot as usize],
                pointer_written: ptr_writes[slot as usize],
            });
        }
    }
    inputs.sort_by_key(|i| (i.argument_position.unwrap_or(usize::MAX), i.slot));

    let return_value = if !return_writers.is_empty() {
        Some(SummaryReturn {
            register: if return_wide { "rax" } else { "eax" }.into(),
            width_bits: if return_wide { 64 } else { 32 },
            writers: return_writers.into_iter().collect(),
            return_sites: return_sites.into_iter().collect(),
            verified: !return_may_be_entry,
            kind: if return_may_be_entry {
                "partial".into()
            } else {
                return_kind.unwrap_or_else(|| "computed".into())
            },
        })
    } else {
        None
    };

    let clobbered_mask = final_clobbered_unsaved & !(1u16 << 4);
    let preserved_mask = (!clobbered_mask) & !(1u16 << 4);

    let memory = if !unknown_mem_sites.is_empty() {
        SummaryMemory::unknown_barrier(
            unknown_mem_sites.into_iter().collect(),
            unknown_mem_reason.unwrap_or_else(|| "Unknown memory effect".into()),
        )
    } else if !mem_effects.is_empty() {
        SummaryMemory {
            kind: "Proven".into(),
            effects: mem_effects.into_values().collect(),
            barrier_sites: Vec::new(),
            reason: None,
        }
    } else {
        SummaryMemory::none()
    };

    let summary = CallSummary {
        callee: callee_va,
        abi: abi.into(),
        analysis_version: ANALYSIS_VERSION,
        status: SummaryStatus::Verified,
        reason: None,
        inputs,
        return_value,
        clobbered_regs: mask_to_reg_names(clobbered_mask),
        preserved_regs: mask_to_reg_names(preserved_mask),
        clobbers_flags,
        memory,
        rsp_delta: Some(0),
        nested_calls: nested_vec,
        dependencies: deps_vec,
        opaque_barriers,
        source_spans,
    };
    query_budget_used.insert(callee_va);
    cache.insert(
        budget.max_blocks,
        budget.max_lines,
        summary.clone(),
        max_sub_depth,
    );
    Some(CalleeOutcome {
        summary,
        subtree_depth: max_sub_depth,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn summarize_callee(
    image: &Image<'_>,
    callee_va: u64,
    pe: bool,
    budget: SummaryBudget,
    store: &mut SummaryStore,
    ephemeral: &mut BTreeMap<u64, CallSummary>,
    visiting: &mut Vec<u64>,
    recursive_nodes: &mut BTreeSet<u64>,
    depth: usize,
) -> CallSummary {
    if let Some(cached) = store.get(callee_va) {
        return cached.clone();
    }
    let mut staged = StagedSummaryCache::new_legacy(store);
    let mut query_budget_used: BTreeSet<u64> = store.entries().keys().copied().collect();
    let mut no_ret = None;
    let out = summarize_callee_cached(
        image,
        callee_va,
        pe,
        budget,
        &mut staged,
        None,
        &mut no_ret,
        ephemeral,
        &mut query_budget_used,
        visiting,
        recursive_nodes,
        depth,
        &|| false,
    )
    .expect("uncancellable summary extraction cannot be cancelled");
    let (new_entries, _, _) = staged.into_staged();
    for entry in new_entries.into_values() {
        store.insert(entry.summary);
    }
    out.summary
}

/// Summarize direct internal `Call` targets from `report.graph` into `store`,
/// skipping self-recursion and PLT/IAT import thunks.
#[allow(dead_code)]
pub fn collect_direct_callee_summaries(
    image: &Image<'_>,
    report: &crate::semantics::Report,
    store: &mut SummaryStore,
) {
    let pe = image.format() == "PE32+";
    store.ensure_context(&image.sha256(), pe);
    let budget = SummaryBudget::default();
    let (plt_thunks, _) = crate::semantics::flow::abi_import_maps(image);
    let mut ephemeral = BTreeMap::new();
    let mut visiting = vec![report.graph.root];
    let mut recursive_nodes = BTreeSet::new();

    let mut targets = BTreeSet::new();
    for edge in report.graph.edges.iter().filter(|e| e.kind == Kind::Call) {
        if let Some(target) = edge.to
            && target != report.graph.root
            && !plt_thunks.contains_key(&target)
        {
            targets.insert(target);
        }
    }

    for target in targets {
        if store.get(target).is_some() {
            continue;
        }
        let _ = summarize_callee(
            image,
            target,
            pe,
            budget,
            store,
            &mut ephemeral,
            &mut visiting,
            &mut recursive_nodes,
            0,
        );
    }
}
