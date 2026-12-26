use super::extract::{summarize_callee, summarize_callee_cached};
use super::store::{StagedSummaryCache, SummaryStore};
use super::types::{
    ANALYSIS_VERSION, CallSummary, InterproceduralReport, ProvenanceHop, SummarizedCall,
    SummaryBudget, SummaryStatus, abi_argument_position, abi_name,
};
use crate::functions::{BoundaryIndex, SharedRetContext};
use crate::semantics::{
    Slot, display,
    llil::{self, mask_to_reg_names},
};
use crate::{
    Image,
    structure::{Kind, Structure},
};
use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, InstructionInfoFactory, OpAccess};
use revium_core::Va;
use std::collections::{BTreeMap, BTreeSet};

/// Observe local caller block writes before a call site and first `eax`/`rax`
/// read in the continuation block.
fn caller_boundary_evidence(
    graph: &Structure,
    pe: bool,
) -> (BTreeMap<u64, BTreeMap<u8, u64>>, BTreeMap<u64, u64>) {
    let mut factory = InstructionInfoFactory::new();
    let call_sites: BTreeSet<u64> = graph
        .edges
        .iter()
        .filter(|e| e.kind == Kind::Call)
        .map(|e| e.from)
        .collect();
    let mut resumes = BTreeMap::new();
    for edge in graph.edges.iter().filter(|e| e.kind == Kind::Call) {
        if let Some(resume) = graph
            .outgoing(edge.from)
            .find(|e| e.kind == Kind::Next)
            .and_then(|e| e.to)
        {
            resumes.insert(resume, edge.from);
        }
    }

    let mut pre_writes: BTreeMap<u64, BTreeMap<u8, u64>> = BTreeMap::new();
    let mut resume_reads: BTreeMap<u64, u64> = BTreeMap::new();

    for block in &graph.blocks {
        let ends_call = call_sites.contains(&block.last);
        let mut after = resumes.get(&block.start).copied();
        if !ends_call && after.is_none() {
            continue;
        }
        let mut latest_writes: BTreeMap<u8, u64> = BTreeMap::new();
        for (&va, line) in graph.lines.range(block.start..=block.last) {
            if ends_call && va == block.last {
                break;
            }
            let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
            if ins.is_invalid() || ins.len() != line.bytes.len() {
                break;
            }
            let is_self_xor_eax = ins.mnemonic() == iced_x86::Mnemonic::Xor
                && ins.op_count() == 2
                && ins.op0_register() == ins.op1_register()
                && ins.op0_register().full_register() == iced_x86::Register::RAX;
            let mut reads_eax = false;
            let mut touches_eax = false;
            for usage in factory.info(&ins).used_registers() {
                let reg = usage.register();
                let full = reg.full_register();
                if !full.is_gpr64() {
                    continue;
                }
                let slot = full.number() as u8;
                let access = usage.access();
                if slot == 0 {
                    touches_eax = true;
                    if !is_self_xor_eax {
                        reads_eax |= matches!(access, OpAccess::Read | OpAccess::ReadWrite)
                            && (reg.is_gpr32() || reg.is_gpr64());
                    }
                }
                if ends_call {
                    match access {
                        OpAccess::Write | OpAccess::ReadWrite
                            if reg.is_gpr32() || reg.is_gpr64() =>
                        {
                            latest_writes.insert(slot, va);
                        }
                        OpAccess::Write
                        | OpAccess::ReadWrite
                        | OpAccess::CondWrite
                        | OpAccess::ReadCondWrite => {
                            latest_writes.remove(&slot);
                        }
                        _ => {}
                    }
                }
            }
            if touches_eax
                && let Some(site) = after.take()
                && reads_eax
            {
                resume_reads.insert(site, va);
            }
            if !ends_call && after.is_none() {
                break;
            }
        }
        if ends_call {
            // Keep ABI argument writes + any register writes for caller provenance.
            let _ = pe;
            pre_writes.insert(block.last, latest_writes);
        }
    }

    (pre_writes, resume_reads)
}

impl Image<'_> {
    /// Analyze using an atomic [`StagedSummaryCache`] and optional pre-built
    /// caller [`Structure`] / shared [`BoundaryIndex`] / returnability cache.
    ///
    /// Preserves exact isolated parity: `summary_reused` reflects only intra-root
    /// reuse (`seen_in_caller`), never cross-root cache warmth (Hazard D), and
    /// `max_callees` is enforced per root query rather than by total store size.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn analyze_interprocedural_staged(
        &self,
        seed: Option<Va>,
        prebuilt_graph: Option<&Structure>,
        budget: SummaryBudget,
        cache: &mut StagedSummaryCache<'_>,
        boundaries: Option<&BoundaryIndex>,
        ret_cache: &mut Option<&mut SharedRetContext<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<InterproceduralReport> {
        if cancelled() {
            anyhow::bail!("analysis cancelled");
        }
        let pe = self.header.is_none();
        let owned_graph;
        let graph = match prebuilt_graph.filter(|g| g.local_only) {
            Some(g) => g,
            None => {
                owned_graph = self.function_structure_with_shared_state(
                    seed,
                    crate::structure::ExpansionBudget::local_default(),
                    boundaries,
                    ret_cache,
                    cancelled,
                )?;
                &owned_graph
            }
        };
        let llil_report = llil::lift_graph(graph)?;
        let (pre_writes, resume_reads) = caller_boundary_evidence(graph, pe);

        let mut call_edges: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == Kind::Call)
            .collect();
        call_edges.sort_by_key(|e| e.from);

        let mut seen_in_caller = BTreeSet::new();
        let mut referenced_callees = BTreeSet::new();
        let mut query_summaries: BTreeMap<u64, CallSummary> = BTreeMap::new();
        let mut query_budget_used = BTreeSet::new();
        let mut ephemeral_summaries = BTreeMap::new();
        let mut calls = Vec::new();

        for edge in call_edges {
            if cancelled() {
                anyhow::bail!("analysis cancelled");
            }
            let site = edge.from;
            let target = edge.to;
            let resume = graph
                .outgoing(site)
                .find(|e| e.kind == Kind::Next)
                .and_then(|e| e.to);

            let Some(callee_va) = target else {
                let mut provenance = Vec::new();
                if let Some(writes) = pre_writes.get(&site) {
                    for (&slot, &wva) in writes {
                        if let Some(pos) = abi_argument_position(slot, pe) {
                            provenance.push(ProvenanceHop {
                                role: "caller_arg_write".into(),
                                va: wva,
                                register: Some(display::slot(Slot(slot)).into()),
                                detail: format!(
                                    "Nearby write to {} (possible #{pos}) before indirect call",
                                    display::slot(Slot(slot))
                                ),
                            });
                        }
                    }
                }
                provenance.push(ProvenanceHop {
                    role: "barrier".into(),
                    va: site,
                    register: None,
                    detail: "Indirect call target unresolved; all GPRs and memory barriered".into(),
                });
                calls.push(SummarizedCall {
                    site,
                    target: None,
                    resume,
                    status: "Indirect call (Unresolved)".into(),
                    verified: false,
                    summary_status: Some(SummaryStatus::Unresolved),
                    summary_reused: false,
                    memory_barrier: true,
                    clobbered_regs: mask_to_reg_names(0xffff),
                    preserved_regs: Vec::new(),
                    arguments: Vec::new(),
                    result: None,
                    provenance,
                });
                continue;
            };

            let reused = !seen_in_caller.insert(callee_va);
            let mut visiting = vec![graph.root];
            let mut recursive_nodes = BTreeSet::new();
            let Some(outcome) = summarize_callee_cached(
                self,
                callee_va,
                pe,
                budget,
                cache,
                boundaries,
                ret_cache,
                &mut ephemeral_summaries,
                &mut query_budget_used,
                &mut visiting,
                &mut recursive_nodes,
                1,
                cancelled,
            ) else {
                anyhow::bail!("analysis cancelled");
            };
            let summary = outcome.summary;
            referenced_callees.insert(callee_va);
            referenced_callees.extend(summary.dependencies.iter().copied());
            query_summaries.insert(callee_va, summary.clone());

            let verified = summary.status == SummaryStatus::Verified;
            let memory_barrier = summary.has_memory_write_barrier();
            let status_text = match summary.status {
                SummaryStatus::Verified => {
                    if reused {
                        "Verified summary (reused)".into()
                    } else {
                        "Verified summary".into()
                    }
                }
                SummaryStatus::Recursive => "Recursive call".into(),
                SummaryStatus::BudgetExhausted => "Budget exhausted".into(),
                SummaryStatus::Unresolved => "Unresolved target".into(),
                SummaryStatus::Partial => summary
                    .reason
                    .clone()
                    .unwrap_or_else(|| "Partial callee summary".into()),
            };

            let mut provenance = Vec::new();
            let mut arguments = Vec::new();
            let writes_before = pre_writes.get(&site);

            if verified {
                for inp in &summary.inputs {
                    let producer = writes_before.and_then(|w| w.get(&inp.slot).copied());
                    if let Some(pva) = producer {
                        provenance.push(ProvenanceHop {
                            role: "caller_arg_write".into(),
                            va: pva,
                            register: Some(inp.register.clone()),
                            detail: format!(
                                "Caller writes {} at {pva:#x} before call {site:#x}",
                                inp.register
                            ),
                        });
                    }
                    let label = inp
                        .argument_position
                        .map_or_else(|| "live-in".into(), |p| format!("#{p}"));
                    let origin = producer.map_or_else(|| "entry".into(), |a| format!("{a:#x}"));
                    arguments.push(format!(
                        "{label} {} from {origin} read at {:#x}",
                        inp.register, inp.first_read
                    ));
                }
            }

            provenance.push(ProvenanceHop {
                role: "call_site".into(),
                va: site,
                register: None,
                detail: format!(
                    "Call {callee_va:#x} ({}{})",
                    summary.status.as_str(),
                    if reused { ", reused" } else { "" }
                ),
            });

            if verified {
                for inp in &summary.inputs {
                    provenance.push(ProvenanceHop {
                        role: "callee_arg_read".into(),
                        va: inp.first_read,
                        register: Some(inp.register.clone()),
                        detail: format!(
                            "Callee {callee_va:#x} reads {} at {:#x}",
                            inp.register, inp.first_read
                        ),
                    });
                }
                for eff in &summary.memory.effects {
                    if eff.direction != "read" {
                        provenance.push(ProvenanceHop {
                            role: "callee_mem_write".into(),
                            va: eff.site,
                            register: Some(eff.base_register.clone()),
                            detail: format!(
                                "Callee writes [{} + {:#x}] ({} bits) at {:#x}",
                                eff.base_register, eff.offset, eff.width_bits, eff.site
                            ),
                        });
                    }
                }
                for &nested in &summary.nested_calls {
                    provenance.push(ProvenanceHop {
                        role: "nested_call".into(),
                        va: nested,
                        register: None,
                        detail: format!("Composed nested summary {nested:#x}"),
                    });
                }
                if let Some(ret) = &summary.return_value {
                    for &wva in &ret.writers {
                        provenance.push(ProvenanceHop {
                            role: "callee_return_write".into(),
                            va: wva,
                            register: Some(ret.register.clone()),
                            detail: format!("Callee writes return {} at {wva:#x}", ret.register),
                        });
                    }
                    for &rva in &ret.return_sites {
                        provenance.push(ProvenanceHop {
                            role: "callee_return".into(),
                            va: rva,
                            register: Some(ret.register.clone()),
                            detail: format!("Callee returns at {rva:#x}"),
                        });
                    }
                }
                if let Some(&use_va) = resume_reads.get(&site) {
                    provenance.push(ProvenanceHop {
                        role: "caller_resume_use".into(),
                        va: use_va,
                        register: Some(
                            summary
                                .return_value
                                .as_ref()
                                .map_or_else(|| "eax".into(), |r| r.register.clone()),
                        ),
                        detail: format!("Caller consumes return value at {use_va:#x}"),
                    });
                }
            } else {
                provenance.push(ProvenanceHop {
                    role: "barrier".into(),
                    va: site,
                    register: None,
                    detail: format!(
                        "{}: {}",
                        summary.status.as_str(),
                        summary.reason.as_deref().unwrap_or("conservative barrier")
                    ),
                });
            }

            let result = summary.return_value.as_ref().map(|r| {
                let writer = r
                    .writers
                    .first()
                    .map_or_else(|| "?".into(), |a| format!("{a:#x}"));
                let ret_va = r
                    .return_sites
                    .first()
                    .map_or_else(|| "?".into(), |a| format!("{a:#x}"));
                format!("{} from {writer} via {ret_va}", r.register)
            });

            calls.push(SummarizedCall {
                site,
                target: Some(callee_va),
                resume,
                status: status_text,
                verified,
                summary_status: Some(summary.status),
                summary_reused: reused,
                memory_barrier,
                clobbered_regs: summary.clobbered_regs.clone(),
                preserved_regs: summary.preserved_regs.clone(),
                arguments,
                result,
                provenance,
            });
        }

        let summaries: Vec<CallSummary> = referenced_callees
            .into_iter()
            .filter_map(|va| {
                query_summaries
                    .get(&va)
                    .cloned()
                    .or_else(|| {
                        cache
                            .peek(va, budget.max_blocks, budget.max_lines)
                            .map(|c| c.summary)
                    })
                    .or_else(|| ephemeral_summaries.get(&va).cloned())
            })
            .collect();

        Ok(InterproceduralReport {
            root: graph.root,
            abi: abi_name(pe).into(),
            analysis_version: ANALYSIS_VERSION,
            llil: llil_report,
            summaries,
            calls,
        })
    }

    /// Analyze the selected root function with layered LLIL and bottom-up
    /// reusable interprocedural call summaries.
    pub fn analyze_interprocedural(
        &self,
        seed: Option<Va>,
        budget: SummaryBudget,
    ) -> Result<InterproceduralReport> {
        let pe = self.header.is_none();
        let mut store = SummaryStore::new("ephemeral", pe);
        self.analyze_interprocedural_with_store(seed, budget, &mut store)
    }

    /// Analyze with a caller-owned `SummaryStore` so summaries can be reused
    /// across roots and selectively invalidated when dependencies change.
    pub fn analyze_interprocedural_with_store(
        &self,
        seed: Option<Va>,
        budget: SummaryBudget,
        store: &mut SummaryStore,
    ) -> Result<InterproceduralReport> {
        let pe = self.header.is_none();
        let graph = self.function_structure(seed)?;
        let llil_report = llil::lift_graph(&graph)?;
        let (pre_writes, resume_reads) = caller_boundary_evidence(&graph, pe);

        let mut call_edges: Vec<_> = graph
            .edges
            .iter()
            .filter(|e| e.kind == Kind::Call)
            .collect();
        call_edges.sort_by_key(|e| e.from);

        let mut seen_in_caller = BTreeSet::new();
        let mut referenced_callees = BTreeSet::new();
        let mut ephemeral_summaries = BTreeMap::new();
        let mut calls = Vec::new();

        for edge in call_edges {
            let site = edge.from;
            let target = edge.to;
            let resume = graph
                .outgoing(site)
                .find(|e| e.kind == Kind::Next)
                .and_then(|e| e.to);

            let Some(callee_va) = target else {
                let mut provenance = Vec::new();
                if let Some(writes) = pre_writes.get(&site) {
                    for (&slot, &wva) in writes {
                        if let Some(pos) = abi_argument_position(slot, pe) {
                            provenance.push(ProvenanceHop {
                                role: "caller_arg_write".into(),
                                va: wva,
                                register: Some(display::slot(Slot(slot)).into()),
                                detail: format!(
                                    "Nearby write to {} (possible #{pos}) before indirect call",
                                    display::slot(Slot(slot))
                                ),
                            });
                        }
                    }
                }
                provenance.push(ProvenanceHop {
                    role: "barrier".into(),
                    va: site,
                    register: None,
                    detail: "Indirect call target unresolved; all GPRs and memory barriered".into(),
                });
                calls.push(SummarizedCall {
                    site,
                    target: None,
                    resume,
                    status: "Indirect call (Unresolved)".into(),
                    verified: false,
                    summary_status: Some(SummaryStatus::Unresolved),
                    summary_reused: false,
                    memory_barrier: true,
                    clobbered_regs: mask_to_reg_names(0xffff),
                    preserved_regs: Vec::new(),
                    arguments: Vec::new(),
                    result: None,
                    provenance,
                });
                continue;
            };

            let already_cached =
                store.get(callee_va).is_some() || seen_in_caller.contains(&callee_va);
            let mut visiting = vec![graph.root];
            let mut recursive_nodes = BTreeSet::new();
            let summary = summarize_callee(
                self,
                callee_va,
                pe,
                budget,
                store,
                &mut ephemeral_summaries,
                &mut visiting,
                &mut recursive_nodes,
                1,
            );
            let reused = already_cached || !seen_in_caller.insert(callee_va);
            referenced_callees.insert(callee_va);
            referenced_callees.extend(summary.dependencies.iter().copied());

            let verified = summary.status == SummaryStatus::Verified;
            let memory_barrier = summary.has_memory_write_barrier();
            let status_text = match summary.status {
                SummaryStatus::Verified => {
                    if reused {
                        "Verified summary (reused)".into()
                    } else {
                        "Verified summary".into()
                    }
                }
                SummaryStatus::Recursive => "Recursive call".into(),
                SummaryStatus::BudgetExhausted => "Budget exhausted".into(),
                SummaryStatus::Unresolved => "Unresolved target".into(),
                SummaryStatus::Partial => summary
                    .reason
                    .clone()
                    .unwrap_or_else(|| "Partial callee summary".into()),
            };

            let mut provenance = Vec::new();
            let mut arguments = Vec::new();
            let writes_before = pre_writes.get(&site);

            if verified {
                for inp in &summary.inputs {
                    let producer = writes_before.and_then(|w| w.get(&inp.slot).copied());
                    if let Some(pva) = producer {
                        provenance.push(ProvenanceHop {
                            role: "caller_arg_write".into(),
                            va: pva,
                            register: Some(inp.register.clone()),
                            detail: format!(
                                "Caller writes {} at {pva:#x} before call {site:#x}",
                                inp.register
                            ),
                        });
                    }
                    let label = inp
                        .argument_position
                        .map_or_else(|| "live-in".into(), |p| format!("#{p}"));
                    let origin = producer.map_or_else(|| "entry".into(), |a| format!("{a:#x}"));
                    arguments.push(format!(
                        "{label} {} from {origin} read at {:#x}",
                        inp.register, inp.first_read
                    ));
                }
            }

            provenance.push(ProvenanceHop {
                role: "call_site".into(),
                va: site,
                register: None,
                detail: format!(
                    "Call {callee_va:#x} ({}{})",
                    summary.status.as_str(),
                    if reused { ", reused" } else { "" }
                ),
            });

            if verified {
                for inp in &summary.inputs {
                    provenance.push(ProvenanceHop {
                        role: "callee_arg_read".into(),
                        va: inp.first_read,
                        register: Some(inp.register.clone()),
                        detail: format!(
                            "Callee {callee_va:#x} reads {} at {:#x}",
                            inp.register, inp.first_read
                        ),
                    });
                }
                for eff in &summary.memory.effects {
                    if eff.direction != "read" {
                        provenance.push(ProvenanceHop {
                            role: "callee_mem_write".into(),
                            va: eff.site,
                            register: Some(eff.base_register.clone()),
                            detail: format!(
                                "Callee writes [{} + {:#x}] ({} bits) at {:#x}",
                                eff.base_register, eff.offset, eff.width_bits, eff.site
                            ),
                        });
                    }
                }
                for &nested in &summary.nested_calls {
                    provenance.push(ProvenanceHop {
                        role: "nested_call".into(),
                        va: nested,
                        register: None,
                        detail: format!("Composed nested summary {nested:#x}"),
                    });
                }
                if let Some(ret) = &summary.return_value {
                    for &wva in &ret.writers {
                        provenance.push(ProvenanceHop {
                            role: "callee_return_write".into(),
                            va: wva,
                            register: Some(ret.register.clone()),
                            detail: format!("Callee writes return {} at {wva:#x}", ret.register),
                        });
                    }
                    for &rva in &ret.return_sites {
                        provenance.push(ProvenanceHop {
                            role: "callee_return".into(),
                            va: rva,
                            register: Some(ret.register.clone()),
                            detail: format!("Callee returns at {rva:#x}"),
                        });
                    }
                }
                if let Some(&use_va) = resume_reads.get(&site) {
                    provenance.push(ProvenanceHop {
                        role: "caller_resume_use".into(),
                        va: use_va,
                        register: Some(
                            summary
                                .return_value
                                .as_ref()
                                .map_or_else(|| "eax".into(), |r| r.register.clone()),
                        ),
                        detail: format!("Caller consumes return value at {use_va:#x}"),
                    });
                }
            } else {
                provenance.push(ProvenanceHop {
                    role: "barrier".into(),
                    va: site,
                    register: None,
                    detail: format!(
                        "{}: {}",
                        summary.status.as_str(),
                        summary.reason.as_deref().unwrap_or("conservative barrier")
                    ),
                });
            }

            let result = summary.return_value.as_ref().map(|r| {
                let writer = r
                    .writers
                    .first()
                    .map_or_else(|| "?".into(), |a| format!("{a:#x}"));
                let ret_va = r
                    .return_sites
                    .first()
                    .map_or_else(|| "?".into(), |a| format!("{a:#x}"));
                format!("{} from {writer} via {ret_va}", r.register)
            });

            calls.push(SummarizedCall {
                site,
                target: Some(callee_va),
                resume,
                status: status_text,
                verified,
                summary_status: Some(summary.status),
                summary_reused: reused,
                memory_barrier,
                clobbered_regs: summary.clobbered_regs.clone(),
                preserved_regs: summary.preserved_regs.clone(),
                arguments,
                result,
                provenance,
            });
        }

        let summaries: Vec<CallSummary> = referenced_callees
            .into_iter()
            .filter_map(|va| {
                store
                    .get(va)
                    .or_else(|| ephemeral_summaries.get(&va))
                    .cloned()
            })
            .collect();

        Ok(InterproceduralReport {
            root: graph.root,
            abi: abi_name(pe).into(),
            analysis_version: ANALYSIS_VERSION,
            llil: llil_report,
            summaries,
            calls,
        })
    }
}
