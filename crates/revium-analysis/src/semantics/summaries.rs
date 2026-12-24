//! Reusable interprocedural call summaries, caller↔callee provenance, and
//! dependency-tracked selective invalidation.
//!
//! Absent, recursive, unresolved, or budget-exhausted callees always fail
//! closed: `preserved_regs` is empty, all GPRs are conservatively clobbered,
//! and `memory` is `UnknownBarrier`.
use super::{
    Slot, Span, display, frames,
    llil::{self, LlilKind, LlilOperand, LlilReport, RegLane, mask_to_reg_names},
};
use crate::{
    Image,
    structure::{Kind, Structure},
};
use anyhow::Result;
use iced_x86::{Decoder, DecoderOptions, InstructionInfoFactory, OpAccess};
use revium_core::Va;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Shared regional/interprocedural analysis contract version.
pub const ANALYSIS_VERSION: u32 = 14;

/// Explicit bounds for interprocedural summarization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryBudget {
    pub max_depth: usize,
    pub max_callees: usize,
    pub max_blocks: usize,
    pub max_lines: usize,
}

impl Default for SummaryBudget {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_callees: 32,
            max_blocks: 64,
            max_lines: 256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SummaryStatus {
    Verified,
    Partial,
    Recursive,
    Unresolved,
    BudgetExhausted,
}

impl SummaryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "Verified",
            Self::Partial => "Partial",
            Self::Recursive => "Recursive",
            Self::Unresolved => "Unresolved",
            Self::BudgetExhausted => "BudgetExhausted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryInput {
    pub register: String,
    pub slot: u8,
    pub argument_position: Option<usize>,
    pub width_bits: u8,
    pub first_read: u64,
    pub first_read_span: Span,
    pub pointer_read: bool,
    pub pointer_written: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryReturn {
    pub register: String,
    pub width_bits: u8,
    pub writers: Vec<u64>,
    pub return_sites: Vec<u64>,
    pub verified: bool,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryMemoryEffect {
    pub direction: String,
    pub base_register: String,
    pub base_slot: u8,
    pub argument_position: Option<usize>,
    pub offset: i64,
    pub width_bits: u8,
    pub site: u64,
    pub site_span: Span,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryMemory {
    /// `"None"`, `"Proven"`, or `"UnknownBarrier"`.
    pub kind: String,
    pub effects: Vec<SummaryMemoryEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub barrier_sites: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl SummaryMemory {
    pub fn none() -> Self {
        Self {
            kind: "None".into(),
            effects: Vec::new(),
            barrier_sites: Vec::new(),
            reason: None,
        }
    }

    pub fn unknown_barrier(sites: Vec<u64>, reason: impl Into<String>) -> Self {
        Self {
            kind: "UnknownBarrier".into(),
            effects: Vec::new(),
            barrier_sites: sites,
            reason: Some(reason.into()),
        }
    }

    pub fn has_write_barrier(&self) -> bool {
        self.kind == "UnknownBarrier"
            || self
                .effects
                .iter()
                .any(|e| e.direction == "write" || e.direction == "read_write")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSummary {
    pub callee: u64,
    pub abi: String,
    pub analysis_version: u32,
    pub status: SummaryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub inputs: Vec<SummaryInput>,
    pub return_value: Option<SummaryReturn>,
    pub clobbered_regs: Vec<String>,
    pub preserved_regs: Vec<String>,
    pub clobbers_flags: bool,
    pub memory: SummaryMemory,
    pub rsp_delta: Option<i64>,
    pub nested_calls: Vec<u64>,
    pub dependencies: Vec<u64>,
    pub opaque_barriers: usize,
    pub source_spans: Vec<Span>,
}

fn reg_names_to_mask(names: &[String]) -> u16 {
    let mut mask = 0u16;
    for name in names {
        for slot in 0..16u8 {
            if display::slot(Slot(slot)).eq_ignore_ascii_case(name) {
                mask |= 1u16 << slot;
                break;
            }
        }
    }
    mask
}

impl CallSummary {
    pub fn clobbered_mask(&self) -> u16 {
        reg_names_to_mask(&self.clobbered_regs)
    }

    pub fn preserved_mask(&self) -> u16 {
        if self.status != SummaryStatus::Verified {
            return 0;
        }
        reg_names_to_mask(&self.preserved_regs)
    }

    #[allow(clippy::too_many_arguments)]
    fn conservative(
        callee: u64,
        abi: &str,
        status: SummaryStatus,
        reason: impl Into<String>,
        barrier_sites: Vec<u64>,
        nested_calls: Vec<u64>,
        dependencies: Vec<u64>,
        opaque_barriers: usize,
        source_spans: Vec<Span>,
    ) -> Self {
        let reason_str = reason.into();
        let all_gprs = 0xffffu16;
        Self {
            callee,
            abi: abi.into(),
            analysis_version: ANALYSIS_VERSION,
            status,
            reason: Some(reason_str.clone()),
            inputs: Vec::new(),
            return_value: None,
            clobbered_regs: mask_to_reg_names(all_gprs),
            preserved_regs: Vec::new(),
            clobbers_flags: true,
            memory: SummaryMemory::unknown_barrier(barrier_sites, reason_str),
            rsp_delta: None,
            nested_calls,
            dependencies,
            opaque_barriers,
            source_spans,
        }
    }

    pub fn has_memory_write_barrier(&self) -> bool {
        self.status != SummaryStatus::Verified || self.memory.has_write_barrier()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceHop {
    pub role: String,
    pub va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummarizedCall {
    pub site: u64,
    pub target: Option<u64>,
    pub resume: Option<u64>,
    pub status: String,
    pub verified: bool,
    pub summary_status: Option<SummaryStatus>,
    pub summary_reused: bool,
    pub memory_barrier: bool,
    pub clobbered_regs: Vec<String>,
    pub preserved_regs: Vec<String>,
    pub arguments: Vec<String>,
    pub result: Option<String>,
    pub provenance: Vec<ProvenanceHop>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterproceduralReport {
    pub root: u64,
    pub abi: String,
    pub analysis_version: u32,
    pub llil: LlilReport,
    pub summaries: Vec<CallSummary>,
    pub calls: Vec<SummarizedCall>,
}

/// Reusable, dependency-tracked cache of `CallSummary` objects keyed by
/// `(snapshot_digest, abi, analysis_version)` and callee VA.
#[derive(Debug, Clone)]
pub struct SummaryStore {
    snapshot_digest: String,
    abi: String,
    analysis_version: u32,
    entries: BTreeMap<u64, CallSummary>,
    /// Reverse dependency map: callee VA -> set of dependent caller VAs.
    dependents: BTreeMap<u64, BTreeSet<u64>>,
}

impl SummaryStore {
    pub fn new(snapshot_digest: impl Into<String>, pe: bool) -> Self {
        Self {
            snapshot_digest: snapshot_digest.into(),
            abi: abi_name(pe).into(),
            analysis_version: ANALYSIS_VERSION,
            entries: BTreeMap::new(),
            dependents: BTreeMap::new(),
        }
    }

    pub fn abi(&self) -> &str {
        &self.abi
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, callee: u64) -> Option<&CallSummary> {
        self.entries.get(&callee)
    }

    pub fn entries(&self) -> &BTreeMap<u64, CallSummary> {
        &self.entries
    }

    /// Ensure the store matches the current immutable snapshot, ABI, and
    /// analysis version. Clears all cached summaries on any mismatch.
    pub fn ensure_context(&mut self, snapshot_digest: &str, pe: bool) -> bool {
        let abi = abi_name(pe);
        if self.snapshot_digest == snapshot_digest
            && self.abi == abi
            && self.analysis_version == ANALYSIS_VERSION
        {
            return true;
        }
        self.snapshot_digest = snapshot_digest.into();
        self.abi = abi.into();
        self.analysis_version = ANALYSIS_VERSION;
        self.entries.clear();
        self.dependents.clear();
        false
    }

    pub fn insert(&mut self, summary: CallSummary) {
        let callee = summary.callee;
        for &dep in &summary.dependencies {
            self.dependents.entry(dep).or_default().insert(callee);
        }
        self.entries.insert(callee, summary);
    }

    /// Transitively invalidate `callee` and every summary that depended on it.
    pub fn invalidate(&mut self, callee: u64) -> BTreeSet<u64> {
        let mut evicted = BTreeSet::new();
        let mut work = VecDeque::from([callee]);
        while let Some(va) = work.pop_front() {
            if !evicted.insert(va) {
                continue;
            }
            self.entries.remove(&va);
            if let Some(callers) = self.dependents.remove(&va) {
                for caller in callers {
                    work.push_back(caller);
                }
            }
        }
        for deps in self.dependents.values_mut() {
            deps.retain(|va| !evicted.contains(va));
        }
        evicted
    }
}

pub fn abi_name(pe: bool) -> &'static str {
    if pe { "win64" } else { "sysv_amd64" }
}

fn abi_argument_position(slot: u8, pe: bool) -> Option<usize> {
    let order: &[u8] = if pe {
        &[1, 2, 8, 9]
    } else {
        &[7, 6, 2, 1, 8, 9]
    };
    order.iter().position(|&n| n == slot).map(|i| i + 1)
}

#[derive(Clone, PartialEq, Eq)]
struct CalleeFlowState {
    /// Entry-register provenance (`Some(orig_slot)` if this GPR currently holds
    /// the exact 64-bit entry value of `orig_slot`).
    origins: [Option<u8>; 16],
    /// Stack of `(slot, rsp_delta_after_push)` pairs saved via `Push` whose
    /// slots have not been clobbered.
    save_stack: Vec<(u8, i64)>,
    /// Bitmask of registers written while NOT saved on `save_stack`.
    clobbered_unsaved: u16,
    /// Must-write bitmask: registers definitely written on ALL incoming paths.
    written_any: u16,
    /// Whether `rsp` delta is currently known.
    rsp_delta: Option<i64>,
    /// All contributing writer VAs for `rax` (slot 0) along incoming paths.
    rax_writers: BTreeSet<u64>,
    /// True if any incoming write to `rax` was 64-bit.
    rax_wide: bool,
    /// Agreed kind of `rax` write (`"constant"`, `"passthrough"`, or `"computed"`).
    rax_kind: Option<String>,
    /// True if `rax` may still hold its caller-provided entry value on some path.
    rax_may_be_entry: bool,
}

impl CalleeFlowState {
    fn entry() -> Self {
        Self {
            origins: std::array::from_fn(|i| Some(i as u8)),
            save_stack: Vec::new(),
            clobbered_unsaved: 0,
            written_any: 0,
            rsp_delta: Some(0),
            rax_writers: BTreeSet::new(),
            rax_wide: false,
            rax_kind: None,
            rax_may_be_entry: true,
        }
    }

    fn is_saved(&self, slot: u8) -> bool {
        self.save_stack.iter().any(|&(s, _)| s == slot)
    }

    fn invalidate_save_stack(&mut self) {
        for &(r, _) in &self.save_stack {
            self.clobbered_unsaved |= 1u16 << r;
        }
        self.save_stack.clear();
    }

    fn mark_write(&mut self, slot: u8, width_bits: u8, site: u64, kind: &str) {
        if slot >= 16 {
            return;
        }
        if slot == 4 {
            self.rsp_delta = None;
        }
        if slot != 4 && !self.is_saved(slot) {
            self.clobbered_unsaved |= 1u16 << slot;
        }
        self.written_any |= 1u16 << slot;
        self.origins[slot as usize] = None;
        if slot == 0 {
            self.rax_writers.clear();
            self.rax_writers.insert(site);
            self.rax_wide = width_bits == 64;
            self.rax_kind = Some(kind.into());
            self.rax_may_be_entry = false;
        }
    }

    fn clobber_mask(&mut self, mask: u16, site: u64) {
        for slot in 0..16u8 {
            if (mask & (1u16 << slot)) != 0 {
                self.mark_write(slot, 64, site, "unknown");
            }
        }
    }

    fn join(&mut self, other: &Self) {
        for i in 0..16 {
            if self.origins[i] != other.origins[i] {
                self.origins[i] = None;
            }
        }
        self.clobbered_unsaved |= other.clobbered_unsaved;
        // Must-write intersection: a register is only skipped as live-in if
        // EVERY incoming path wrote it before the read.
        self.written_any &= other.written_any;
        if self.rsp_delta != other.rsp_delta {
            self.rsp_delta = None;
        }
        if self.save_stack != other.save_stack {
            // Mismatched save stacks invalidate preservation of differing saved regs.
            for &(r, _) in self.save_stack.iter().chain(other.save_stack.iter()) {
                self.clobbered_unsaved |= 1u16 << r;
            }
            self.save_stack.clear();
        }
        self.rax_writers.extend(other.rax_writers.iter().copied());
        self.rax_wide |= other.rax_wide;
        self.rax_may_be_entry |= other.rax_may_be_entry;
        self.rax_kind = match (&self.rax_kind, &other.rax_kind) {
            (Some(a), Some(b)) if a == b => Some(a.clone()),
            (Some(_), Some(_)) => Some("computed".into()),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };
    }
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

#[allow(clippy::too_many_arguments)]
fn summarize_callee(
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
    let abi = abi_name(pe);
    if let Some(cached) = store.get(callee_va) {
        return cached.clone();
    }

    if let Some(pos) = visiting.iter().position(|&va| va == callee_va) {
        for &node in &visiting[pos..] {
            recursive_nodes.insert(node);
        }
        return CallSummary::conservative(
            callee_va,
            abi,
            SummaryStatus::Recursive,
            format!("Recursive call cycle involving {callee_va:#x}"),
            vec![callee_va],
            Vec::new(),
            Vec::new(),
            0,
            Vec::new(),
        );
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
        // Never poison the persistent SummaryStore with depth-dependent cutoffs.
        ephemeral.insert(callee_va, s.clone());
        return s;
    }

    if store.len() >= budget.max_callees {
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
        // Never grow the persistent SummaryStore past max_callees.
        ephemeral.insert(callee_va, s.clone());
        return s;
    }

    let Ok(graph) = image.function_structure(Some(Va(callee_va))) else {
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
        store.insert(s.clone());
        return s;
    };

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
        store.insert(s.clone());
        return s;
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
        store.insert(s.clone());
        return s;
    };

    let source_spans: Vec<Span> = llil_report
        .blocks
        .iter()
        .flat_map(|b| b.ops.iter().map(|op| op.source))
        .collect();
    let opaque_barriers = llil_report.opaque_instructions;
    let frame = frames::analyze(&graph, pe);

    // 1. Summarize all direct callees bottom-up.
    visiting.push(callee_va);
    let mut nested_calls = BTreeSet::new();
    let mut dependencies = BTreeSet::new();
    let mut sub_summaries: BTreeMap<u64, CallSummary> = BTreeMap::new();
    let mut has_unresolved_call = false;
    let mut has_budget_exhausted_sub = false;
    let mut has_partial_sub = false;
    let mut has_recursive_sub = false;

    for edge in graph.edges.iter().filter(|e| e.kind == Kind::Call) {
        let Some(target) = edge.to else {
            has_unresolved_call = true;
            continue;
        };
        nested_calls.insert(target);
        let sub = summarize_callee(
            image,
            target,
            pe,
            budget,
            store,
            ephemeral,
            visiting,
            recursive_nodes,
            depth + 1,
        );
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
        store.insert(s.clone());
        return s;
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
        // Context-dependent budget exhaustion stays query-local.
        ephemeral.insert(callee_va, s.clone());
        return s;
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
        store.insert(s.clone());
        return s;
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
        store.insert(s.clone());
        return s;
    }

    // 2. Forward worklist over LLIL blocks to derive inputs, return writers,
    //    saved/restored registers, and proven memory effects.
    let block_map: BTreeMap<u64, &llil::LlilBlock> =
        llil_report.blocks.iter().map(|b| (b.start, b)).collect();
    let block_last: BTreeMap<u64, u64> = graph.blocks.iter().map(|b| (b.start, b.last)).collect();
    let mut in_states = BTreeMap::from([(callee_va, CalleeFlowState::entry())]);
    let mut work = VecDeque::from([callee_va]);
    let mut queued = BTreeSet::from([callee_va]);
    let mut visits = 0usize;
    let visit_limit = (graph.blocks.len().max(1)) * 16;

    let mut first_reads: [Option<(u8, Span)>; 16] = [None; 16];
    let mut ptr_reads = [false; 16];
    let mut ptr_writes = [false; 16];
    let mut mem_effects: BTreeMap<(u64, String, u8, i64), SummaryMemoryEffect> = BTreeMap::new();
    let mut unknown_mem_sites = BTreeSet::new();
    let mut unknown_mem_reason: Option<String> = None;
    let mut clobbers_flags = false;
    let mut return_sites = BTreeSet::new();
    let mut return_writers = BTreeSet::new();
    let mut return_wide = false;
    let mut return_kind: Option<String> = None;
    let mut return_may_be_entry = false;
    let mut has_indirect_jump = false;
    let mut all_returns_balanced = true;
    let mut final_clobbered_unsaved: u16 = 0;

    let record_read = |lane: RegLane,
                       span: Span,
                       written_any: u16,
                       first_reads: &mut [Option<(u8, Span)>; 16]| {
        if lane.slot < 16
            && lane.slot != 4
            && (written_any & (1u16 << lane.slot)) == 0
            && first_reads[lane.slot as usize].is_none()
        {
            first_reads[lane.slot as usize] = Some((lane.width_bits, span));
        }
    };

    while let Some(bstart) = work.pop_front() {
        queued.remove(&bstart);
        visits += 1;
        if visits > visit_limit {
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
            store.insert(s.clone());
            return s;
        }
        let Some(lb) = block_map.get(&bstart) else {
            continue;
        };
        let mut st = in_states[&bstart].clone();

        for op in &lb.ops {
            let span = op.source;
            match &op.kind {
                LlilKind::Nop | LlilKind::EntryMarker => {}
                LlilKind::Const { dst, .. } => {
                    st.mark_write(dst.slot, dst.width_bits, span.va, "constant");
                }
                LlilKind::Move { dst, src } => {
                    record_read(*src, span, st.written_any, &mut first_reads);
                    let src_origin = if dst.width_bits == 64 && src.width_bits == 64 {
                        st.origins[src.slot as usize]
                    } else {
                        None
                    };
                    let kind = if src_origin.is_some() {
                        "passthrough"
                    } else {
                        "computed"
                    };
                    st.mark_write(dst.slot, dst.width_bits, span.va, kind);
                    if dst.width_bits == 64 && src.width_bits == 64 {
                        st.origins[dst.slot as usize] = src_origin;
                    }
                }
                LlilKind::ZeroExt { dst, src } | LlilKind::SignExt { dst, src } => {
                    record_read(*src, span, st.written_any, &mut first_reads);
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::BinOp {
                    op: bop,
                    dst,
                    lhs,
                    rhs,
                    sets_flags,
                } => {
                    let is_self_xor = matches!(bop, llil::LlilBinOp::Xor)
                        && matches!((lhs, rhs), (LlilOperand::Reg(a), LlilOperand::Reg(b)) if a.slot == b.slot && a.width_bits == b.width_bits);
                    if !is_self_xor {
                        if let LlilOperand::Reg(r) = lhs {
                            record_read(*r, span, st.written_any, &mut first_reads);
                        }
                        if let LlilOperand::Reg(r) = rhs {
                            record_read(*r, span, st.written_any, &mut first_reads);
                        }
                    }
                    if *sets_flags {
                        clobbers_flags = true;
                    }
                    let next_rsp = if dst.slot == 4 {
                        if dst.width_bits == 64
                            && let (LlilOperand::Reg(r), LlilOperand::Imm(imm)) = (lhs, rhs)
                            && r.slot == 4
                            && r.width_bits == 64
                        {
                            match (st.rsp_delta, bop) {
                                (Some(d), llil::LlilBinOp::Sub) => d.checked_sub(*imm as i64),
                                (Some(d), llil::LlilBinOp::Add) => d.checked_add(*imm as i64),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    } else {
                        st.rsp_delta
                    };
                    st.mark_write(
                        dst.slot,
                        dst.width_bits,
                        span.va,
                        if is_self_xor { "constant" } else { "computed" },
                    );
                    if dst.slot == 4 {
                        st.rsp_delta = next_rsp;
                    }
                }
                LlilKind::UnaryOp {
                    dst,
                    src,
                    sets_flags,
                    ..
                } => {
                    record_read(*src, span, st.written_any, &mut first_reads);
                    if *sets_flags {
                        clobbers_flags = true;
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::Compare { lhs, rhs, .. } => {
                    if let LlilOperand::Reg(r) = lhs {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    if let LlilOperand::Reg(r) = rhs {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    clobbers_flags = true;
                }
                LlilKind::CondMove { dst, src, .. } => {
                    record_read(*dst, span, st.written_any, &mut first_reads);
                    record_read(*src, span, st.written_any, &mut first_reads);
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::EffectiveAddr { dst, addr } => {
                    if let Some(b) = addr.base {
                        record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                    }
                    if let Some((idx, _)) = addr.index {
                        record_read(RegLane::gpr64(idx), span, st.written_any, &mut first_reads);
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::Load {
                    dst,
                    addr,
                    width_bits,
                    ..
                } => {
                    if let Some(b) = addr.base {
                        record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                    }
                    if let Some((idx, _)) = addr.index {
                        record_read(RegLane::gpr64(idx), span, st.written_any, &mut first_reads);
                    }
                    if let Some(base) = addr.base
                        && base != 4
                        && addr.index.is_none()
                        && addr.segment.is_none()
                        && let Some(orig) = st.origins[base as usize]
                        && orig != 4
                    {
                        ptr_reads[orig as usize] = true;
                        mem_effects.insert(
                            (span.va, "read".into(), orig, addr.disp),
                            SummaryMemoryEffect {
                                direction: "read".into(),
                                base_register: display::slot(Slot(orig)).into(),
                                base_slot: orig,
                                argument_position: abi_argument_position(orig, pe),
                                offset: addr.disp,
                                width_bits: *width_bits,
                                site: span.va,
                                site_span: span,
                                verified: true,
                            },
                        );
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::Store {
                    addr,
                    src,
                    width_bits,
                } => {
                    if let LlilOperand::Reg(r) = src {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    if let Some(b) = addr.base {
                        record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                    }
                    if let Some((idx, _)) = addr.index {
                        record_read(RegLane::gpr64(idx), span, st.written_any, &mut first_reads);
                    }
                    if addr.base == Some(4) && addr.index.is_none() && addr.segment.is_none() {
                        // Valid local stack slots relative to current RSP lie in [0, -rsp_delta).
                        let width_bytes = (*width_bits as i64) / 8;
                        let in_local_frame = st.rsp_delta.is_some_and(|d| {
                            d < 0
                                && addr.disp >= 0
                                && addr
                                    .disp
                                    .checked_add(width_bytes)
                                    .is_some_and(|end| end <= -d)
                        });
                        if !in_local_frame {
                            unknown_mem_sites.insert(span.va);
                            unknown_mem_reason
                                .get_or_insert_with(|| "Stack write outside local frame".into());
                        }
                        // Conservatively disallow save-stack preservation if stack written directly.
                        st.invalidate_save_stack();
                    } else if let Some(base) = addr.base
                        && addr.index.is_none()
                        && addr.segment.is_none()
                        && let Some(orig) = st.origins[base as usize]
                        && orig != 4
                    {
                        ptr_writes[orig as usize] = true;
                        mem_effects.insert(
                            (span.va, "write".into(), orig, addr.disp),
                            SummaryMemoryEffect {
                                direction: "write".into(),
                                base_register: display::slot(Slot(orig)).into(),
                                base_slot: orig,
                                argument_position: abi_argument_position(orig, pe),
                                offset: addr.disp,
                                width_bits: *width_bits,
                                site: span.va,
                                site_span: span,
                                verified: true,
                            },
                        );
                    } else {
                        // An unproven store (e.g. via `lea rax, [rsp]`) may overwrite saved slots.
                        st.invalidate_save_stack();
                        unknown_mem_sites.insert(span.va);
                        unknown_mem_reason
                            .get_or_insert_with(|| "Unproven memory write target".into());
                    }
                }
                LlilKind::MemBinOp {
                    addr,
                    rhs,
                    width_bits,
                    sets_flags,
                    ..
                } => {
                    if let LlilOperand::Reg(r) = rhs {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    if let Some(b) = addr.base {
                        record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                    }
                    if let Some((idx, _)) = addr.index {
                        record_read(RegLane::gpr64(idx), span, st.written_any, &mut first_reads);
                    }
                    if *sets_flags {
                        clobbers_flags = true;
                    }
                    if let Some(base) = addr.base
                        && base != 4
                        && addr.index.is_none()
                        && addr.segment.is_none()
                        && let Some(orig) = st.origins[base as usize]
                        && orig != 4
                    {
                        ptr_reads[orig as usize] = true;
                        ptr_writes[orig as usize] = true;
                        mem_effects.insert(
                            (span.va, "read_write".into(), orig, addr.disp),
                            SummaryMemoryEffect {
                                direction: "read_write".into(),
                                base_register: display::slot(Slot(orig)).into(),
                                base_slot: orig,
                                argument_position: abi_argument_position(orig, pe),
                                offset: addr.disp,
                                width_bits: *width_bits,
                                site: span.va,
                                site_span: span,
                                verified: true,
                            },
                        );
                    } else {
                        st.invalidate_save_stack();
                        unknown_mem_sites.insert(span.va);
                        unknown_mem_reason
                            .get_or_insert_with(|| "Unproven read-modify-write target".into());
                    }
                }
                LlilKind::MemCompare { addr, rhs, .. } => {
                    if let LlilOperand::Reg(r) = rhs {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    if let Some(b) = addr.base {
                        record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                    }
                    if let Some((idx, _)) = addr.index {
                        record_read(RegLane::gpr64(idx), span, st.written_any, &mut first_reads);
                    }
                    clobbers_flags = true;
                }
                LlilKind::SetCond { dst, .. } => {
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::BitTest { base, bit, .. } => {
                    if let LlilOperand::Reg(r) = base {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    if let LlilOperand::Reg(r) = bit {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    clobbers_flags = true;
                }
                LlilKind::Push { src, width_bits } => {
                    st.rsp_delta = st
                        .rsp_delta
                        .and_then(|d| d.checked_sub((*width_bits / 8) as i64));
                    if let LlilOperand::Reg(r) = src {
                        if r.width_bits == 64
                            && r.slot < 16
                            && r.slot != 4
                            && (st.clobbered_unsaved & (1u16 << r.slot)) == 0
                            && !st.is_saved(r.slot)
                            && let Some(delta_after_push) = st.rsp_delta
                        {
                            st.save_stack.push((r.slot, delta_after_push));
                        } else {
                            record_read(*r, span, st.written_any, &mut first_reads);
                        }
                    }
                }
                LlilKind::Pop { dst, width_bits } => {
                    let delta_before_pop = st.rsp_delta;
                    st.rsp_delta = st
                        .rsp_delta
                        .and_then(|d| d.checked_add((*width_bits / 8) as i64));
                    if dst.width_bits == 64
                        && let Some(cur_delta) = delta_before_pop
                        && st.save_stack.last() == Some(&(dst.slot, cur_delta))
                    {
                        st.save_stack.pop();
                        // Register has been restored from its exact save-slot depth.
                        st.origins[dst.slot as usize] = Some(dst.slot);
                        if dst.slot == 0 {
                            st.rax_writers.clear();
                            st.rax_wide = false;
                            st.rax_kind = None;
                            st.rax_may_be_entry = true;
                        }
                    } else {
                        // Popping at a mismatched depth or register cannot restore a saved slot.
                        if let Some(cur_delta) = delta_before_pop
                            && st.save_stack.last().is_some_and(|&(_, sd)| sd == cur_delta)
                            && let Some((r, _)) = st.save_stack.pop()
                        {
                            st.clobbered_unsaved |= 1u16 << r;
                        }
                        st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                    }
                }
                LlilKind::Call { target, .. } => {
                    if let Some(t) = target
                        && let Some(sub) = sub_summaries.get(t)
                        && sub.status == SummaryStatus::Verified
                    {
                        // Propagate callee inputs that were not yet overwritten by us.
                        for inp in &sub.inputs {
                            if inp.slot < 16
                                && (st.written_any & (1u16 << inp.slot)) == 0
                                && first_reads[inp.slot as usize].is_none()
                            {
                                first_reads[inp.slot as usize] =
                                    Some((inp.width_bits, inp.first_read_span));
                            }
                        }
                        // Propagate proven memory effects mapped through our entry origins.
                        match sub.memory.kind.as_str() {
                            "None" => {}
                            "Proven" => {
                                for eff in &sub.memory.effects {
                                    if let Some(orig) = st.origins[eff.base_slot as usize]
                                        && orig != 4
                                    {
                                        if eff.direction == "write" || eff.direction == "read_write"
                                        {
                                            ptr_writes[orig as usize] = true;
                                        }
                                        if eff.direction == "read" || eff.direction == "read_write"
                                        {
                                            ptr_reads[orig as usize] = true;
                                        }
                                        mem_effects.insert(
                                            (eff.site, eff.direction.clone(), orig, eff.offset),
                                            SummaryMemoryEffect {
                                                direction: eff.direction.clone(),
                                                base_register: display::slot(Slot(orig)).into(),
                                                base_slot: orig,
                                                argument_position: abi_argument_position(orig, pe),
                                                offset: eff.offset,
                                                width_bits: eff.width_bits,
                                                site: eff.site,
                                                site_span: eff.site_span,
                                                verified: eff.verified,
                                            },
                                        );
                                    } else if eff.direction != "read" {
                                        st.invalidate_save_stack();
                                        unknown_mem_sites.insert(span.va);
                                        unknown_mem_reason.get_or_insert_with(|| {
                                            format!(
                                                "Nested callee {t:#x} writes through non-entry base"
                                            )
                                        });
                                    }
                                }
                            }
                            _ => {
                                st.invalidate_save_stack();
                                unknown_mem_sites.insert(span.va);
                                unknown_mem_reason.get_or_insert_with(|| {
                                    format!("Nested callee {t:#x} has unknown memory effects")
                                });
                            }
                        }
                        if sub.clobbers_flags {
                            clobbers_flags = true;
                        }
                        if sub.rsp_delta != Some(0) {
                            st.rsp_delta = None;
                            st.invalidate_save_stack();
                        }
                        st.clobber_mask(sub.clobbered_mask(), span.va);
                        if let Some(ret) = &sub.return_value {
                            st.rax_writers.clear();
                            st.rax_writers.insert(span.va);
                            st.rax_wide = ret.width_bits == 64;
                            st.rax_kind = Some(ret.kind.clone());
                            st.rax_may_be_entry = false;
                        }
                    } else {
                        clobbers_flags = true;
                        st.invalidate_save_stack();
                        st.clobber_mask(0xffff, span.va);
                        unknown_mem_sites.insert(span.va);
                        unknown_mem_reason
                            .get_or_insert_with(|| "Unverified call inside callee".into());
                    }
                }
                LlilKind::Return => {
                    return_sites.insert(span.va);
                    if st.rsp_delta != Some(0) || !st.save_stack.is_empty() {
                        all_returns_balanced = false;
                        for &(r, _) in &st.save_stack {
                            st.clobbered_unsaved |= 1u16 << r;
                        }
                    }
                    final_clobbered_unsaved |= st.clobbered_unsaved;
                    if st.rax_may_be_entry {
                        return_may_be_entry = true;
                    }
                    if !st.rax_writers.is_empty() {
                        return_writers.extend(st.rax_writers.iter().copied());
                        return_wide |= st.rax_wide;
                        return_kind = match (&return_kind, &st.rax_kind) {
                            (Some(a), Some(b)) if a == b => Some(a.clone()),
                            (Some(_), Some(_)) => Some("computed".into()),
                            (Some(a), None) => Some(a.clone()),
                            (None, Some(b)) => Some(b.clone()),
                            (None, None) => None,
                        };
                    }
                }
                LlilKind::IndirectJump => {
                    has_indirect_jump = true;
                }
                LlilKind::CondBranch { .. } | LlilKind::Jump { .. } => {}
                LlilKind::OpaqueEffect(barrier) => {
                    // Defense-in-depth (normally filtered before the worklist when opaque_barriers > 0).
                    st.clobber_mask(barrier.clobbered_mask, span.va);
                    if barrier.clobbers_flags {
                        clobbers_flags = true;
                    }
                    if barrier.memory_barrier {
                        st.invalidate_save_stack();
                        unknown_mem_sites.insert(span.va);
                    }
                }
            }
        }

        let Some(&last_va) = block_last.get(&bstart) else {
            continue;
        };
        for target in graph
            .outgoing(last_va)
            .filter(|e| matches!(e.kind, Kind::Next | Kind::Taken | Kind::Jump))
            .filter_map(|e| e.to)
        {
            if !block_map.contains_key(&target) {
                continue;
            }
            if let Some(prev) = in_states.get_mut(&target) {
                let mut merged = prev.clone();
                merged.join(&st);
                if merged == *prev {
                    continue;
                }
                *prev = merged;
            } else {
                in_states.insert(target, st.clone());
            }
            if queued.insert(target) {
                work.push_back(target);
            }
        }
    }

    let _ = frame;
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
        store.insert(s.clone());
        return s;
    }

    // Build proven inputs sorted by ABI position (then slot).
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

    // Every non-RSP GPR not clobbered unsaved on any return path is proven preserved.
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
    store.insert(summary.clone());
    summary
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantics::support::preview::arithmetic;

    #[test]
    fn summary_store_reuses_and_transitively_invalidates_dependents() {
        // caller (0x2000) -> mid (0x2006) -> leaf (0x2010)
        // 0x2000: call +1 (0x2006); ret
        // 0x2006: call +5 (0x2010); add eax, 3; ret
        // 0x2010: mov eax, edi; add eax, 7; ret
        let code: Vec<u8> = vec![
            0xe8, 0x01, 0x00, 0x00, 0x00, // 0x2000: call 0x2006
            0xc3, // 0x2005: ret
            0xe8, 0x05, 0x00, 0x00, 0x00, // 0x2006: call 0x2010
            0x83, 0xc0, 0x03, // 0x200b: add eax, 3
            0xc3, // 0x200e: ret
            0x90, // 0x200f: nop pad
            0x89, 0xf8, // 0x2010: mov eax, edi
            0x83, 0xc0, 0x07, // 0x2012: add eax, 7
            0xc3, // 0x2015: ret
        ];
        let bytes = arithmetic(false, &code);
        let image = Image::parse(&bytes).unwrap();
        let entry = image.entry().unwrap().0;
        let mid = entry + 6;
        let leaf = entry + 16;

        let mut store = SummaryStore::new("snap-v1", false);
        let first = image
            .analyze_interprocedural_with_store(None, SummaryBudget::default(), &mut store)
            .unwrap();
        assert_eq!(first.summaries.len(), 2);
        let mid_sum = store.get(mid).unwrap();
        assert_eq!(mid_sum.status, SummaryStatus::Verified);
        assert_eq!(mid_sum.nested_calls, vec![leaf]);
        assert_eq!(mid_sum.dependencies, vec![leaf]);

        // Invalidating `leaf` must transitively evict both `leaf` and `mid`.
        let evicted = store.invalidate(leaf);
        assert!(evicted.contains(&leaf));
        assert!(evicted.contains(&mid));
        assert!(store.is_empty());

        // Reanalysis after invalidation must match a completely clean run.
        let reanalyzed = image
            .analyze_interprocedural_with_store(None, SummaryBudget::default(), &mut store)
            .unwrap();
        let clean = image
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert_eq!(reanalyzed, clean);
        assert_eq!(first, clean);

        // Changing snapshot or ABI clears the store.
        assert!(!store.ensure_context("snap-v2", false));
        assert!(store.is_empty());
    }

    #[test]
    fn base_flow_with_summaries_preserves_rbx_but_barriers_competing_alias_write() {
        // Test 1: callee preserves rbx (push rbx; mov eax, edi; pop rbx; ret)
        // caller: mov rbx, rdi; call helper; mov eax, [rbx+4]; ret
        let preserve_code: Vec<u8> = vec![
            0x48, 0x89, 0xfb, // +0: mov rbx, rdi
            0xe8, 0x04, 0x00, 0x00, 0x00, // +3: call +12 (0x200c)
            0x8b, 0x43, 0x04, // +8: mov eax, [rbx+4]
            0xc3, // +11: ret
            // helper at +12:
            0x53, // push rbx
            0x89, 0xf8, // mov eax, edi
            0x5b, // pop rbx
            0xc3, // ret
        ];
        let bytes = arithmetic(false, &preserve_code);
        let image = Image::parse(&bytes).unwrap();
        let report = image.explain_local(None).unwrap();
        let ip = image
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        let table: BTreeMap<u64, CallSummary> =
            ip.summaries.iter().map(|s| (s.callee, s.clone())).collect();
        let accesses = report.memory_accesses();
        let bf = report.base_flow_with_summaries(&accesses, &table);
        let load_va = report.graph.root + 8;
        assert_eq!(bf[&load_va].origin.as_deref(), Some("rdi"));
        assert!(bf[&load_va].stop.is_none());

        // Test 2: callee preserves rbx BUT writes through rsi (`mov [rsi+4], edx`),
        // which may alias rbx (= rdi)! BaseFlow MUST raise an alias barrier!
        let alias_code: Vec<u8> = vec![
            0x48, 0x89, 0xfb, // +0: mov rbx, rdi
            0xe8, 0x04, 0x00, 0x00, 0x00, // +3: call +12
            0x8b, 0x43, 0x04, // +8: mov eax, [rbx+4]
            0xc3, // +11: ret
            // writer at +12:
            0x89, 0x56, 0x04, // mov [rsi+4], edx
            0xc3, // ret
        ];
        let bytes2 = arithmetic(false, &alias_code);
        let image2 = Image::parse(&bytes2).unwrap();
        let report2 = image2.explain_local(None).unwrap();
        let ip2 = image2
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert_eq!(
            ip2.summaries[0].status,
            SummaryStatus::Verified,
            "writer summary: {:?}",
            ip2.summaries[0]
        );
        let table2: BTreeMap<u64, CallSummary> = ip2
            .summaries
            .iter()
            .map(|s| (s.callee, s.clone()))
            .collect();
        let accesses2 = report2.memory_accesses();
        let bf2 = report2.base_flow_with_summaries(&accesses2, &table2);
        let load_va2 = report2.graph.root + 8;
        assert!(
            bf2[&load_va2].origin.is_none(),
            "callee pointer write must alias-barrier preserved rbx"
        );
        assert_eq!(
            bf2[&load_va2].stop.as_deref(),
            Some("Earlier write may alias this access")
        );
    }

    #[test]
    fn review_regressions_save_depth_alias_32bit_rsp_joins_and_budget_poisoning() {
        // 1. Mismatched push/pop depth (`push rbx; sub rsp, 8; pop rbx; add rsp, 8; ret`)
        //    MUST NOT report rbx as preserved.
        let bad_depth = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x53, // push rbx
                0x48, 0x83, 0xec, 0x08, // sub rsp, 8
                0x5b, // pop rbx (wrong slot!)
                0x48, 0x83, 0xc4, 0x08, // add rsp, 8
                0xc3, // ret
            ],
        );
        let ip = Image::parse(&bad_depth)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert!(!ip.summaries[0].preserved_regs.iter().any(|r| r == "rbx"));

        // 2. Unproven stack-alias store (`push rbx; lea rax, [rsp]; mov qword [rax], 0; pop rbx; ret`)
        //    MUST invalidate save_stack so rbx is NOT preserved.
        let alias_save = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x53, // push rbx
                0x48, 0x8d, 0x04, 0x24, // lea rax, [rsp]
                0x48, 0xc7, 0x00, 0x00, 0x00, 0x00, 0x00, // mov qword [rax], 0
                0x5b, // pop rbx
                0xc3, // ret
            ],
        );
        let ip2 = Image::parse(&alias_save)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert!(!ip2.summaries[0].preserved_regs.iter().any(|r| r == "rbx"));
        assert_eq!(ip2.summaries[0].memory.kind, "UnknownBarrier");

        // 3. 32-bit `sub esp, 8; add esp, 8; ret` zeroes upper 32 bits of RSP -> MUST be Partial!
        let esp32 = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x83, 0xec, 0x08, // sub esp, 8
                0x83, 0xc4, 0x08, // add esp, 8
                0xc3, // ret
            ],
        );
        let ip3 = Image::parse(&esp32)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert_eq!(ip3.summaries[0].status, SummaryStatus::Partial);
        assert_eq!(ip3.summaries[0].rsp_delta, None);

        // 4. Diamond where only one arm writes `edi` MUST retain `rdi` as live-in,
        //    and one-arm `eax` write MUST NOT claim verified return value.
        let diamond = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x85, 0xf6, // test esi, esi
                0x74, 0x07, // jz +7 -> skip mov edi,1 and mov eax,edi
                0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
                0x89, 0xf8, // mov eax, edi
                0x01, 0xf8, // add eax, edi (reads edi on both arms!)
                0xc3, // ret
            ],
        );
        let ip4 = Image::parse(&diamond)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert_eq!(ip4.summaries[0].status, SummaryStatus::Verified);
        assert!(
            ip4.summaries[0].inputs.iter().any(|i| i.register == "rdi"),
            "rdi live-in must survive one-arm write"
        );

        // 5. `push rax; mov eax, 5; pop rax; ret` MUST NOT report return_value from `mov eax, 5`.
        let push_pop_rax = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x50, // push rax
                0xb8, 0x05, 0x00, 0x00, 0x00, // mov eax, 5
                0x58, // pop rax
                0xc3, // ret
            ],
        );
        let ip5 = Image::parse(&push_pop_rax)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert_eq!(ip5.summaries[0].status, SummaryStatus::Verified);
        assert!(ip5.summaries[0].preserved_regs.iter().any(|r| r == "rax"));
        assert!(ip5.summaries[0].return_value.is_none());

        // 6. Local frame stack store `[rsp+0]` inside `sub rsp, 16` stays `None` memory,
        //    while negative `[rsp-8]` at `rsp_delta == 0` becomes `UnknownBarrier`.
        let local_frame = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x48, 0x83, 0xec, 0x10, // sub rsp, 16
                0x89, 0x04, 0x24, // mov [rsp], eax
                0x48, 0x83, 0xc4, 0x10, // add rsp, 16
                0xc3, // ret
            ],
        );
        let ip6 = Image::parse(&local_frame)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert_eq!(ip6.summaries[0].memory.kind, "None");

        let bad_neg_stack = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x89, 0x44, 0x24, 0xf8, // mov [rsp-8], eax
                0xc3, // ret
            ],
        );
        let ip6b = Image::parse(&bad_neg_stack)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert_eq!(ip6b.summaries[0].memory.kind, "UnknownBarrier");

        // 7. MemCompare with index register (`cmp dword [rdi+rsi*4], eax; ret`) records `rsi`.
        let memcmp_idx = arithmetic(
            false,
            &[
                0xe8, 0x01, 0x00, 0x00, 0x00, // call callee
                0xc3, // ret
                0x39, 0x04, 0xb7, // cmp [rdi + rsi*4], eax
                0xc3, // ret
            ],
        );
        let ip7 = Image::parse(&memcmp_idx)
            .unwrap()
            .analyze_interprocedural(None, SummaryBudget::default())
            .unwrap();
        assert!(ip7.summaries[0].inputs.iter().any(|i| i.register == "rsi"));

        // 8. Depth-dependent BudgetExhausted MUST NOT poison SummaryStore for shallower calls.
        // caller: call mid (depth 1 -> leaf at depth 2 > max_depth=1); call leaf (depth 1 <= max_depth=1); ret
        let depth_code = arithmetic(
            false,
            &[
                0xe8, 0x06, 0x00, 0x00, 0x00, // +0: call mid (+11)
                0xe8, 0x07, 0x00, 0x00, 0x00, // +5: call leaf (+17)
                0xc3, // +10: ret
                // mid (+11):
                0xe8, 0x01, 0x00, 0x00, 0x00, // +11: call leaf (+17)
                0xc3, // +16: ret
                // leaf (+17):
                0xb8, 0x2a, 0x00, 0x00, 0x00, // +17: mov eax, 42
                0xc3, // +22: ret
            ],
        );
        let img8 = Image::parse(&depth_code).unwrap();
        let mut store = SummaryStore::new("depth-test", false);
        let tight = SummaryBudget {
            max_depth: 1,
            ..SummaryBudget::default()
        };
        let ip8 = img8
            .analyze_interprocedural_with_store(None, tight, &mut store)
            .unwrap();
        assert_eq!(
            ip8.calls[0].summary_status,
            Some(SummaryStatus::BudgetExhausted)
        );
        assert_eq!(
            ip8.calls[1].summary_status,
            Some(SummaryStatus::Verified),
            "depth-2 BudgetExhausted must not poison later depth-1 call to same leaf"
        );

        // 9. CallSummary JSON round-trip retains exact clobbered_mask() and preserved_mask().
        let leaf_sum = &ip8
            .summaries
            .iter()
            .find(|s| s.status == SummaryStatus::Verified)
            .unwrap();
        let json = serde_json::to_string(leaf_sum).unwrap();
        let decoded: CallSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.clobbered_mask(), leaf_sum.clobbered_mask());
        assert_eq!(decoded.preserved_mask(), leaf_sum.preserved_mask());
        assert_ne!(decoded.clobbered_mask(), 0);
        assert_ne!(decoded.preserved_mask(), 0);
    }
}
