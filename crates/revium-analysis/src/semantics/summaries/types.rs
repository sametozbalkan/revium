use super::modref::ModRefSummary;
use crate::semantics::{Slot, Span, display, llil::LlilReport};
use serde::{Deserialize, Serialize};

/// Shared regional/interprocedural analysis contract version.
pub const ANALYSIS_VERSION: u32 = 25;

/// Explicit bounds for interprocedural summarization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryBudget {
    pub max_depth: usize,
    pub max_callees: usize,
    pub max_blocks: usize,
    pub max_lines: usize,
    #[serde(default = "default_max_scc_size")]
    pub max_scc_size: usize,
    #[serde(default = "default_max_scc_iters")]
    pub max_scc_iters: usize,
}

fn default_max_scc_size() -> usize {
    8
}

fn default_max_scc_iters() -> usize {
    8
}

impl Default for SummaryBudget {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_callees: 32,
            max_blocks: 64,
            max_lines: 256,
            max_scc_size: default_max_scc_size(),
            max_scc_iters: default_max_scc_iters(),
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

/// Register bank for summary inputs/outputs/clobbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegClass {
    #[default]
    Gpr,
    Xmm,
}

/// Verified return-value classification distinguishing `void` and live scratch
/// registers from values defined across every reachable return path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnKind {
    Void,
    Gpr {
        width_bits: u8,
    },
    Xmm32,
    Xmm64,
    #[default]
    Unresolved,
}

/// Epistemic evidence backing a callee's `return_kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReturnEvidenceKind {
    AllExitsDefined,
    NoExitWritesReturnReg,
    DefinedScratchConsumedInternally,
    #[default]
    MixedExits,
    EntryPassthrough,
    NestedCallReturn,
    TailForwarded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryInput {
    pub register: String,
    pub slot: u8,
    #[serde(default)]
    pub reg_class: RegClass,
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
    #[serde(default)]
    pub clobbered_gprs: u16,
    #[serde(default)]
    pub preserved_gprs: u16,
    #[serde(default)]
    pub clobbered_xmms: u16,
    #[serde(default)]
    pub preserved_xmms: u16,
    #[serde(default)]
    pub return_kind: ReturnKind,
    #[serde(default)]
    pub return_evidence: ReturnEvidenceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_return_reg: Option<String>,
    pub clobbers_flags: bool,
    pub memory: SummaryMemory,
    #[serde(default)]
    pub modref: ModRefSummary,
    pub rsp_delta: Option<i64>,
    pub nested_calls: Vec<u64>,
    pub dependencies: Vec<u64>,
    #[serde(default)]
    pub deps_digest: u64,
    pub opaque_barriers: usize,
    pub source_spans: Vec<Span>,
}

fn reg_names_to_gpr_mask(names: &[String]) -> u16 {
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

/// Format combined GPR and XMM masks as canonical register names.
pub fn masks_to_reg_names(gpr_mask: u16, xmm_mask: u16) -> Vec<String> {
    let mut out = Vec::new();
    for slot in 0..16u8 {
        if (gpr_mask & (1u16 << slot)) != 0 {
            out.push(display::slot(Slot(slot)).to_owned());
        }
    }
    for xmm in 0..16u8 {
        if (xmm_mask & (1u16 << xmm)) != 0 {
            out.push(format!("xmm{xmm}"));
        }
    }
    out
}

impl CallSummary {
    pub fn clobbered_mask(&self) -> u16 {
        if self.status != SummaryStatus::Verified {
            return 0xffff;
        }
        if self.clobbered_gprs != 0 || self.preserved_gprs != 0 {
            self.clobbered_gprs
        } else {
            reg_names_to_gpr_mask(&self.clobbered_regs)
        }
    }

    pub fn preserved_mask(&self) -> u16 {
        if self.status != SummaryStatus::Verified {
            return 0;
        }
        if self.preserved_gprs != 0 || self.clobbered_gprs != 0 {
            self.preserved_gprs & !self.clobbered_gprs
        } else {
            reg_names_to_gpr_mask(&self.preserved_regs)
        }
    }

    pub fn clobbered_xmm_mask(&self) -> u16 {
        if self.status != SummaryStatus::Verified {
            return 0xffff;
        }
        self.clobbered_xmms
    }

    pub fn preserved_xmm_mask(&self) -> u16 {
        if self.status != SummaryStatus::Verified {
            return 0;
        }
        self.preserved_xmms & !self.clobbered_xmms
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn conservative(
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
        let all_xmms = 0xffffu16;
        Self {
            callee,
            abi: abi.into(),
            analysis_version: ANALYSIS_VERSION,
            status,
            reason: Some(reason_str.clone()),
            inputs: Vec::new(),
            return_value: None,
            clobbered_regs: masks_to_reg_names(all_gprs, all_xmms),
            preserved_regs: Vec::new(),
            clobbered_gprs: all_gprs,
            preserved_gprs: 0,
            clobbered_xmms: all_xmms,
            preserved_xmms: 0,
            return_kind: ReturnKind::Unresolved,
            return_evidence: ReturnEvidenceKind::MixedExits,
            scratch_return_reg: None,
            clobbers_flags: true,
            memory: SummaryMemory::unknown_barrier(barrier_sites.clone(), reason_str.clone()),
            modref: ModRefSummary::conservative_unknown(barrier_sites, reason_str),
            rsp_delta: None,
            nested_calls,
            dependencies,
            deps_digest: 0,
            opaque_barriers,
            source_spans,
        }
    }

    pub fn has_memory_write_barrier(&self) -> bool {
        self.status != SummaryStatus::Verified
            || self.modref.unknown_mem_mod
            || self.memory.has_write_barrier()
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bounded_targets: Vec<u64>,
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

pub fn abi_name(pe: bool) -> &'static str {
    if pe { "win64" } else { "sysv_amd64" }
}

pub(super) fn abi_argument_position(slot: u8, pe: bool) -> Option<usize> {
    abi_argument_position_for_class(slot, RegClass::Gpr, pe)
}

pub(super) fn abi_argument_position_for_class(
    slot: u8,
    reg_class: RegClass,
    pe: bool,
) -> Option<usize> {
    match reg_class {
        RegClass::Gpr => {
            let order: &[u8] = if pe {
                &[1, 2, 8, 9]
            } else {
                &[7, 6, 2, 1, 8, 9]
            };
            order.iter().position(|&n| n == slot).map(|i| i + 1)
        }
        RegClass::Xmm => {
            let limit = if pe { 4u8 } else { 8u8 };
            (slot < limit).then_some(usize::from(slot) + 1)
        }
    }
}
