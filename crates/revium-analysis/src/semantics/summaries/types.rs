use crate::semantics::{
    Slot, Span, display,
    llil::{LlilReport, mask_to_reg_names},
};
use serde::{Deserialize, Serialize};

/// Shared regional/interprocedural analysis contract version.
pub const ANALYSIS_VERSION: u32 = 22;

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

pub fn abi_name(pe: bool) -> &'static str {
    if pe { "win64" } else { "sysv_amd64" }
}

pub(super) fn abi_argument_position(slot: u8, pe: bool) -> Option<usize> {
    let order: &[u8] = if pe {
        &[1, 2, 8, 9]
    } else {
        &[7, 6, 2, 1, 8, 9]
    };
    order.iter().position(|&n| n == slot).map(|i| i + 1)
}
