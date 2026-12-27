//! Reusable interprocedural call summaries, caller↔callee provenance, and
//! dependency-tracked selective invalidation.
//!
//! Absent, recursive, unresolved, or budget-exhausted callees always fail
//! closed: `preserved_regs` is empty, all GPRs and XMMs are conservatively
//! clobbered, `return_kind` is `Unresolved`, and `modref` / `memory` carry
//! explicit unknown barriers.
mod callee_flow;
mod callee_state;
mod extract;
mod indirect;
mod modref;
mod report;
mod scc;
mod store;
#[cfg(test)]
mod tests;
mod types;

pub(crate) use self::extract::{summarize_single_callee, summarize_single_callee_cached};
pub use self::indirect::{
    BoundedIndirectTargets, MAX_BOUNDED_INDIRECT_TARGETS, resolve_bounded_indirect_call,
};
pub use self::modref::{MAX_MODREF_RANGES, MemAnchor, ModRefKind, ModRefRange, ModRefSummary};
pub(crate) use self::store::StagedSummaryCache;
pub use self::store::{SummaryContextKey, SummaryStore};
pub use self::types::{
    ANALYSIS_VERSION, CallSummary, InterproceduralReport, ProvenanceHop, RegClass,
    ReturnEvidenceKind, ReturnKind, SummarizedCall, SummaryBudget, SummaryInput, SummaryMemory,
    SummaryMemoryEffect, SummaryReturn, SummaryStatus, masks_to_reg_names,
};
