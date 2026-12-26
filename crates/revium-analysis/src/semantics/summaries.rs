//! Reusable interprocedural call summaries, caller↔callee provenance, and
//! dependency-tracked selective invalidation.
//!
//! Absent, recursive, unresolved, or budget-exhausted callees always fail
//! closed: `preserved_regs` is empty, all GPRs are conservatively clobbered,
//! and `memory` is `UnknownBarrier`.
mod callee_flow;
mod extract;
mod report;
mod store;
#[cfg(test)]
mod tests;
mod types;

pub(crate) use self::extract::{summarize_single_callee, summarize_single_callee_cached};
pub(crate) use self::store::StagedSummaryCache;
pub use self::store::SummaryStore;
pub use self::types::{
    ANALYSIS_VERSION, CallSummary, InterproceduralReport, ProvenanceHop, SummarizedCall,
    SummaryBudget, SummaryInput, SummaryMemory, SummaryMemoryEffect, SummaryReturn, SummaryStatus,
};
