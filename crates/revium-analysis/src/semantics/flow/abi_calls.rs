//! Caller-only ABI-contract and R4.18.2 import-bridged `Program` builder.
//!
//! Invoked only after both `Program::build` (zero-call / straight-line leaves)
//! and strict `summary_bridge::build_with_summaries` return `Err`.
//!
//! Soundness guarantees:
//! - Strictly separates `CallProvenance::VerifiedSummary` (R4.17 machine-verified),
//!   `CallProvenance::ExternalAbiImport` (R4.18.2 PLT/GOT/IAT), and
//!   `CallProvenance::UnverifiedInternalAbi` (other direct internal calls).
//! - Clobbers ALL platform-volatile registers (SysV AMD64 or Win64) across any
//!   non-verified call; reading a clobbered volatile register before redefinition
//!   fails closed (`Err`).
//! - Invalidates stack spill forwarding across calls whenever `stack_escaped`
//!   is true (`lea reg, [rsp+off]`).
//! - Rejects calls inside natural loops, indirect unresolved calls, segment
//!   prefixes (`fs:[28h]`), and null traps.
use super::{FlowBudget, Program};
use crate::Image;
use crate::structure::Structure;
use anyhow::Result;

mod args;
mod helpers;
mod lift;
mod lower;
mod resolve;
mod trials;

pub(crate) use resolve::import_maps;

#[allow(dead_code)]
pub(super) fn build_abi_program(image: &Image<'_>, graph: &Structure) -> Result<Program> {
    build_abi_program_budget_cancellable(image, graph, FlowBudget::default(), &|| false)
}

pub(super) fn build_abi_program_budget_cancellable(
    image: &Image<'_>,
    graph: &Structure,
    budget: FlowBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<Program> {
    let mut no_ret = None;
    let mut no_sum = None;
    lower::build_abi_program_shared(
        image,
        graph,
        budget,
        crate::semantics::SummaryBudget::default(),
        None,
        &mut no_ret,
        &mut no_sum,
        cancelled,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_abi_program_shared(
    image: &Image<'_>,
    graph: &Structure,
    budget: FlowBudget,
    summary_budget: crate::semantics::SummaryBudget,
    boundaries: Option<&crate::functions::BoundaryIndex>,
    ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
    sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Program> {
    lower::build_abi_program_shared(
        image,
        graph,
        budget,
        summary_budget,
        boundaries,
        ret_cache,
        sum_cache,
        cancelled,
    )
}
