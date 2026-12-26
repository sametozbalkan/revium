//! Source-linked SSA for a closed region with reducible control flow. Retain local traces
//! on every failure. In particular a missing path is never a constant.
// Re-exported in `flow`'s namespace for sibling submodules that use `super::*`.
#[allow(unused_imports)]
use super::{
    Op, Slot, Span, Trace, display,
    ir::ZF,
    stack::{COUNT, Slots},
};
#[allow(unused_imports)]
use crate::structure::Kind;
use crate::structure::Structure;
#[allow(unused_imports)]
use anyhow::{Context, Result, bail, ensure};
#[allow(unused_imports)]
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

mod abi_calls;
mod abi_frame;
mod assumptions;
mod bounds;
mod builder;
mod c_like;
mod calls;
mod cases;
mod cycle;
mod dependencies;
mod diagnostics;
mod fp_abi;
mod inputs;
pub(crate) mod loop_calls;
mod mem_validate;
mod optimize;
mod overlay;
pub mod partial;
mod presentation;
mod reduce;
mod summary_bridge;
pub(crate) mod switch_lower;
mod types;
mod validate;

pub(crate) use abi_calls::import_maps as abi_import_maps;
pub use assumptions::{CValidSyntheticDecl, CallEvidence, ReturnContractKind, ReturnEvidence};
pub use c_like::{CValidCallee, CValidOutput};
pub use calls::Call;
pub use diagnostics::{FlowDiagnostics, FlowStrategy, StopDiagnostic};
pub use inputs::{FieldHint, InputHint};
pub use optimize::OptimizeMetrics;
pub use overlay::AnalystOverlay;
pub use partial::{
    MAX_PARTIAL_ROWS, PartialBarrierKind, PartialPseudocode, PartialRow, PartialRowKind,
    PartialRowScope, UnresolvedSite,
};
pub use types::{
    Assign, Binding, DEFAULT_FLOW_BLOCKS, DEFAULT_FLOW_INSNS, Exit, Flow, FlowBudget,
    MAX_FLOW_BLOCKS, MAX_FLOW_INSNS, MAX_JUMP_TABLE_CASES, MAX_LOOP_CALL_ITERS, Node, Phi, Program,
    SourceRow, Type, Use,
};
use types::{infer, intersection};
use validate::check_loop_write;

impl Flow {
    #[allow(dead_code)]
    pub(super) fn derive(graph: &Structure, traces: &Map<u64, Trace>) -> Self {
        match Program::build(graph, traces) {
            Ok(program) => Self::Ready(program),
            Err(reason) => Self::Partial(reason.to_string()),
        }
    }

    #[allow(dead_code)]
    pub(super) fn derive_with_image_diagnosed(
        image: &crate::Image<'_>,
        graph: &Structure,
        traces: &Map<u64, Trace>,
    ) -> (Self, FlowDiagnostics) {
        Self::derive_with_image_budget_cancellable(
            graph,
            traces,
            Some(image),
            FlowBudget::default(),
            &|| false,
        )
    }

    pub fn derive_with_image_budget_cancellable(
        graph: &Structure,
        traces: &Map<u64, Trace>,
        image: Option<&crate::Image<'_>>,
        budget: FlowBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> (Self, FlowDiagnostics) {
        let mut no_ret = None;
        let mut no_sum = None;
        Self::derive_with_shared_state(
            graph,
            traces,
            image,
            budget,
            crate::semantics::SummaryBudget::default(),
            None,
            &mut no_ret,
            &mut no_sum,
            cancelled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn derive_with_shared_state(
        graph: &Structure,
        traces: &Map<u64, Trace>,
        image: Option<&crate::Image<'_>>,
        budget: FlowBudget,
        summary_budget: crate::semantics::SummaryBudget,
        boundaries: Option<&crate::functions::BoundaryIndex>,
        ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
        sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> (Self, FlowDiagnostics) {
        let budget = budget.clamped();
        let cancelled_result = || {
            let stop = StopDiagnostic {
                reason: "analysis cancelled".into(),
                site: None,
            };
            (
                Self::Partial(stop.reason.clone()),
                FlowDiagnostics {
                    resolved_by: None,
                    first: Some(stop),
                    summary: None,
                    abi: None,
                },
            )
        };
        if cancelled() {
            return cancelled_result();
        }
        let Some(image) = image else {
            return match Program::build_with_budget_cancellable(graph, traces, budget, cancelled) {
                Ok(program) => (
                    Self::Ready(program),
                    FlowDiagnostics {
                        resolved_by: Some(FlowStrategy::Direct),
                        first: None,
                        summary: None,
                        abi: None,
                    },
                ),
                Err(first_err) => {
                    let first = StopDiagnostic::from_error(&first_err);
                    (
                        Self::Partial(first.reason.clone()),
                        FlowDiagnostics {
                            resolved_by: None,
                            first: Some(first),
                            summary: None,
                            abi: None,
                        },
                    )
                }
            };
        };
        let pe = image.header.is_none();
        let all_blocks: Set<u64> = graph.blocks.iter().map(|b| b.start).collect();
        let check_final = |program: Program| -> Result<Program> {
            if pe {
                fp_abi::check_xmm_callee_saves(graph, &all_blocks, true)?;
            }
            mem_validate::validate_program_static_writes(image, &program)?;
            Ok(program)
        };
        match Program::build_with_budget_cancellable(graph, traces, budget, cancelled)
            .and_then(check_final)
        {
            Ok(program) => (
                Self::Ready(program),
                FlowDiagnostics {
                    resolved_by: Some(FlowStrategy::Direct),
                    first: None,
                    summary: None,
                    abi: None,
                },
            ),
            Err(first_err) => {
                let first = StopDiagnostic::from_error(&first_err);
                if cancelled() || first.reason.contains("analysis cancelled") {
                    return (
                        Self::Partial("analysis cancelled".into()),
                        FlowDiagnostics {
                            resolved_by: None,
                            first: Some(first),
                            summary: None,
                            abi: None,
                        },
                    );
                }
                match summary_bridge::build_with_summaries_shared(
                    image,
                    graph,
                    traces,
                    budget,
                    summary_budget,
                    boundaries,
                    ret_cache,
                    sum_cache,
                    cancelled,
                )
                .and_then(check_final)
                {
                    Ok(program) => (
                        Self::Ready(program),
                        FlowDiagnostics {
                            resolved_by: Some(FlowStrategy::SummaryBridge),
                            first: Some(first),
                            summary: None,
                            abi: None,
                        },
                    ),
                    Err(summary_err) => {
                        let summary = StopDiagnostic::from_error(&summary_err);
                        if cancelled() || summary.reason.contains("analysis cancelled") {
                            return (
                                Self::Partial("analysis cancelled".into()),
                                FlowDiagnostics {
                                    resolved_by: None,
                                    first: Some(first),
                                    summary: Some(summary),
                                    abi: None,
                                },
                            );
                        }
                        match abi_calls::build_abi_program_shared(
                            image,
                            graph,
                            budget,
                            summary_budget,
                            boundaries,
                            ret_cache,
                            sum_cache,
                            cancelled,
                        )
                        .and_then(check_final)
                        {
                            Ok(program) => (
                                Self::Ready(program),
                                FlowDiagnostics {
                                    resolved_by: Some(FlowStrategy::AbiCalls),
                                    first: Some(first),
                                    summary: Some(summary),
                                    abi: None,
                                },
                            ),
                            Err(abi_err) => {
                                let abi = StopDiagnostic::from_error(&abi_err);
                                let reason =
                                    if cancelled() || abi.reason.contains("analysis cancelled") {
                                        "analysis cancelled".into()
                                    } else if graph.boundaries.iter().any(|(va, b)| {
                                        matches!(
                                            b.kind,
                                            crate::structure::BoundaryKind::TailCallImport
                                                | crate::structure::BoundaryKind::TailCallSibling
                                        ) && graph
                                            .lines
                                            .get(va)
                                            .is_some_and(|l| l.owners.contains(&graph.root))
                                    }) && abi.reason.contains("unbalanced")
                                    {
                                        abi.reason.clone()
                                    } else {
                                        first.reason.clone()
                                    };
                                (
                                    Self::Partial(reason),
                                    FlowDiagnostics {
                                        resolved_by: None,
                                        first: Some(first),
                                        summary: Some(summary),
                                        abi: Some(abi),
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
