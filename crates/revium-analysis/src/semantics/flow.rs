//! Source-linked SSA for a closed region with reducible control flow. Retain local traces
//! on every failure. In particular a missing path is never a constant.
use super::{
    Op, Slot, Span, Trace, display,
    ir::ZF,
    stack::{COUNT, Slots},
};
use crate::structure::{Kind, Structure};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

pub const DEFAULT_FLOW_BLOCKS: usize = 512;
pub const MAX_FLOW_BLOCKS: usize = 512;
pub const DEFAULT_FLOW_INSNS: usize = 2048;
pub const MAX_FLOW_INSNS: usize = 2048;
pub const MAX_LOOP_CALL_ITERS: usize = 32;
pub const MAX_JUMP_TABLE_CASES: usize = 64;

/// Explicit budget bounds for whole-function SSA flow derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowBudget {
    pub max_blocks: usize,
    pub max_insns: usize,
    pub max_fixpoint_iters: usize,
    pub max_jump_table_cases: usize,
}

impl Default for FlowBudget {
    fn default() -> Self {
        Self {
            max_blocks: DEFAULT_FLOW_BLOCKS,
            max_insns: DEFAULT_FLOW_INSNS,
            max_fixpoint_iters: MAX_LOOP_CALL_ITERS,
            max_jump_table_cases: MAX_JUMP_TABLE_CASES,
        }
    }
}

impl FlowBudget {
    pub fn clamped(self) -> Self {
        Self {
            max_blocks: self.max_blocks.clamp(1, MAX_FLOW_BLOCKS),
            max_insns: self.max_insns.clamp(1, MAX_FLOW_INSNS),
            max_fixpoint_iters: self.max_fixpoint_iters.clamp(1, 64),
            max_jump_table_cases: self.max_jump_table_cases.clamp(2, MAX_JUMP_TABLE_CASES),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Flow {
    Ready(Program),
    Partial(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Type {
    Word32,
    Bool,
    Address64,
    Wide64,
    Float32,
    Float64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Use {
    Input(Slot),
    Def(usize),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub id: usize,
    pub ty: Type,
    pub slot: Slot,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phi {
    pub output: Binding,
    pub incoming: Map<u64, Use>,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assign {
    pub output: Binding,
    pub source: Span,
    pub expr: Op<Use>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Exit {
    Next(u64),
    If {
        condition: Use,
        yes: u64,
        no: u64,
    },
    Switch {
        selector: Use,
        default: u64,
        cases: Vec<(u32, u64)>,
        table: Span,
        source: Span,
        #[serde(default)]
        clobbered_mask: u16,
        #[serde(default)]
        default_edge: bool,
    },
    Return(Option<Use>),
    NoReturn,
    Trap,
}
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub padding: Vec<Span>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frame: Vec<(Span, super::FrameOp, i64)>,
    pub marker: Option<Span>,
    pub start: u64,
    pub dominators: Set<u64>,
    pub phis: Vec<Phi>,
    pub body: Vec<Assign>,
    pub exit: Exit,
    pub end: Span,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<Call>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra_calls: Vec<Call>,
    pub nodes: Vec<Node>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SourceRow {
    pub text: String,
    pub origins: Vec<Span>,
    pub depth: usize,
}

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
        let check_xmm = |program: Program| -> Result<Program> {
            if pe {
                fp_abi::check_xmm_callee_saves(graph, &all_blocks, true)?;
            }
            Ok(program)
        };
        match Program::build_with_budget_cancellable(graph, traces, budget, cancelled)
            .and_then(check_xmm)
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
                match summary_bridge::build_with_summaries_budget_cancellable(
                    image, graph, traces, budget, cancelled,
                )
                .and_then(check_xmm)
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
                        match abi_calls::build_abi_program_budget_cancellable(
                            image, graph, budget, cancelled,
                        ) {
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

impl Exit {
    fn successors(&self) -> Vec<u64> {
        match self {
            Self::Next(va) => vec![*va],
            Self::If { yes, no, .. } => vec![*yes, *no],
            Self::Switch {
                default,
                cases,
                default_edge,
                ..
            } => {
                let mut out = Vec::with_capacity(cases.len() + usize::from(*default_edge));
                for &(_, target) in cases {
                    if !out.contains(&target) {
                        out.push(target);
                    }
                }
                if *default_edge && !out.contains(default) {
                    out.push(*default);
                }
                out
            }
            Self::Return(_) | Self::NoReturn | Self::Trap => vec![],
        }
    }
}

fn intersection(parents: &Set<u64>, nodes: &[Node], index: &Map<u64, usize>) -> Result<Set<u64>> {
    let mut common = None::<Set<u64>>;
    for p in parents {
        let dom = &nodes[*index.get(p).context("predecessor not resolved")?].dominators;
        if let Some(ref mut set) = common {
            set.retain(|va| dom.contains(va));
        } else {
            common = Some(dom.clone())
        }
    }
    Ok(common.unwrap_or_default())
}

fn infer(expr: Op<Use>) -> Result<Type> {
    match expr {
        Op::Test64(..)
        | Op::Equal64(..)
        | Op::SignedLt64(..)
        | Op::SignedLe64(..)
        | Op::UnsignedLt64(..)
        | Op::UnsignedLe64(..)
        | Op::EqualImm64(..)
        | Op::SignedLtImm64(..)
        | Op::SignedLeImm64(..)
        | Op::UnsignedLtImm64(..)
        | Op::UnsignedLeImm64(..)
        | Op::FieldEqualImm32 { .. }
        | Op::FieldEqualImm64 { .. }
        | Op::FieldEqualImmNarrow { .. }
        | Op::FieldUnsignedLtImm32 { .. }
        | Op::FieldEqualReg { .. }
        | Op::IndexedEqualImm { .. }
        | Op::IndexedEqualReg { .. }
        | Op::SignLtZero32(..)
        | Op::SignLtZero64(..)
        | Op::SubSignLtZero32(..)
        | Op::SubSignLtZero64(..)
        | Op::CompareNarrow(..)
        | Op::UnsignedLtNarrow(..)
        | Op::CompareNarrowImm(..)
        | Op::TestByte(..)
        | Op::NotZero32(..)
        | Op::NotZero64(..)
        | Op::MulOverflow64(..)
        | Op::TestImm32(..)
        | Op::Equal32(..)
        | Op::SignedLt32(..)
        | Op::SignedLe32(..)
        | Op::UnsignedLtImmediate(..)
        | Op::UnsignedLeImmediate(..)
        | Op::SignedLtImmediate(..)
        | Op::SignedLeImmediate(..)
        | Op::UnsignedLt32(..)
        | Op::UnsignedLe32(..)
        | Op::EqualImmediate(..)
        | Op::MaskedZero(..)
        | Op::Test32(..)
        | Op::TestNarrow(..)
        | Op::TestNarrowSign(..)
        | Op::TestNarrowImm(..)
        | Op::TestNarrowImmSign(..)
        | Op::TestImm32Sign(..)
        | Op::TestImm64(..)
        | Op::TestImm64Sign(..)
        | Op::TestFieldImm { .. }
        | Op::TestFieldReg { .. }
        | Op::BitTestImm32(..)
        | Op::BitTestImm64(..)
        | Op::BitTestReg32(..)
        | Op::BitTestReg64(..)
        | Op::FloatCmp32 { .. }
        | Op::FloatCmp64 { .. }
        | Op::Borrow32(..)
        | Op::IsZero(..) => Ok(Type::Bool),
        Op::FloatCopy32(..)
        | Op::FloatZero32
        | Op::FloatConst32 { .. }
        | Op::FloatBin32(..)
        | Op::FloatBinConst32 { .. }
        | Op::FloatFieldLoad { double: false, .. }
        | Op::FloatReloadStack { double: false, .. }
        | Op::FloatFromInt {
            dst_double: false, ..
        }
        | Op::FloatConvert {
            dst_double: false, ..
        } => Ok(Type::Float32),
        Op::FloatCopy64(..)
        | Op::FloatZero64
        | Op::FloatConst64 { .. }
        | Op::FloatBin64(..)
        | Op::FloatBinConst64 { .. }
        | Op::FloatFieldLoad { double: true, .. }
        | Op::FloatReloadStack { double: true, .. }
        | Op::FloatFromInt {
            dst_double: true, ..
        }
        | Op::FloatConvert {
            dst_double: true, ..
        } => Ok(Type::Float64),
        Op::ScaledAdd(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Word32),
        Op::ScaledAdd64(_, _, 1 | 2 | 4 | 8, _) => Ok(Type::Wide64),
        Op::CallResult { wide_return, .. } => Ok(if wide_return {
            Type::Wide64
        } else {
            Type::Word32
        }),
        Op::AbiCall {
            wide_return,
            fp_return,
            ..
        } => Ok(fp_abi::call_return_type(wide_return, fp_return)),
        Op::Move64(..)
        | Op::Constant64(..)
        | Op::Add64(..)
        | Op::Sub64(..)
        | Op::AddImm64(..)
        | Op::SubImm64(..)
        | Op::ShiftLeft64(_, 0..=63)
        | Op::ShiftRight64(_, 0..=63)
        | Op::ShiftArith64(_, 0..=63)
        | Op::ShiftRightVar64(..)
        | Op::ShiftLeftVar64(..)
        | Op::ShiftArithVar64(..)
        | Op::RotateLeftVar64(..)
        | Op::RotateRightVar64(..)
        | Op::ZeroExtend64(..)
        | Op::SignExtend64(..)
        | Op::FloatTruncToInt { dst_wide: true, .. }
        | Op::FloatFieldStore { double: true, .. }
        | Op::FloatStoreStack { double: true, .. }
        | Op::And64(..)
        | Op::Or64(..)
        | Op::Xor64(..)
        | Op::AndImm64(..)
        | Op::OrImm64(..)
        | Op::XorImm64(..)
        | Op::Not64(..)
        | Op::Neg64(..)
        | Op::SignExtend32To64(..)
        | Op::Select64(..)
        | Op::Field64 { .. }
        | Op::WriteField64 { .. }
        | Op::SignedField32To64 { .. }
        | Op::FieldLoadSignedOff { bits: 64, .. }
        | Op::FieldLoadExt64 { .. }
        | Op::FieldWriteImm { bits: 64, .. }
        | Op::FieldRmw { bits: 64, .. }
        | Op::FieldBinOpReg { bits: 64, .. }
        | Op::IndexedLoad { bits: 64, .. }
        | Op::IndexedStore { bits: 64, .. }
        | Op::ReadRip64 { .. }
        | Op::Store64 { .. }
        | Op::StackRmw64 { .. }
        | Op::StackBinOp64 { .. }
        | Op::PushArg { .. }
        | Op::SetByte { .. }
        | Op::SetByteCmp64 { .. }
        | Op::SelectCmp64 { .. }
        | Op::SelectNonZero64(..)
        | Op::BorrowMask64(..)
        | Op::Mul64(..)
        | Op::MulImm64(..)
        | Op::Div64(..)
        | Op::Reload {
            width: super::Width::Qword,
            ..
        }
        | Op::CopyWide(..)
        | Op::Product64(..) => Ok(Type::Wide64),
        Op::Address64(_) => Ok(Type::Address64),
        Op::ReadLe32 { .. }
        | Op::StaticTableWord { .. }
        | Op::FieldLoadSignedOff { .. }
        | Op::FieldWriteNarrow { .. }
        | Op::FieldWriteImm { .. }
        | Op::FieldRmw { .. }
        | Op::FieldBinOpReg { .. }
        | Op::IndexedLoad { .. }
        | Op::IndexedStore { .. }
        | Op::TableWord { .. }
        | Op::TableWord4 { .. }
        | Op::TableByte16 { .. }
        | Op::ShiftLeftVar32(..)
        | Op::ShiftRightVar32(..)
        | Op::ShiftArithVar32(..)
        | Op::FloatTruncToInt {
            dst_wide: false, ..
        }
        | Op::FloatFieldStore { double: false, .. }
        | Op::FloatStoreStack { double: false, .. }
        | Op::SignedField { .. }
        | Op::SignExtend(..)
        | Op::InsertLow(..)
        | Op::TableByte { .. }
        | Op::ScaledRemainder32(..)
        | Op::Quotient32(..)
        | Op::And32(..)
        | Op::Or32(..)
        | Op::Not32(..)
        | Op::Neg32(..)
        | Op::Multiply32(..)
        | Op::RotateLeft32(..)
        | Op::RotateRight32(..)
        | Op::ByteLogic32(..)
        | Op::SelectBelow32(..)
        | Op::Select32(..)
        | Op::Upper32(..)
        | Op::XorImmediate(..)
        | Op::OrImmediate(..)
        | Op::Field32 { .. }
        | Op::NarrowField { .. }
        | Op::RotateImmediate(..)
        | Op::ZeroExtend(..)
        | Op::Copy32(_)
        | Op::Constant32(_)
        | Op::Add32(..)
        | Op::AddImmediate(..)
        | Op::SubImmediate(..)
        | Op::Multiply(..)
        | Op::AndImmediate(..)
        | Op::ShiftLeft(_, 0..=31)
        | Op::ShiftRight(_, 0..=31)
        | Op::ShiftArith32(_, 0..=31)
        | Op::WriteField32 { .. }
        | Op::Store32 { .. }
        | Op::Reload { .. }
        | Op::Sub32(..)
        | Op::Xor32(..) => Ok(Type::Word32),
        _ => bail!("unsupported value expression"),
    }
}

mod abi_calls;
mod abi_frame;
mod bounds;
mod c_like;
mod calls;
mod fp_abi;
pub(crate) mod loop_calls;
mod mem_validate;
mod optimize;
mod overlay;
pub mod partial;
pub use partial::{
    PartialBarrierKind, PartialPseudocode, PartialRow, PartialRowKind, UnresolvedSite,
};
mod reduce;
mod summary_bridge;
pub(crate) mod switch_lower;
pub(crate) use abi_calls::import_maps as abi_import_maps;
pub use calls::Call;
pub use optimize::OptimizeMetrics;
pub use overlay::AnalystOverlay;
mod cases;
mod cycle;
mod dependencies;
mod diagnostics;
pub use diagnostics::{FlowDiagnostics, FlowStrategy, StopDiagnostic};
mod inputs;
pub use inputs::{FieldHint, InputHint};
impl Program {
    fn build(graph: &Structure, traces: &Map<u64, Trace>) -> Result<Self> {
        Self::build_with_budget_cancellable(graph, traces, FlowBudget::default(), &|| false)
    }

    fn build_with_budget_cancellable(
        graph: &Structure,
        traces: &Map<u64, Trace>,
        budget: FlowBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        let budget = budget.clamped();
        if cancelled() {
            return Err(diagnostics::stop_no_site("analysis cancelled"));
        }
        ensure!(
            graph.blocks.len() <= budget.max_blocks && graph.lines.len() <= budget.max_insns,
            "region exceeds {} blocks or {} instructions",
            budget.max_blocks,
            budget.max_insns
        );
        ensure!(
            !graph.local_only,
            "local listing only, callees not expanded"
        );
        if let Some(&gap_va) = graph.gaps.keys().next() {
            return Err(diagnostics::stop_at(gap_va, "missing target"));
        }
        let calls = calls::identify(graph, traces)?;
        let by_site: Map<_, _> = calls.iter().map(|c| (c.site.va, c)).collect();
        let by_target: Map<_, _> = calls.iter().map(|c| (c.target, c)).collect();
        let mut parents: Map<_, Set<u64>> =
            graph.blocks.iter().map(|b| (b.start, Set::new())).collect();
        let mut children = Map::new();
        let mut switches: Map<u64, (switch_lower::LoweredSwitch, bool)> = Map::new();
        for (block_idx, b) in graph.blocks.iter().enumerate() {
            if block_idx % 64 == 0 && cancelled() {
                return Err(diagnostics::stop_no_site("analysis cancelled"));
            }
            let t = traces
                .get(&b.start)
                .ok_or_else(|| diagnostics::stop_at(b.start, "trace missing"))?;
            if !t.valid() {
                return Err(diagnostics::stop_at(b.start, "invalid trace"));
            }
            let last = t
                .steps
                .last()
                .ok_or_else(|| diagnostics::stop_at(b.start, "empty trace"))?;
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
                let edges = graph
                    .outgoing(b.last)
                    .filter(|e| e.kind != Kind::Data)
                    .map(|e| (e.kind, e.to))
                    .collect::<Vec<_>>();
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
                let mut targets = Vec::with_capacity(sw.cases.len() + usize::from(default_edge));
                for &(_, dst) in &sw.cases {
                    if !targets.contains(&dst) {
                        targets.push(dst);
                    }
                }
                if default_edge && !targets.contains(&sw.default) {
                    targets.push(sw.default);
                }
                for &va in &targets {
                    parents
                        .get_mut(&va)
                        .ok_or_else(|| diagnostics::stop_at(b.last, "target is not a leader"))?
                        .insert(b.start);
                }
                children.insert(b.start, targets);
                switches.insert(b.start, (sw, default_edge));
                continue;
            }
            if matches!(last.raw, Op::Opaque(_)) {
                return Err(diagnostics::stop_at(
                    last.source.va,
                    format!("opaque effect at {:#x}", last.source.va),
                ));
            }
            let edges = graph
                .outgoing(b.last)
                .filter(|e| e.kind != Kind::Data)
                .map(|e| (e.kind, e.to))
                .collect::<Vec<_>>();
            let call = by_site.get(&b.last);
            let expected = match last.raw {
                Op::DirectCall(target) => vec![
                    (Kind::Call, Some(target)),
                    (
                        Kind::Next,
                        Some(
                            call.ok_or_else(|| diagnostics::stop_at(b.last, "unproven call"))?
                                .resume,
                        ),
                    ),
                ],
                Op::Return => vec![],
                Op::Jump(v) => vec![(Kind::Jump, Some(v))],
                Op::Branch { taken, other, .. }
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
                    vec![(Kind::Taken, Some(taken)), (Kind::Next, Some(other))]
                }
                _ => vec![(Kind::Next, b.last.checked_add(last.source.len as u64))],
            };
            if !(expected.len() == edges.len() && expected.iter().all(|pair| edges.contains(pair)))
            {
                return Err(diagnostics::stop_at(
                    b.last,
                    "control edges disagree with block terminator",
                ));
            }
            // The listing retains the call and fall-through edges. The value
            // schedule follows the leaf first and resumes at its unique return.
            let expected = if let Some(c) = call {
                vec![(Kind::Call, Some(c.target))]
            } else if let Some(c) = by_target.get(&b.start) {
                vec![(Kind::Next, Some(c.resume))]
            } else {
                expected
            };
            let mut targets = vec![];
            for (_, dst) in expected {
                let va =
                    dst.ok_or_else(|| diagnostics::stop_at(b.last, "unresolved destination"))?;
                parents
                    .get_mut(&va)
                    .ok_or_else(|| diagnostics::stop_at(b.last, "target is not a leader"))?
                    .insert(b.start);
                targets.push(va);
            }
            children.insert(b.start, targets);
        }
        if !parents.get(&graph.root).is_some_and(Set::is_empty) {
            return Err(diagnostics::stop_at(graph.root, "cycle at entry"));
        }
        let cycles =
            cycle::schedule_cancellable(&mut parents, graph.root, budget.max_blocks, cancelled)?;
        let mut written = Map::<u64, Set<u8>>::new();
        for c in &cycles {
            let slots = written.entry(c.header).or_default();
            for start in &c.members {
                let sw = switches.get(start).map(|(s, _)| s);
                for s in &traces[start].steps {
                    if sw.is_some_and(|sw| sw.dispatch_vas.contains(&s.source.va)) {
                        continue;
                    }
                    if let Some(r) = s.destination {
                        slots.insert(r.0);
                    }
                    if matches!(s.raw, Op::Mul64(..) | Op::Div64(..) | Op::Quotient32(..)) {
                        slots.insert(2);
                    }
                }
                if let Some(s) = sw {
                    for bit in 0..16u8 {
                        if (s.clobbered_regs & (1u16 << bit)) != 0 {
                            slots.insert(bit);
                        }
                    }
                }
            }
        }
        let mut todo = Set::from([graph.root]);
        let mut nodes = vec![];
        let mut index = Map::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut memory = Map::new();
        let mut bindings = Vec::<Binding>::new();
        let mut used_defs = Set::<usize>::new();
        let mut visited_steps = 0usize;
        while let Some(start) = todo.pop_first() {
            if visited_steps.is_multiple_of(64) && cancelled() {
                return Err(diagnostics::stop_no_site("analysis cancelled"));
            }
            visited_steps += 1;
            let preds = &parents[&start];
            let mut dominators = intersection(preds, &nodes, &index)?;
            dominators.insert(start);
            let mut state: [Use; COUNT] = std::array::from_fn(|i| Use::Input(Slot(i as u8)));
            let mut stack = Slots::merge(preds.iter().map(|p| &memory[p]));
            if let Some(first) = preds.first() {
                state[17..].copy_from_slice(&outputs[first][17..]);
                if preds.len() > 1 {
                    for x in 0..16usize {
                        let slot = super::stack::XMM_BASE as usize + x;
                        let first_val = outputs[first][slot];
                        if preds.iter().any(|p| outputs[p][slot] != first_val) {
                            return Err(diagnostics::stop_at(
                                start,
                                "unsupported divergent XMM register merge",
                            ));
                        }
                    }
                }
            }
            let mut phis = vec![];
            let carried = |i: usize| written.get(&start).is_some_and(|s| s.contains(&(i as u8)));
            let remainder_unknown = preds.iter().any(|va| {
                traces[va]
                    .steps
                    .iter()
                    .any(|s| matches!(s.raw, Op::Quotient32(..)))
            });
            for (i, value) in state.iter_mut().enumerate().take(16) {
                if i == 2 && remainder_unknown {
                    continue;
                }
                let incoming: Map<_, _> = preds.iter().map(|p| (*p, outputs[p][i])).collect();
                let Some(&first) = incoming.values().next() else {
                    continue;
                };
                if !carried(i) && incoming.values().all(|v| *v == first) {
                    *value = first;
                    continue;
                }
                let ty = |v: &Use| match v {
                    Use::Input(_) => Type::Word32,
                    Use::Def(id) => bindings[*id].ty,
                };
                let chosen = ty(&first);
                let final_ty = if incoming.values().all(|v| ty(v) == chosen) {
                    chosen
                } else if incoming
                    .values()
                    .all(|v| matches!(ty(v), Type::Word32 | Type::Wide64))
                {
                    Type::Wide64
                } else {
                    return Err(diagnostics::stop_at(start, "incompatible join types"));
                };
                if written.contains_key(&start) && !matches!(final_ty, Type::Word32 | Type::Wide64)
                {
                    return Err(diagnostics::stop_at(
                        start,
                        "unsupported address recurrence",
                    ));
                }
                let output = Binding {
                    id: bindings.len(),
                    slot: Slot(i as u8),
                    ty: final_ty,
                };
                *value = Use::Def(output.id);
                bindings.push(output);
                for v in incoming.values() {
                    if let Use::Def(id) = *v {
                        used_defs.insert(id);
                    }
                }
                phis.push(Phi { output, incoming });
            }
            let mut flag = None;
            let mut flag_is_bt = false;
            let mut flag_is_fp = false;
            let mut flag_fp_expr: Option<Op<Use>> = None;
            let mut body: Vec<Assign> = vec![];
            let mut marker = None;
            let mut frame = vec![];
            let mut padding = vec![];
            let trace = &traces[&start];
            let sw = switches.get(&start);
            let end = sw.map(|(s, _)| s.source).unwrap_or(
                trace
                    .steps
                    .last()
                    .ok_or_else(|| diagnostics::stop_at(start, "missing terminator"))?
                    .source,
            );
            let mut exit = None;
            for step in &trace.steps {
                if sw.is_some_and(|(s, _)| s.dispatch_vas.contains(&step.source.va)) {
                    continue;
                }
                diagnostics::at_site(
                    (|| -> Result<()> {
                        match step.raw {
                            Op::Frame {
                                action,
                                after,
                                closed,
                                ..
                            } => {
                                ensure!(
                                    closed && (graph.blocks.len() == 1 || !calls.is_empty()),
                                    "frame evidence only at {:#x}",
                                    step.source.va
                                );
                                frame.push((step.source, action, after));
                            }
                            Op::Padding => padding.push(step.source),
                            Op::EntryMarker => {
                                ensure!(
                                    graph.functions.contains_key(&step.source.va),
                                    "unexpected entry"
                                );
                                marker = Some(step.source);
                            }
                            Op::BorrowBranch {
                                word,
                                taken,
                                other,
                                on_borrow: on_equal,
                            }
                            | Op::ResultBranch {
                                word,
                                taken,
                                other,
                                on_equal,
                            }
                            | Op::ResultBranch64 {
                                word,
                                taken,
                                other,
                                on_equal,
                            } => {
                                let output = Binding {
                                    id: bindings.len(),
                                    slot: ZF,
                                    ty: Type::Bool,
                                };
                                let condition = Use::Def(output.id);
                                bindings.push(output);
                                body.push(Assign {
                                    output,
                                    source: step.source,
                                    expr: if matches!(step.raw, Op::BorrowBranch { .. }) {
                                        let Some(Op::Sub32(x, y)) = body.last().map(|a| a.expr)
                                        else {
                                            bail!("missing subtraction")
                                        };
                                        Op::Borrow32(state[word.0 as usize], x, y)
                                    } else if matches!(step.raw, Op::ResultBranch64 { .. }) {
                                        Op::EqualImm64(state[word.0 as usize], 0)
                                    } else {
                                        Op::IsZero(state[word.0 as usize])
                                    },
                                });
                                let (yes, no) = if on_equal {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If { condition, yes, no });
                            }
                            Op::SignBranch64 {
                                word,
                                taken,
                                other,
                                on_negative,
                            } => {
                                let output = Binding {
                                    id: bindings.len(),
                                    slot: ZF,
                                    ty: Type::Bool,
                                };
                                let condition = Use::Def(output.id);
                                bindings.push(output);
                                body.push(Assign {
                                    output,
                                    source: step.source,
                                    expr: Op::SignLtZero64(state[word.0 as usize]),
                                });
                                let (yes, no) = if on_negative {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If { condition, yes, no });
                            }
                            Op::OverflowBranch {
                                taken,
                                other,
                                on_overflow,
                                ..
                            } => {
                                let Some(Op::Mul64(a, b)) = body.last().map(|a| a.expr) else {
                                    bail!("missing multiplication")
                                };
                                let output = Binding {
                                    id: bindings.len(),
                                    slot: ZF,
                                    ty: Type::Bool,
                                };
                                let condition = Use::Def(output.id);
                                bindings.push(output);
                                body.push(Assign {
                                    output,
                                    source: step.source,
                                    expr: Op::MulOverflow64(a, b),
                                });
                                let (yes, no) = if on_overflow {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If { condition, yes, no });
                            }
                            Op::CmpBranch { .. } => {
                                bail!("derived comparison branch requires ABI builder")
                            }
                            Op::CarryBranch {
                                taken,
                                other,
                                on_carry,
                                ..
                            } => {
                                ensure!(flag_is_bt, "carry branch requires bit test");
                                let (yes, no) = if on_carry {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If {
                                    condition: flag.context("unknown carry flag")?,
                                    yes,
                                    no,
                                });
                            }
                            Op::FloatCmpBranch {
                                pred,
                                taken,
                                other,
                                on_true,
                                ..
                            } => {
                                ensure!(flag_is_fp, "float branch requires ucomi comparison");
                                let condition = match (flag, flag_fp_expr) {
                                    (
                                        Some(Use::Def(fid)),
                                        Some(Op::FloatCmp32 {
                                            pred: p, lhs, rhs, ..
                                        }),
                                    ) if p != pred => {
                                        let in_place = if !used_defs.contains(&fid) {
                                            body.iter().position(|a| a.output.id == fid)
                                        } else {
                                            None
                                        };
                                        if let Some(idx) = in_place {
                                            let new_expr = Op::FloatCmp32 { pred, lhs, rhs };
                                            body[idx].expr = new_expr;
                                            flag_fp_expr = Some(new_expr);
                                            Use::Def(fid)
                                        } else {
                                            let output = Binding {
                                                id: bindings.len(),
                                                slot: ZF,
                                                ty: Type::Bool,
                                            };
                                            bindings.push(output);
                                            body.push(Assign {
                                                output,
                                                source: step.source,
                                                expr: Op::FloatCmp32 { pred, lhs, rhs },
                                            });
                                            Use::Def(output.id)
                                        }
                                    }
                                    (
                                        Some(Use::Def(fid)),
                                        Some(Op::FloatCmp64 {
                                            pred: p, lhs, rhs, ..
                                        }),
                                    ) if p != pred => {
                                        let in_place = if !used_defs.contains(&fid) {
                                            body.iter().position(|a| a.output.id == fid)
                                        } else {
                                            None
                                        };
                                        if let Some(idx) = in_place {
                                            let new_expr = Op::FloatCmp64 { pred, lhs, rhs };
                                            body[idx].expr = new_expr;
                                            flag_fp_expr = Some(new_expr);
                                            Use::Def(fid)
                                        } else {
                                            let output = Binding {
                                                id: bindings.len(),
                                                slot: ZF,
                                                ty: Type::Bool,
                                            };
                                            bindings.push(output);
                                            body.push(Assign {
                                                output,
                                                source: step.source,
                                                expr: Op::FloatCmp64 { pred, lhs, rhs },
                                            });
                                            Use::Def(output.id)
                                        }
                                    }
                                    _ => flag.context("unknown float flag")?,
                                };
                                if let Use::Def(id) = condition {
                                    used_defs.insert(id);
                                }
                                let (yes, no) = if on_true {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If { condition, yes, no });
                            }
                            Op::Branch {
                                taken,
                                other,
                                on_equal,
                                ..
                            } => {
                                ensure!(
                                    !flag_is_bt && !flag_is_fp,
                                    "integer branch cannot consume bit test or float flags"
                                );
                                let (yes, no) = if on_equal {
                                    (taken, other)
                                } else {
                                    (other, taken)
                                };
                                exit = Some(Exit::If {
                                    condition: flag.context("unknown zero flag")?,
                                    yes,
                                    no,
                                });
                            }
                            Op::DirectCall(target) => exit = Some(Exit::Next(target)),
                            Op::Return => {
                                let gpr_live = !matches!(state[0], Use::Input(_));
                                let xmm_live = !matches!(
                                    state[super::stack::XMM_BASE as usize],
                                    Use::Input(_)
                                );
                                let gpr_consumed =
                                    matches!(state[0], Use::Def(id) if used_defs.contains(&id));
                                exit = Some(if let Some(c) = by_target.get(&start) {
                                    Exit::Next(c.resume)
                                } else if xmm_live && (!gpr_live || gpr_consumed) {
                                    Exit::Return(Some(state[super::stack::XMM_BASE as usize]))
                                } else if gpr_live {
                                    Exit::Return(Some(state[0]))
                                } else {
                                    Exit::Return(None)
                                })
                            }
                            Op::Jump(va) => exit = Some(Exit::Next(va)),
                            Op::Opaque(_) => bail!("opaque path"),
                            raw => {
                                let slot = step.destination.context("missing output")?;
                                let raw = match raw {
                                    Op::StackInput { offset, width } => {
                                        let (base, _) = stack
                                            .load(offset, width)
                                            .context("no common stack definition")?;
                                        let source = super::stack::slot(base)
                                            .context("invalid stack offset")?;
                                        if super::stack::is_xmm(slot) {
                                            Op::FloatReloadStack {
                                                offset,
                                                base,
                                                source,
                                                double: width == super::Width::Qword,
                                            }
                                        } else {
                                            Op::Reload {
                                                offset,
                                                width,
                                                base,
                                                source,
                                            }
                                        }
                                    }
                                    other => other,
                                };
                                check_loop_write(&cycles, start, raw, slot)?;
                                ensure!(
                                    stack.accept(raw, Some(slot), bindings.len()),
                                    "ambiguous stack access"
                                );
                                let mut valid = true;
                                let expr = raw.map(|s| {
                                    if s == ZF
                                        && matches!(
                                            raw,
                                            Op::Select32(..)
                                                | Op::Select64(..)
                                                | Op::SetByte { .. }
                                                | Op::BorrowMask64(..)
                                        )
                                    {
                                        return flag.unwrap_or_else(|| {
                                            valid = false;
                                            Use::Input(s)
                                        });
                                    }
                                    state.get(s.0 as usize).copied().unwrap_or_else(|| {
                                        valid = false;
                                        Use::Input(s)
                                    })
                                });
                                ensure!(valid, "unknown register");
                                let expr = if let Op::ScaleRemainder(q, k) = expr {
                                    let Some(Op::Quotient32(x, _, y)) = body.last().map(|a| a.expr)
                                    else {
                                        bail!("missing division")
                                    };
                                    Op::ScaledRemainder32(q, x, y, k)
                                } else {
                                    expr
                                };
                                let output = Binding {
                                    id: bindings.len(),
                                    slot,
                                    ty: infer(expr)?,
                                };
                                let value = Use::Def(output.id);
                                if raw.flags_unknown() {
                                    flag = None;
                                    flag_is_bt = false;
                                    flag_is_fp = false;
                                    flag_fp_expr = None;
                                }
                                if slot == ZF {
                                    flag = Some(value);
                                    flag_is_bt = raw.is_bit_test();
                                    flag_is_fp = raw.is_float_cmp();
                                    flag_fp_expr = flag_is_fp.then_some(expr);
                                } else {
                                    *state
                                        .get_mut(slot.0 as usize)
                                        .context("invalid destination")? = value;
                                }
                                bindings.push(output);
                                expr.map(|v| {
                                    if let Use::Def(id) = v {
                                        used_defs.insert(id);
                                    }
                                });
                                body.push(Assign {
                                    output,
                                    source: step.source,
                                    expr,
                                });
                            }
                        }
                        Ok(())
                    })(),
                    step.source.va,
                )?;
            }
            let exit = if let Some((s, default_edge)) = sw {
                ensure!(s.selector_reg.0 < 16, "invalid switch selector register");
                let selector = state[s.selector_reg.0 as usize];
                if let Use::Def(id) = selector {
                    used_defs.insert(id);
                }
                if s.clobbers_flags {
                    flag = None;
                    flag_is_bt = false;
                    flag_is_fp = false;
                    flag_fp_expr = None;
                }
                let _ = (flag, flag_is_bt, flag_is_fp, flag_fp_expr);
                Exit::Switch {
                    selector,
                    default: s.default,
                    cases: s.cases.clone(),
                    table: s.table,
                    source: s.source,
                    clobbered_mask: s.clobbered_regs,
                    default_edge: *default_edge,
                }
            } else {
                exit.or_else(|| children[&start].first().copied().map(Exit::Next))
                    .ok_or_else(|| diagnostics::stop_at(end.va, "missing exit"))?
            };
            memory.insert(start, stack);
            outputs.insert(start, state);
            index.insert(start, nodes.len());
            nodes.push(Node {
                padding,
                frame,
                marker,
                start,
                dominators,
                phis,
                body,
                exit,
                end,
            });
            for next in &children[&start] {
                if !index.contains_key(next) && parents[next].iter().all(|p| index.contains_key(p))
                {
                    todo.insert(*next);
                }
            }
        }
        if nodes.len() != parents.len() {
            let missing = parents.keys().find(|va| !index.contains_key(*va)).copied();
            return Err(match missing {
                Some(va) => diagnostics::stop_at(va, "cycle or disconnected region"),
                None => diagnostics::stop_no_site("cycle or disconnected region"),
            });
        }
        for c in &cycles {
            for phi in &mut nodes[index[&c.header]].phis {
                for &latch in &c.latches {
                    phi.incoming
                        .insert(latch, outputs[&latch][phi.output.slot.0 as usize]);
                }
            }
        }
        let mut calls = calls.into_iter();
        let result = Self {
            nodes,
            call: calls.next(),
            extra_calls: calls.collect(),
        };
        result.validate()?;
        if !switches.is_empty() {
            let block_starts: Set<u64> = result.nodes.iter().map(|n| n.start).collect();
            for n in &result.nodes {
                if let Exit::Switch {
                    default,
                    cases,
                    table,
                    source,
                    ..
                } = &n.exit
                {
                    switch_lower::validate_switch_exit(
                        graph,
                        n.start,
                        *default,
                        cases,
                        *table,
                        *source,
                        &block_starts,
                        budget.max_jump_table_cases,
                    )?;
                }
            }
        }
        Ok(result)
    }

    // Check uses independently against the end of their predecessor, never
    // against a sibling branch or a future definition in the current block.
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.nodes.is_empty(), "empty program");
        ensure!(
            self.nodes.len() <= MAX_FLOW_BLOCKS
                && self.nodes.iter().map(|n| n.body.len()).sum::<usize>() <= MAX_FLOW_INSNS,
            "program exceeds region limits"
        );
        let mut parents: Map<_, Set<u64>> =
            self.nodes.iter().map(|n| (n.start, Set::new())).collect();
        ensure!(parents.len() == self.nodes.len(), "duplicate block");
        for n in &self.nodes {
            for to in n.exit.successors() {
                ensure!(
                    parents
                        .get_mut(&to)
                        .context("missing successor")?
                        .insert(n.start),
                    "duplicate predecessor"
                );
            }
        }
        let cycles = cycle::schedule_cancellable(
            &mut parents,
            self.nodes[0].start,
            MAX_FLOW_BLOCKS,
            &|| false,
        )?;
        let loop_fp = loop_calls::analyze_program(&self.nodes, &cycles, MAX_LOOP_CALL_ITERS)?;
        let mut used_defs = Set::<usize>::new();
        for n in &self.nodes {
            for p in &n.phis {
                for v in p.incoming.values() {
                    if let Use::Def(id) = *v {
                        used_defs.insert(id);
                    }
                }
            }
            for a in &n.body {
                a.expr.map(|v| {
                    if let Use::Def(id) = v {
                        used_defs.insert(id);
                    }
                });
            }
            if let Exit::If {
                condition: Use::Def(id),
                ..
            } = &n.exit
            {
                used_defs.insert(*id);
            } else if let Exit::Switch {
                selector: Use::Def(id),
                ..
            } = &n.exit
            {
                used_defs.insert(*id);
            }
        }
        let mut definitions = Map::<usize, (u64, Binding)>::new();
        let mut zf_exprs = Map::<usize, Op<Use>>::new();
        let mut outputs = Map::<u64, [Use; COUNT]>::new();
        let mut clobbered_out = Map::<u64, u16>::new();
        let mut xmm_clobbered_out = Map::<u64, u16>::new();
        let mut remainder_unknown_out = Map::<u64, bool>::new();
        let mut zf_out = Map::<u64, Option<Use>>::new();
        let mut index = Map::new();
        let mut memory = Map::new();
        let has_region_writes = self.nodes.iter().flat_map(|b| &b.body).any(|a| {
            matches!(
                a.expr,
                Op::WriteField32 { .. }
                    | Op::WriteField64 { .. }
                    | Op::FloatFieldStore { .. }
                    | Op::Store32 { .. }
                    | Op::ReadLe32 { .. }
                    | Op::TableByte { .. }
                    | Op::TableByte16 { .. }
                    | Op::TableWord { .. }
                    | Op::TableWord4 { .. }
                    | Op::CallResult { .. }
            )
        });
        for (i, n) in self.nodes.iter().enumerate() {
            let (
                dom,
                mut state,
                mut clobbered,
                mut xmm_clobbered,
                mut remainder_unknown,
                mut zf,
                mut stack,
            ) = diagnostics::at_site(
                (|| -> Result<_> {
                    let pred = &parents[&n.start];
                    ensure!(pred.is_empty() == (i == 0), "bad entry");
                    let mut dom = intersection(pred, &self.nodes, &index)?;
                    dom.insert(n.start);
                    ensure!(dom == n.dominators, "invalid dominators");
                    let check = |v: Use,
                                 at: &Set<u64>,
                                 defs: &Map<usize, (u64, Binding)>|
                     -> Result<(Slot, Type)> {
                        match v {
                            Use::Input(r) => {
                                if super::stack::is_xmm(r) {
                                    Ok((r, Type::Float64))
                                } else {
                                    ensure!(r.0 < 16, "invalid input");
                                    Ok((r, Type::Word32))
                                }
                            }
                            Use::Def(id) => {
                                let (owner, def) = defs.get(&id).context("undefined value")?;
                                ensure!(at.contains(owner), "non-dominating definition");
                                Ok((def.slot, def.ty))
                            }
                        }
                    };
                    let mut state: [Use; COUNT] =
                        std::array::from_fn(|i| Use::Input(Slot(i as u8)));
                    let mut clobbered = pred.iter().fold(0u16, |acc, p| {
                        acc | clobbered_out.get(p).copied().unwrap_or(0)
                    });
                    let mut xmm_clobbered = pred.iter().fold(0u16, |acc, p| {
                        acc | xmm_clobbered_out.get(p).copied().unwrap_or(0)
                    });
                    let loop_at_header = cycles.iter().find(|c| c.header == n.start);
                    if let Some(c) = loop_at_header {
                        clobbered |= loop_fp.backedge_gpr_clobbers(c);
                        xmm_clobbered |= loop_fp.backedge_xmm_clobbers(c);
                    }
                    if let Some(first) = pred.first() {
                        state = outputs[first];
                    }
                    let mut slots = Set::new();
                    let mut all_pred = pred.clone();
                    if let Some(c) = loop_at_header {
                        all_pred.extend(&c.latches);
                    }
                    for p in &n.phis {
                        ensure!(
                            p.output.slot.0 < 16
                                && slots.insert(p.output.slot.0)
                                && all_pred.len() >= 2
                                && p.incoming.keys().eq(all_pred.iter()),
                            "invalid phi predecessors"
                        );
                        ensure!(p.output.id == definitions.len(), "noncanonical merge id");
                        let slot = p.output.slot.0 as usize;
                        for (from, v) in &p.incoming {
                            if !pred.contains(from) {
                                continue;
                            }
                            ensure!(outputs[from][slot] == *v, "stale phi input");
                            let (in_slot, in_ty) =
                                check(*v, &self.nodes[index[from]].dominators, &definitions)?;
                            ensure!(
                                in_slot == p.output.slot
                                    && (in_ty == p.output.ty
                                        || (p.output.ty == Type::Wide64
                                            && matches!(in_ty, Type::Word32 | Type::Wide64))),
                                "invalid phi type or slot"
                            );
                        }
                        state[slot] = Use::Def(p.output.id);
                        ensure!(
                            definitions
                                .insert(p.output.id, (n.start, p.output))
                                .is_none(),
                            "duplicate definition"
                        );
                    }
                    let remainder_unknown = pred
                        .iter()
                        .any(|p| remainder_unknown_out.get(p).copied().unwrap_or(false));
                    ensure!(
                        !remainder_unknown || !slots.contains(&2),
                        "unmodeled remainder merge"
                    );
                    for parent in pred {
                        for (i, item) in outputs[parent].iter().take(16).enumerate() {
                            ensure!(
                                (remainder_unknown && i == 2)
                                    || (clobbered & (1u16 << i)) != 0
                                    || slots.contains(&(i as u8))
                                    || *item == state[i],
                                "missing merge"
                            );
                        }
                        for x in 0..16usize {
                            let slot = super::stack::XMM_BASE as usize + x;
                            ensure!(
                                (xmm_clobbered & (1u16 << x)) != 0
                                    || slots.contains(&(slot as u8))
                                    || outputs[parent][slot] == state[slot],
                                "missing merge"
                            );
                        }
                    }
                    let zf = if pred.len() == 1 {
                        zf_out.get(pred.first().unwrap()).copied().flatten()
                    } else {
                        None
                    };
                    let mut stack = Slots::merge(pred.iter().map(|p| &memory[p]));
                    if let Some(c) = loop_at_header
                        && loop_fp.backedge_stack_escaped(c)
                    {
                        stack.invalidate_all();
                    }
                    Ok((
                        dom,
                        state,
                        clobbered,
                        xmm_clobbered,
                        remainder_unknown,
                        zf,
                        stack,
                    ))
                })(),
                n.start,
            )?;
            let check = |v: Use,
                         at: &Set<u64>,
                         defs: &Map<usize, (u64, Binding)>|
             -> Result<(Slot, Type)> {
                match v {
                    Use::Input(r) => {
                        if super::stack::is_xmm(r) {
                            Ok((r, Type::Float64))
                        } else {
                            ensure!(r.0 < 16, "invalid input");
                            Ok((r, Type::Word32))
                        }
                    }
                    Use::Def(id) => {
                        let (owner, def) = defs.get(&id).context("undefined value")?;
                        ensure!(at.contains(owner), "non-dominating definition");
                        Ok((def.slot, def.ty))
                    }
                }
            };
            let mut quotient_in_block = false;
            let mut frame_idx = 0usize;
            for (pos, ins) in n.body.iter().enumerate() {
                diagnostics::at_site(
                    (|| -> Result<()> {
                        while frame_idx < n.frame.len() && n.frame[frame_idx].0.va < ins.source.va {
                            let (_, fop, after) = n.frame[frame_idx];
                            ensure!(
                                !cycles.iter().any(|c| c.members.contains(&n.start)),
                                "frame operation inside loop"
                            );
                            match fop {
                                super::FrameOp::Release => stack.invalidate_below(after),
                                super::FrameOp::Restore(r) => {
                                    if r < 16 {
                                        clobbered |= 1u16 << r;
                                    }
                                }
                                super::FrameOp::PopScratch(r) => {
                                    stack.invalidate_below(after);
                                    if r < 16 {
                                        clobbered |= 1u16 << r;
                                    }
                                }
                                _ => {}
                            }
                            frame_idx += 1;
                        }
                        ensure!(
                            ins.output.id == definitions.len(),
                            "noncanonical definition id"
                        );
                        ensure!(
                            ins.source.len > 0
                                && ins.source.len <= 15
                                && ins.source.va >= n.start
                                && ins.source.va <= n.end.va
                                && (pos == 0 || n.body[pos - 1].source.va < ins.source.va),
                            "invalid instruction order"
                        );
                        if let Op::IsZero(v) = ins.expr {
                            ensure!(
                                pos > 0
                                    && pos + 1 == n.body.len()
                                    && matches!(
                                        n.body[pos - 1].expr,
                                        Op::SubImmediate(..) | Op::AndImmediate(..)
                                    )
                                    && v == Use::Def(n.body[pos - 1].output.id)
                                    && matches!(n.exit,Exit::If{condition,..} if condition==Use::Def(ins.output.id)),
                                "invalid arithmetic guard"
                            );
                        }
                        if let Op::MulOverflow64(a, b) = ins.expr {
                            let prev = pos
                                .checked_sub(1)
                                .map(|i| &n.body[i])
                                .context("missing Mul64 before overflow branch")?;
                            ensure!(
                                prev.expr == Op::Mul64(a, b)
                                    && prev.source.va.checked_add(u64::from(prev.source.len))
                                        == Some(ins.source.va)
                                    && pos + 1 == n.body.len()
                                    && matches!(n.exit, Exit::If { condition, .. } if condition == Use::Def(ins.output.id)),
                                "invalid MulOverflow64 predicate"
                            );
                        }
                        if let Op::SetByteCmp64 { cmp, lhs, rhs, .. }
                        | Op::SelectCmp64 { cmp, lhs, rhs, .. } = ins.expr
                        {
                            let Use::Def(cid) = cmp else {
                                bail!("derived cmp consumer missing comparison def");
                            };
                            let pair = zf_exprs.get(&cid).copied().and_then(cmp64_operands);
                            ensure!(
                                zf == Some(cmp) && pair == Some((lhs, rhs)),
                                "derived cmp consumer operands do not match active comparison"
                            );
                        }
                        // These derived values may refer to the overwritten input of
                        // the producer, but only through its exact checked operands.
                        if let Op::Borrow32(d, x, y) | Op::ScaledRemainder32(d, x, y, _) = ins.expr
                        {
                            let prev = pos
                                .checked_sub(1)
                                .map(|i| &n.body[i])
                                .context("missing paired operation")?;
                            ensure!(
                                d == Use::Def(prev.output.id)
                                    && prev.source.va.checked_add(u64::from(prev.source.len))
                                        == Some(ins.source.va),
                                "nonadjacent paired operation"
                            );
                            match ins.expr {
                                Op::Borrow32(..) => ensure!(
                                    prev.expr == Op::Sub32(x, y)
                                        && pos + 1 == n.body.len()
                                        && matches!(n.exit,Exit::If{condition,..} if condition==Use::Def(ins.output.id)),
                                    "invalid borrow predicate"
                                ),
                                Op::ScaledRemainder32(_, _, _, k) => ensure!(
                                    ins.output.slot == Slot(2)
                                        && matches!(k, 2 | 3 | 5 | 9)
                                        && matches!(prev.expr,Op::Quotient32(a,_,b) if a==x && b==y),
                                    "invalid remainder projection"
                                ),
                                _ => unreachable!(),
                            }
                        }
                        let self_zero = matches!(
                            ins.expr,
                            Op::Xor32(a, b) | Op::Xor64(a, b) | Op::Sub32(a, b) | Op::Sub64(a, b)
                                if a == b
                        );
                        let mut operands = vec![];
                        ins.expr.map(|v| operands.push(v));
                        for (i, v) in operands.into_iter().enumerate() {
                            let (slot, ty) = check(v, &dom, &definitions)?;
                            if i > 0
                                && matches!(ins.expr, Op::Borrow32(..) | Op::ScaledRemainder32(..))
                            {
                                continue;
                            }
                            if matches!(ins.expr, Op::MulOverflow64(..)) {
                                continue;
                            }
                            if matches!(ins.expr, Op::SetByteCmp64 { .. }) && matches!(i, 1..=3) {
                                continue;
                            }
                            if matches!(ins.expr, Op::SelectCmp64 { .. }) && matches!(i, 0..=2) {
                                continue;
                            }
                            ensure!(
                                self_zero || !remainder_unknown || slot != Slot(2),
                                "unmodeled division or multiplication remainder"
                            );
                            ensure!(
                                self_zero || slot.0 >= 16 || (clobbered & (1u16 << slot.0)) == 0,
                                "use of call-clobbered register"
                            );
                            ensure!(
                                !super::stack::is_xmm(slot)
                                    || (xmm_clobbered
                                        & (1u16 << (slot.0 - super::stack::XMM_BASE)))
                                        == 0,
                                "use of call-clobbered xmm register"
                            );
                            if i == 0
                                && matches!(
                                    ins.expr,
                                    Op::Select32(..) | Op::Select64(..) | Op::BorrowMask64(..)
                                )
                                && slot == ZF
                            {
                                ensure!(
                                    ty == Type::Bool && zf == Some(v),
                                    "stale select condition"
                                );
                                if let Use::Def(cid) = v
                                    && let Some(&zexpr) = zf_exprs.get(&cid)
                                {
                                    ensure!(
                                        !zexpr.is_float_cmp() && !zexpr.is_bit_test(),
                                        "select or borrow cannot consume float or bit-test flags"
                                    );
                                }
                                continue;
                            }
                            if i == 1 && matches!(ins.expr, Op::SetByte { pred: None, .. }) {
                                ensure!(
                                    ty == Type::Bool && slot == ZF && zf == Some(v),
                                    "stale setcc condition"
                                );
                                if let Use::Def(cid) = v
                                    && let Some(&zexpr) = zf_exprs.get(&cid)
                                {
                                    ensure!(
                                        !zexpr.is_float_cmp(),
                                        "setcc cannot consume float cmp flags"
                                    );
                                }
                                continue;
                            }
                            if matches!(
                                ins.expr,
                                Op::SetByte { pred: Some(_), .. } | Op::SelectPred64 { .. }
                            ) {
                                bail!("trace-only derived predicate op in Program");
                            }
                            if matches!(ins.expr, Op::Upper32(..) | Op::CopyWide(..)) {
                                ensure!(ty == Type::Wide64, "missing wide product");
                            }
                            ensure!(
                                ty != Type::Bool && state.get(slot.0 as usize) == Some(&v),
                                "stale or non-word operand"
                            );
                        }
                        if matches!(ins.expr, Op::ScaledRemainder32(..))
                            || ins.output.slot == Slot(2)
                        {
                            remainder_unknown = false;
                        }
                        if matches!(ins.expr, Op::Quotient32(..)) {
                            quotient_in_block = true;
                            remainder_unknown = true;
                        } else if matches!(ins.expr, Op::Mul64(..) | Op::Div64(..)) {
                            remainder_unknown = true;
                        }
                        let raw = ins.expr.map(|v| match v {
                            Use::Input(r) => r,
                            Use::Def(id) => definitions[&id].1.slot,
                        });
                        if let Op::SelectBelow32(x, y, _, old) = ins.expr {
                            let prev = pos
                                .checked_sub(1)
                                .map(|i| &n.body[i])
                                .context("missing previous selection")?;
                            ensure!(
                                matches!(prev.expr,Op::Select32(Use::Def(c),_,_) if n.body[..pos-1].iter().any(|a|a.output.id==c && a.expr==Op::UnsignedLe32(x,y)))
                                    && prev.output.slot != ins.output.slot
                                    && state.get(ins.output.slot.0 as usize) == Some(&old),
                                "invalid second comparison consumer"
                            );
                        }
                        if let Op::InsertLow(dst, ..) = raw {
                            ensure!(dst == ins.output.slot, "invalid partial write");
                        }
                        if let Op::Quotient32(lo, hi, d) | Op::Div64(lo, hi, d) = raw {
                            ensure!(
                                lo == Slot(0) && hi == Slot(2) && !matches!(d.0, 0 | 2 | 4 | 16..),
                                "invalid division operands"
                            );
                        }
                        check_loop_write(&cycles, n.start, raw, ins.output.slot)?;
                        if loop_calls::is_pointer_memory_op(ins.expr)
                            && cycles.iter().any(|c| {
                                c.members.contains(&n.start)
                                    && loop_fp
                                        .by_header
                                        .get(&c.header)
                                        .is_some_and(|s| s.has_unverified_call)
                            })
                        {
                            bail!("pointer memory access inside loop with unverified ABI call");
                        }
                        if let Op::CallResult { arg_count, .. } = ins.expr {
                            ensure!(
                                ins.output.slot == Slot(0) && arg_count <= 4,
                                "invalid summarized call"
                            );
                        }
                        mem_validate::validate_abi_call(
                            ins.expr,
                            ins.output,
                            n.start,
                            &cycles,
                            &definitions,
                        )?;
                        mem_validate::validate_memory_op(ins.expr, &definitions)?;
                        if let Some((base, offset, bits)) = ins.expr.field() {
                            let max_offset = 65_536 - (bits / 8).max(4);
                            let valid_base = match base {
                                Use::Input(Slot(0..=3 | 6..=15)) => true,
                                Use::Def(id) => definitions.get(&id).is_some_and(|(_, b)| {
                                    b.slot != Slot(4)
                                        && b.slot.0 < 16
                                        && matches!(b.ty, Type::Wide64 | Type::Address64)
                                }),
                                _ => false,
                            };
                            ensure!(
                                valid_base && offset <= max_offset,
                                "field base changed or memory conflicts"
                            );
                        }
                        let _ = has_region_writes;
                        ensure!(
                            stack.accept(raw, Some(ins.output.slot), ins.output.id),
                            "invalid memory use"
                        );
                        ensure!(
                            infer(ins.expr)? == ins.output.ty
                                && (ins.output.slot == ZF) == (ins.output.ty == Type::Bool),
                            "incorrect type"
                        );
                        let value = Use::Def(ins.output.id);
                        if ins.expr.flags_unknown()
                            && !(matches!(ins.expr, Op::Select32(..))
                                && pos > 0
                                && matches!(n.body[pos - 1].expr, Op::IndexedEqualReg { .. }))
                        {
                            zf = None;
                        }
                        if let Op::CallResult { clobbered_mask, .. } = ins.expr {
                            clobbered = (clobbered | clobbered_mask) & !(1u16 << 0);
                        } else if let Op::AbiCall {
                            clobbered_mask,
                            xmm_clobbered_mask,
                            fp_return,
                            ..
                        } = ins.expr
                        {
                            clobbered = (clobbered | clobbered_mask)
                                & if fp_return.is_none() {
                                    !(1u16 << 0)
                                } else {
                                    u16::MAX
                                };
                            xmm_clobbered = (xmm_clobbered | xmm_clobbered_mask)
                                & if fp_return.is_some() {
                                    !(1u16 << 0)
                                } else {
                                    u16::MAX
                                };
                        } else if ins.output.slot.0 < 16 {
                            clobbered &= !(1u16 << ins.output.slot.0);
                        } else if super::stack::is_xmm(ins.output.slot) {
                            xmm_clobbered &=
                                !(1u16 << (ins.output.slot.0 - super::stack::XMM_BASE));
                        }
                        if ins.output.slot == ZF {
                            zf = Some(value);
                            zf_exprs.insert(ins.output.id, ins.expr);
                        } else {
                            *state
                                .get_mut(ins.output.slot.0 as usize)
                                .context("invalid slot")? = value;
                        }
                        ensure!(
                            definitions
                                .insert(ins.output.id, (n.start, ins.output))
                                .is_none(),
                            "duplicate definition"
                        );
                        Ok(())
                    })(),
                    ins.source.va,
                )?;
            }
            while frame_idx < n.frame.len() {
                let (_, fop, after) = n.frame[frame_idx];
                if cycles.iter().any(|c| c.members.contains(&n.start)) {
                    return Err(diagnostics::stop_at(
                        n.frame[frame_idx].0.va,
                        "frame operation inside loop",
                    ));
                }
                match fop {
                    super::FrameOp::Release => stack.invalidate_below(after),
                    super::FrameOp::Restore(r) => {
                        if r < 16 {
                            clobbered |= 1u16 << r;
                        }
                    }
                    super::FrameOp::PopScratch(r) => {
                        stack.invalidate_below(after);
                        if r < 16 {
                            clobbered |= 1u16 << r;
                        }
                    }
                    _ => {}
                }
                frame_idx += 1;
            }
            diagnostics::at_site(
                (|| -> Result<()> {
                    match &n.exit {
                        Exit::If { condition, .. } => ensure!(
                            Some(*condition) == zf
                                && check(*condition, &dom, &definitions)? == (ZF, Type::Bool),
                            "invalid condition"
                        ),
                        Exit::Switch {
                            selector,
                            default,
                            cases,
                            table,
                            source,
                            clobbered_mask,
                            ..
                        } => {
                            let (sel_slot, sel_ty) = check(*selector, &dom, &definitions)?;
                            ensure!(
                                sel_slot.0 < 16
                                    && sel_ty != Type::Bool
                                    && (clobbered & (1u16 << sel_slot.0)) == 0
                                    && state.get(sel_slot.0 as usize) == Some(selector),
                                "invalid switch selector"
                            );
                            ensure!(
                                cases.len() >= 2 && cases.len() <= MAX_JUMP_TABLE_CASES,
                                "switch case count out of bounds"
                            );
                            ensure!(
                                table.len > 0
                                    && source.len > 0
                                    && source.va >= n.start
                                    && source.va <= n.end.va,
                                "invalid switch span"
                            );
                            ensure!(parents.contains_key(default), "missing switch default");
                            let mut seen_keys = Set::new();
                            for (idx, &(k, target)) in cases.iter().enumerate() {
                                ensure!(
                                    k == idx as u32 && seen_keys.insert(k),
                                    "switch keys must be dense 0..cases.len()"
                                );
                                ensure!(parents.contains_key(&target), "missing switch target");
                            }
                            // Dispatch instructions write scratch GPRs (e.g. table base / offset)
                            // after reading the selector; propagate those clobbers to successors.
                            clobbered |= *clobbered_mask;
                        }
                        Exit::Return(Some(v)) => {
                            let v = *v;
                            let (ret_slot, _) = check(v, &dom, &definitions)?;
                            let gpr_live =
                                !matches!(state[0], Use::Input(_)) && (clobbered & 1) == 0;
                            let xmm_live =
                                !matches!(state[super::stack::XMM_BASE as usize], Use::Input(_))
                                    && (xmm_clobbered & 1) == 0;
                            let gpr_consumed =
                                matches!(state[0], Use::Def(id) if used_defs.contains(&id));
                            let ok_gpr = gpr_live && v == state[0] && ret_slot == Slot(0);
                            let ok_xmm = xmm_live
                                && (!gpr_live || gpr_consumed)
                                && v == state[super::stack::XMM_BASE as usize]
                                && ret_slot == Slot(super::stack::XMM_BASE);
                            ensure!(
                                matches!(v, Use::Def(_)) && (ok_gpr || ok_xmm),
                                "invalid exit observation"
                            );
                        }
                        Exit::Return(None) => {
                            let gpr_live =
                                !matches!(state[0], Use::Input(_)) && (clobbered & 1) == 0;
                            let xmm_live =
                                !matches!(state[super::stack::XMM_BASE as usize], Use::Input(_))
                                    && (xmm_clobbered & 1) == 0;
                            ensure!(!gpr_live && !xmm_live, "missing exit observation");
                        }
                        Exit::NoReturn => ensure!(
                            n.body.last().is_some_and(|a| matches!(
                                a.expr,
                                Op::AbiCall { noreturn: true, .. }
                            )),
                            "invalid noreturn exit"
                        ),
                        Exit::Trap => ensure!(
                            n.end.len >= 2 && n.body.last().is_none_or(|a| a.source.va < n.end.va),
                            "invalid trap exit"
                        ),
                        _ => (),
                    }
                    Ok(())
                })(),
                n.end.va,
            )?;
            memory.insert(n.start, stack);
            outputs.insert(n.start, state);
            clobbered_out.insert(n.start, clobbered);
            xmm_clobbered_out.insert(n.start, xmm_clobbered);
            remainder_unknown_out.insert(n.start, remainder_unknown || quotient_in_block);
            zf_out.insert(n.start, zf);
            index.insert(n.start, i);
        }
        self.validate_bounded_reads_and_division()?;
        self.validate_call()?;
        mem_validate::validate_loops(&self.nodes, &cycles, &index, &outputs, &definitions)?;
        Ok(())
    }
}

fn cmp64_operands(expr: Op<Use>) -> Option<(Use, Use)> {
    match expr {
        Op::Equal64(a, b)
        | Op::SignedLt64(a, b)
        | Op::SignedLe64(a, b)
        | Op::UnsignedLt64(a, b)
        | Op::UnsignedLe64(a, b)
        | Op::SubSignLtZero64(a, b) => Some((a, b)),
        _ => None,
    }
}

// A value written before a loop is invariant only if no path around the
// back edge can change its storage or the stack base.
fn check_loop_write(cycles: &[cycle::Cycle], start: u64, raw: Op<Slot>, slot: Slot) -> Result<()> {
    ensure!(
        !(slot == Slot(4)
            || matches!(
                raw,
                Op::Store32 { .. }
                    | Op::Store64 { .. }
                    | Op::StackRmw64 { .. }
                    | Op::FloatStoreStack { .. }
                    | Op::PushArg { .. }
                    | Op::Frame { .. }
            ))
            || !cycles.iter().any(|c| c.members.contains(&start)),
        "stack mutation inside loop"
    );
    ensure!(
        !(super::stack::is_xmm(slot) && cycles.iter().any(|c| c.members.contains(&start))),
        "unsupported XMM write in loop"
    );
    Ok(())
}
mod presentation;
#[cfg(test)]
mod tests;
