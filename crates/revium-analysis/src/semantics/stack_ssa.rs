//! Fixed-offset stack object & per-object Memory SSA analyzer (R4.18.15).
//!
//! Operates in pure safe Rust over normalized entry-relative stack intervals
//! `[start, end)` (`start < 0`, `end <= 0`) on both `Flow::Ready` and
//! `Flow::Partial` reports. Strictly fail-closed:
//! - Never forwards a stale pre-call value across an escaping `lea` + call.
//! - Escalates adjacent/higher fields `[off, 0)` when `lea [rsp/rbp+off]` escapes.
//! - Marks partial overlaps, unknown indexed accesses, `mov reg, rsp`, and
//!   unbalanced frames explicitly without silently claiming certainty.
//! - Preserves disjoint non-escaped fixed objects strictly below the lowest
//!   escaped offset with explicit provenance `"disjoint_below_escaped_object"`.

use crate::Image;
use crate::functions::BoundaryIndex;
use crate::semantics::flow::Flow;
use crate::semantics::{CallSummary, SummaryStatus, frames, stack};
use crate::structure::{Kind, Structure};
use iced_x86::{
    Code, Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_STACK_OBJECTS: usize = 256;
pub const MAX_MEMORY_SSA_VERSIONS: usize = 2048;
pub const MAX_MEMORY_SSA_USES: usize = 2048;
pub const MAX_MEMORY_BARRIERS: usize = 512;
pub const MAX_MEM_SSA_ITERS: usize = 64;

const MIN_STACK_OFFSET: i64 = -65_472;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackMemoryReport {
    pub root: u64,
    pub abi: String,
    pub frame_balanced: bool,
    pub escaped_all: bool,
    pub escaped_min_offset: Option<i32>,
    pub objects: Vec<StackObject>,
    pub versions: Vec<MemorySsaVersion>,
    pub uses: Vec<MemorySsaUse>,
    pub barriers: Vec<MemoryBarrier>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackObjectStatus {
    LocalPromoted,
    LocalTracked,
    Escaped,
    Overlapping,
    BarrierInvalidated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackObject {
    pub id: String,
    pub start: i32,
    pub end: i32,
    pub width_bits: u16,
    pub status: StackObjectStatus,
    pub provenance: String,
    pub def_sites: Vec<u64>,
    pub read_sites: Vec<u64>,
    pub escape_sites: Vec<u64>,
    pub barrier_ids: Vec<u32>,
    pub survives_barriers: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryVersionKind {
    LiveIn,
    Store,
    Rmw,
    ZeroFill,
    Phi,
    Clobber,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPhiIncoming {
    pub pred_block: u64,
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySsaVersion {
    pub id: u32,
    pub object_id: String,
    pub block_va: u64,
    pub site: Option<u64>,
    pub kind: MemoryVersionKind,
    pub width_bits: u16,
    pub prev_version: Option<u32>,
    pub incoming: Vec<MemoryPhiIncoming>,
    pub has_clobber_incoming: bool,
    pub barrier_id: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryUseStatus {
    Resolved,
    PartialOverlap,
    Clobbered,
    LiveInUninitialized,
    UnknownIndex,
    UnknownSp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySsaUse {
    pub site: u64,
    pub block_va: u64,
    pub object_id: String,
    pub offset: i32,
    pub width_bits: u16,
    pub reaching_version: u32,
    pub status: MemoryUseStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBarrierKind {
    EscapeLea,
    EscapeSpCopy,
    UnknownIndex,
    UnknownCall,
    IndirectStore,
    PartialOverlap,
    UnknownSp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBarrier {
    pub id: u32,
    pub site: u64,
    pub block_va: u64,
    pub kind: MemoryBarrierKind,
    pub detail: String,
    pub invalidated_objects: Vec<String>,
    pub surviving_objects: Vec<String>,
}

mod frame;
mod solver;
mod transfer;

pub(crate) use frame::compute_pure_call_inputs;
use frame::*;
pub(crate) use solver::analyze_with_pure_inputs;
use solver::{FlowState, PtrOrigin};
use transfer::{TransferCtx, version_is_clobbered};

/// Analyze fixed-offset stack objects and emit a deterministic, verifiable
/// [`StackMemoryReport`] for `graph`.
///
/// Returns `None` when the root function has zero stack objects and zero stack
/// barriers.
pub fn analyze(
    graph: &Structure,
    image: Option<&Image<'_>>,
    boundaries: Option<&BoundaryIndex>,
    flow: &Flow,
    pure_call_targets: &BTreeSet<u64>,
    pe: bool,
) -> Option<StackMemoryReport> {
    let conservative_inputs: BTreeMap<u64, u16> =
        pure_call_targets.iter().map(|&va| (va, u16::MAX)).collect();
    analyze_with_pure_inputs(graph, image, boundaries, flow, &conservative_inputs, pe)
}

/// Extract verified pure register-only call targets from a [`SummaryStore`].
#[allow(dead_code)]
pub fn pure_call_targets(
    summaries: &std::collections::BTreeMap<u64, CallSummary>,
) -> BTreeSet<u64> {
    summaries
        .iter()
        .filter(|(_, s)| {
            s.status == SummaryStatus::Verified
                && s.analysis_version == crate::semantics::ANALYSIS_VERSION
                && !s.has_memory_write_barrier()
        })
        .map(|(&va, _)| va)
        .collect()
}
