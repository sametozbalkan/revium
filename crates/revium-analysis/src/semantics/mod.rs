//! Translate a bounded, owned arithmetic example into inspectable value flow.
//! Local effects remain available when a closed SSA region cannot be proven.
pub mod api_sigs;
pub use api_sigs::{ImportedCallSignature, ImportedParamSig, ObservedCallArg};
mod arithmetic;
mod base_flow;
pub use base_flow::BaseFlow;
pub mod data_ref;
pub use data_ref::{DataBacking, DataRef};
pub mod llil;
pub use llil::{LlilBlock, LlilKind, LlilOp, LlilReport, OpaqueBarrier};
mod summaries;
pub(crate) use summaries::StagedSummaryCache;
pub use summaries::{
    ANALYSIS_VERSION, BoundedIndirectTargets, CallSummary, InterproceduralReport,
    MAX_BOUNDED_INDIRECT_TARGETS, MAX_MODREF_RANGES, MemAnchor, ModRefKind, ModRefRange,
    ModRefSummary, ProvenanceHop, RegClass, ReturnEvidenceKind, ReturnKind, SummarizedCall,
    SummaryBudget, SummaryContextKey, SummaryInput, SummaryMemory, SummaryMemoryEffect,
    SummaryReturn, SummaryStatus, SummaryStore, masks_to_reg_names, resolve_bounded_indirect_call,
};
mod types;
pub use types::{
    AnalystTypeDecision, ExcludedSite, FieldProposal, GlobalProposal, LayoutKindProposal,
    LayoutProposal, ParameterProposal, SignatureProposal, StrideEvidence, StringProposal,
    SummaryPropagationStats, TypeConflict, TypeReport, UseInterpretation,
};
mod frames;
pub mod known_bits;
mod llil_project;
mod memory;
pub use frames::{FrameAnalysis, FrameEvent, FrameOp};
mod overview;
pub use memory::{AddressParts, MemoryAccess, address_parts};
pub use overview::{CallSite, RegisterUse, RegisterWrite, call_sites};
mod display;
mod flow;
pub use flow::{
    AnalystOverlay, CValidCallee, CValidOutput, CValidSyntheticDecl, Call, CallEvidence,
    DEFAULT_FLOW_BLOCKS, DEFAULT_FLOW_INSNS, FieldHint, Flow, FlowBudget, FlowDiagnostics,
    FlowStrategy, InputHint, MAX_FLOW_BLOCKS, MAX_FLOW_INSNS, MAX_JUMP_TABLE_CASES,
    MAX_LOOP_CALL_ITERS, MAX_PARTIAL_ROWS, OptimizeMetrics, PartialBarrierKind, PartialPseudocode,
    PartialRow, PartialRowKind, PartialRowScope, Program, ReturnContractKind, ReturnEvidence,
    SourceRow, StopDiagnostic, UnresolvedSite,
};
mod int_bridge;
mod int_ops_r4186;
mod ir;
mod mem_ops;
mod sse;
mod stack;
pub mod stack_ssa;
pub use stack_ssa::{
    MAX_MEM_SSA_ITERS, MAX_MEMORY_BARRIERS, MAX_MEMORY_SSA_USES, MAX_MEMORY_SSA_VERSIONS,
    MAX_STACK_OBJECTS, MemoryBarrier, MemoryBarrierKind, MemoryPhiIncoming, MemorySsaUse,
    MemorySsaVersion, MemoryUseStatus, MemoryVersionKind, StackMemoryReport, StackObject,
    StackObjectStatus,
};
mod verify;
pub use verify::BatchVerifyContext;
mod wide;
mod wide_ops;
use crate::{
    Image,
    structure::{Line, Structure},
};
use anyhow::{Result, bail, ensure};
use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Register};
pub use ir::{
    CallProvenance, CallSymbol, FloatBinOp, FloatPred, FpType, MemRmwOp, Narrow, Op, Slot, Span,
    Step, Stop, Trace, Value,
};
use revium_core::{Backing, FileOffset, Resolution, Va};
use serde::{Deserialize, Serialize};
pub use stack::Width;
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub graph: Structure,
    pub traces: BTreeMap<u64, Trace>,
    pub flow: Flow,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<FlowDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_pseudocode: Option<PartialPseudocode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_refs: Vec<DataRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_memory: Option<StackMemoryReport>,
}

// Parent-side reusable verification context lives in `verify.rs`.

impl Report {
    pub fn covered(&self) -> usize {
        self.traces
            .values()
            .flat_map(|t| &t.steps)
            .filter(|s| s.raw.modeled(matches!(self.flow, Flow::Partial(_))))
            .count()
    }
}

impl Image<'_> {
    pub fn explain(&self, seed: Option<Va>) -> Result<Report> {
        self.explain_with_budget_cancellable(
            seed,
            false,
            crate::structure::ExpansionBudget::default(),
            FlowBudget::default(),
            &|| false,
        )
    }

    pub fn explain_local(&self, seed: Option<Va>) -> Result<Report> {
        self.explain_with_budget_cancellable(
            seed,
            true,
            crate::structure::ExpansionBudget::local_default(),
            FlowBudget::default(),
            &|| false,
        )
    }

    pub fn explain_with_budget_cancellable(
        &self,
        start: Option<Va>,
        local: bool,
        structure_budget: crate::structure::ExpansionBudget,
        flow_budget: FlowBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Report> {
        let mut no_ret = None;
        let mut no_sum = None;
        self.explain_with_shared_state(
            start,
            local,
            structure_budget,
            flow_budget,
            SummaryBudget::default(),
            None,
            &mut no_ret,
            &mut no_sum,
            cancelled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn explain_with_shared_state(
        &self,
        start: Option<Va>,
        local: bool,
        structure_budget: crate::structure::ExpansionBudget,
        flow_budget: FlowBudget,
        summary_budget: SummaryBudget,
        boundaries: Option<&crate::functions::BoundaryIndex>,
        ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
        sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Report> {
        let graph = if local {
            self.function_structure_with_shared_state(
                start,
                structure_budget,
                boundaries,
                ret_cache,
                cancelled,
            )?
        } else {
            self.structure_with_shared_state(
                start,
                structure_budget,
                boundaries,
                ret_cache,
                cancelled,
            )?
        };
        self.explain_graph_with_shared_state(
            graph,
            flow_budget,
            summary_budget,
            boundaries,
            ret_cache,
            sum_cache,
            cancelled,
        )
    }

    #[cfg(test)]
    fn explain_graph_with_budget_cancellable(
        &self,
        graph: Structure,
        flow_budget: FlowBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Report> {
        let mut no_ret = None;
        let mut no_sum = None;
        self.explain_graph_with_shared_state(
            graph,
            flow_budget,
            SummaryBudget::default(),
            None,
            &mut no_ret,
            &mut no_sum,
            cancelled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn explain_graph_with_shared_state(
        &self,
        graph: Structure,
        flow_budget: FlowBudget,
        summary_budget: SummaryBudget,
        boundaries: Option<&crate::functions::BoundaryIndex>,
        ret_cache: &mut Option<&mut crate::functions::SharedRetContext<'_>>,
        sum_cache: &mut Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Report> {
        let pe = self.header.is_none();
        let owned_boundaries;
        let sm_boundaries = match boundaries {
            Some(b) => b,
            None => {
                owned_boundaries = crate::functions::BoundaryIndex::from_image(self);
                &owned_boundaries
            }
        };
        static EMPTY_RET: BTreeMap<u64, crate::functions::CachedReturnability> = BTreeMap::new();
        let mut local_ret = crate::functions::SharedRetContext::new(&EMPTY_RET);
        let mut local_sum = crate::semantics::summaries::StagedSummaryCache::new(None);
        let mut ret_opt: Option<&mut crate::functions::SharedRetContext<'_>> = match ret_cache {
            Some(r) => Some(&mut **r),
            None => Some(&mut local_ret),
        };
        let mut sum_opt: Option<&mut crate::semantics::summaries::StagedSummaryCache<'_>> =
            match sum_cache {
                Some(s) => Some(&mut **s),
                None => Some(&mut local_sum),
            };
        let traces = self.lift_graph_cancellable_with_imports(
            &graph,
            Some(sm_boundaries.import_slots()),
            cancelled,
        )?;
        let (mut flow, diagnostics) = Flow::derive_with_shared_state(
            &graph,
            &traces,
            Some(self),
            flow_budget,
            summary_budget,
            Some(sm_boundaries),
            &mut ret_opt,
            &mut sum_opt,
            cancelled,
        );
        if cancelled() || matches!(&flow, Flow::Partial(r) if r.contains("analysis cancelled")) {
            bail!("analysis cancelled");
        }
        let data_refs = data_ref::collect_data_refs_iter(self, traces.values(), &flow);
        if let Flow::Ready(ref mut prog) = flow {
            prog.ro_strings = data_ref::ro_string_map(&data_refs);
        }
        let partial_pseudocode = PartialPseudocode::derive(&graph, &traces, &flow, &diagnostics);
        let stack_memory = stack_ssa::analyze_with_shared_state(
            &graph,
            self,
            sm_boundaries,
            &flow,
            pe,
            &mut ret_opt,
            &mut sum_opt,
            cancelled,
        )?;
        Ok(Report {
            graph,
            traces,
            flow,
            diagnostics: Some(diagnostics),
            partial_pseudocode,
            data_refs,
            stack_memory,
        })
    }

    #[cfg(test)]
    fn lift_graph(&self, graph: &Structure) -> Result<BTreeMap<u64, Trace>> {
        self.lift_graph_cancellable_with_imports(graph, None, &|| false)
    }

    #[cfg(test)]
    fn lift_graph_cancellable(
        &self,
        graph: &Structure,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<BTreeMap<u64, Trace>> {
        self.lift_graph_cancellable_with_imports(graph, None, cancelled)
    }

    fn lift_graph_cancellable_with_imports(
        &self,
        graph: &Structure,
        shared_import_slots: Option<&BTreeMap<u64, String>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<BTreeMap<u64, Trace>> {
        if cancelled() {
            bail!("analysis cancelled");
        }
        let mut traces = BTreeMap::new();
        // Conflicting starts invalidate both interpretations, even across blocks.
        let ambiguous = frames::ambiguous_sites(graph);
        let frame = frames::Plan::new(graph, self.header.is_none());
        let owned_import_slots;
        let import_slots = match shared_import_slots {
            Some(m) => m,
            None => {
                owned_import_slots = flow::abi_import_maps(self).1;
                &owned_import_slots
            }
        };
        let mut insn_polls = 0usize;
        for (block_idx, b) in graph.blocks.iter().enumerate() {
            if block_idx % 64 == 0 && cancelled() {
                bail!("analysis cancelled");
            }
            let mut trace = Trace::default();
            let mut last = [None; stack::COUNT];
            let mut words = [false; 16];
            let mut remainder_unknown = false;
            let mut slots = stack::Slots::default();
            let mut info_factory = iced_x86::InstructionInfoFactory::new();
            for (_, line) in graph.lines.range(b.start..=b.last) {
                if insn_polls.is_multiple_of(64) && cancelled() {
                    bail!("analysis cancelled");
                }
                insn_polls += 1;
                if trace.steps.last().is_some_and(|s| s.raw.ends_region()) {
                    trace.skipped += 1;
                    continue;
                }
                let source = Span {
                    va: line.va,
                    file: line.file,
                    len: line.bytes.len() as u8,
                };
                let mut ins =
                    Decoder::with_ip(64, &line.bytes, line.va, DecoderOptions::NONE).decode();
                ensure!(
                    !ins.is_invalid() && ins.len() == line.bytes.len(),
                    "source width mismatch"
                );
                let raw_rsp_disp = (ins.memory_base() == Register::RSP
                    && ins.memory_index() == Register::None
                    && ins.code() != Code::Lea_r32_m)
                    .then_some(ins.memory_displacement64() as i64);
                let allow_stack64 = self.header.is_some() || raw_rsp_disp.is_none_or(|d| d >= 0);
                let (destination, raw) = if ambiguous.contains(&line.va) {
                    (None, Op::Opaque(Stop::AmbiguousCode))
                } else if ins.code() == Code::Endbr64 && line.bytes == [0xf3, 0x0f, 0x1e, 0xfa] {
                    // Architecturally a 4-byte CET landing NOP. Preserve
                    // EntryMarker at known function entries and treat reachable
                    // jump-target landing pads as Padding.
                    if graph.functions.contains_key(&line.va) {
                        (None, Op::EntryMarker)
                    } else {
                        (None, Op::Padding)
                    }
                } else if let Some(op) = frame.effect(line.va) {
                    (None, op)
                } else if !frame.normalize(&mut ins) {
                    (None, Op::Opaque(Stop::UnknownStack))
                } else {
                    let llil_op = llil::lift_decoded(&ins, source, false, &mut info_factory);
                    self.lift_step_extended(
                        &ins,
                        &llil_op,
                        &mut trace,
                        &words,
                        last[16],
                        &slots,
                        graph.blocks.len() > 1 && b.start != graph.root,
                        false,
                        allow_stack64,
                        import_slots,
                    )
                };
                let self_zero_rem = matches!(
                    raw,
                    Op::Xor32(a, b) | Op::Sub32(a, b) | Op::Xor64(a, b) | Op::Sub64(a, b)
                        if a == b && a == Slot(2)
                );
                let mut reads_remainder = false;
                if !self_zero_rem {
                    raw.map(|s| reads_remainder |= s == Slot(2));
                }
                let (destination, raw) = if remainder_unknown && reads_remainder {
                    (None, Op::Opaque(Stop::UnknownRemainder))
                } else {
                    (destination, raw)
                };
                if matches!(raw, Op::Quotient32(..) | Op::Mul64(..) | Op::Div64(..)) {
                    remainder_unknown = true;
                    words[2] = false;
                } else if matches!(raw, Op::ScaleRemainder(..)) || destination == Some(Slot(2)) {
                    remainder_unknown = false;
                }
                let (destination, raw) = if slots.accept(raw, destination, trace.steps.len()) {
                    (destination, raw)
                } else {
                    (None, Op::Opaque(Stop::MemoryConflict))
                };
                let ssa = raw.map(|r| last[r.0 as usize].unwrap_or(Value::Input(r)));
                if raw.flags_unknown() {
                    last[16] = None;
                }
                let definition = destination.map(|slot| {
                    let i = trace.steps.len();
                    if slot.0 < 16 {
                        // Only actual 32-bit writes establish clear upper bits.
                        words[slot.0 as usize] =
                            ins.op0_register().is_gpr32() || matches!(raw, Op::Upper32(_));
                    }
                    last[slot.0 as usize] = Some(Value::Definition(i));
                    i
                });
                trace.steps.push(Step {
                    source,
                    destination,
                    raw,
                    ssa,
                    definition,
                });
            }
            ensure!(trace.valid(), "invalid block-local value flow");
            traces.insert(b.start, trace);
        }
        Ok(traces)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::semantics) fn lift_step_extended(
        &self,
        ins: &Instruction,
        llil_op: &llil::LlilOp,
        trace: &mut Trace,
        words: &[bool; 16],
        flag: Option<Value>,
        slots: &stack::Slots,
        external_stack: bool,
        allow_rbp_base: bool,
        allow_stack64: bool,
        import_slots: &BTreeMap<u64, String>,
    ) -> (Option<Slot>, Op<Slot>) {
        let previous_result = trace.steps.last().and_then(|s| {
            if matches!(s.raw, Op::SubImmediate(..) | Op::AndImmediate(..)) {
                s.destination
            } else {
                None
            }
        });
        let flag_raw = flag.and_then(|f| match f {
            Value::Definition(id) => trace.steps.get(id).map(|s| s.raw),
            Value::Input(_) => None,
        });
        let flag_is_special = matches!(
            flag_raw,
            Some(raw) if raw.is_bit_test() || raw.is_float_cmp()
        );
        // M7: Only allow `je`/`jne` in `self.lift` when `flag` is an unmutated
        // equality/zero predicate (never `<`, `<=`, `SignLtZero`, or non-`Eq`).
        let known_zero = matches!(
            flag_raw,
            Some(
                Op::Equal32(..)
                    | Op::EqualImmediate(..)
                    | Op::Equal64(..)
                    | Op::EqualImm64(..)
                    | Op::Test32(..)
                    | Op::Test64(..)
                    | Op::TestImm32(..)
                    | Op::TestImm64(..)
                    | Op::TestNarrow(..)
                    | Op::TestNarrowImm(..)
                    | Op::TestHighByteImm(..)
                    | Op::TestByte(..)
                    | Op::MaskedZero(..)
                    | Op::FieldEqualImm32 { .. }
                    | Op::FieldEqualImm64 { .. }
                    | Op::FieldEqualImmNarrow { .. }
                    | Op::FieldEqualImmSignedOff { .. }
                    | Op::FieldEqualReg {
                        cmp: ir::CmpPred::Eq,
                        ..
                    }
                    | Op::IndexedEqualImm { .. }
                    | Op::IndexedEqualReg {
                        cmp: ir::CmpPred::Eq,
                        ..
                    }
                    | Op::TestFieldImm { sign: false, .. }
                    | Op::TestFieldReg { sign: false, .. }
            )
        );
        self.table_read(ins, trace)
            .or_else(|| arithmetic::special(ins, trace, words, flag))
            .or_else(|| wide::lift(ins, trace, flag))
            .or_else(|| wide_ops::lift(ins, trace, flag))
            .or_else(|| {
                mem_ops::lift(
                    self,
                    ins,
                    trace,
                    slots,
                    external_stack,
                    allow_rbp_base,
                    allow_stack64,
                    import_slots,
                )
            })
            .or_else(|| int_bridge::lift(ins, trace, words, flag))
            .or_else(|| {
                if flag_is_special {
                    return None;
                }
                let res = self.lift(ins, known_zero, slots, external_stack, previous_result);
                if matches!(res.1, Op::Opaque(_)) {
                    return None;
                }
                if let Some((b, off, byte_len)) = mem_ops::static_write_target(&res.1)
                    && !mem_ops::check_static_writable_base(self, trace, b, off, byte_len)
                {
                    return None;
                }
                Some(res)
            })
            .or_else(|| {
                int_ops_r4186::lift(
                    self,
                    ins,
                    trace,
                    words,
                    flag,
                    slots,
                    external_stack,
                    allow_rbp_base,
                )
            })
            .or_else(|| {
                let ctx = llil_project::ProjectCtx {
                    image: self,
                    ins,
                    trace,
                    slots,
                    external_stack,
                    allow_rbp_base,
                    allow_stack64,
                };
                llil_project::project_step(llil_op, &ctx)
            })
            .or_else(|| {
                sse::lift(
                    self,
                    ins,
                    trace,
                    words,
                    flag,
                    slots,
                    external_stack,
                    allow_stack64,
                )
            })
            .unwrap_or_else(|| {
                let res = self.lift(ins, known_zero, slots, external_stack, previous_result);
                if let Some((b, off, byte_len)) = mem_ops::static_write_target(&res.1)
                    && !mem_ops::check_static_writable_base(self, trace, b, off, byte_len)
                {
                    return (None, Op::Opaque(Stop::MemoryConflict));
                }
                res
            })
    }

    fn lift(
        &self,
        ins: &Instruction,
        known_zero: bool,
        slots: &stack::Slots,
        external_stack: bool,
        previous_result: Option<Slot>,
    ) -> (Option<Slot>, Op<Slot>) {
        use Code::*;
        use Op::*;
        if ins.has_lock_prefix()
            || (ins.has_segment_prefix()
                && !(ins.segment_prefix() == Register::CS
                    && matches!(ins.code(), Nop_rm16 | Nop_rm32 | Nop_rm64)))
            || ins.has_rep_prefix()
            || ins.has_repne_prefix()
        {
            return (None, Opaque(Stop::Prefix));
        }
        let dst = ins.op0_register();
        let src = ins.op1_register();
        let reg = |r: Register| Slot(r.number() as u8);
        let low_lane = |r: Register| {
            r.is_gpr16()
                || r.is_gpr8()
                    && !matches!(r, Register::AH | Register::BH | Register::CH | Register::DH)
        };
        let width = |r: Register| {
            if r.is_gpr16() {
                ir::Narrow::Half
            } else {
                ir::Narrow::Byte
            }
        };
        let rip = ins.memory_base() == Register::RIP;
        if ins.memory_base() == Register::RSP && ins.memory_index() == Register::None {
            let offset = ins.memory_displacement64() as i32;
            if ins.code() == Mov_rm32_r32
                && src.is_gpr32()
                && let Some(out) = stack::slot(offset)
            {
                return (
                    Some(out),
                    Store32 {
                        offset,
                        source: reg(src),
                    },
                );
            }
            if dst.is_gpr32() {
                let width = match ins.code() {
                    Mov_r32_rm32 => Width::Word,
                    Movzx_r32_rm8 => Width::U8,
                    Movsx_r32_rm8 => Width::I8,
                    Movzx_r32_rm16 => Width::U16,
                    Movsx_r32_rm16 => Width::I16,
                    _ => return (None, Opaque(Stop::Unsupported)),
                };
                if let Some((base, _)) = slots.load(offset, width)
                    && let Some(source) = stack::slot(base)
                {
                    return (
                        Some(reg(dst)),
                        Reload {
                            offset,
                            base,
                            source,
                            width,
                        },
                    );
                }
                if external_stack {
                    return (Some(reg(dst)), StackInput { offset, width });
                }
                return (None, Opaque(Stop::UnknownStack));
            }
        }
        if ins.memory_base() == Register::RSP
            && ins.memory_index() == Register::None
            && ins.encoding() == iced_x86::EncodingKind::Legacy
            && matches!(
                ins.code(),
                Mov_r64_rm64
                    | Mov_rm64_r64
                    | Mov_r32_rm32
                    | Mov_rm32_r32
                    | Movsd_xmm_xmmm64
                    | Movsd_xmmm64_xmm
                    | Movss_xmm_xmmm32
                    | Movss_xmmm32_xmm
            )
        {
            return (None, Opaque(Stop::UnknownStack));
        }
        let op = match ins.code() {
            Nop_rm32 | Nop_rm16 | Nop_rm64 => return (None, Padding),
            Je_rel8_64 | Jne_rel8_64 | Je_rel32_64 | Jne_rel32_64 => {
                if let Some(word) = previous_result {
                    return (
                        None,
                        ResultBranch {
                            word,
                            on_equal: matches!(ins.code(), Je_rel8_64 | Je_rel32_64),
                            taken: ins.near_branch_target(),
                            other: ins.next_ip(),
                        },
                    );
                }
                if !known_zero {
                    return (None, Opaque(Stop::UnknownFlags));
                }
                return (
                    None,
                    Branch {
                        zero: ir::ZF,
                        on_equal: matches!(ins.code(), Je_rel8_64 | Je_rel32_64),
                        taken: ins.near_branch_target(),
                        other: ins.next_ip(),
                    },
                );
            }
            Call_rel32_64 => return (None, DirectCall(ins.near_branch_target())),
            Retnq => return (None, Return),
            Jmp_rel8_64 | Jmp_rel32_64 => return (None, Jump(ins.near_branch_target())),
            Lea_r64_m if rip && dst.is_gpr64() => Address64(ins.ip_rel_memory_address()),
            // LEA is low-word modular addition here. Reuse AddImmediate
            // conservatively, forgetting flags instead of inventing a new ZF.
            Lea_r32_m
                if dst.is_gpr32()
                    && ins.memory_base() == Register::None
                    && ins.memory_index().is_gpr64()
                    && ins.memory_displacement64() == 0 =>
            {
                Multiply(reg(ins.memory_index()), ins.memory_index_scale())
            }
            Lea_r32_m
                if dst.is_gpr32()
                    && ins.memory_base().is_gpr64()
                    && ins.memory_index() == Register::None =>
            {
                AddImmediate(reg(ins.memory_base()), ins.memory_displacement64() as u32)
            }
            // Replace only the selected byte lane of the low word. A byte
            // operation cannot justify a word-wide zero-flag observation.
            Or_rm8_imm8 | Xor_rm8_imm8 | And_rm8_imm8 | Or_AL_imm8 | Xor_AL_imm8 | And_AL_imm8
                if dst.is_gpr8() =>
            {
                let shift = if matches!(
                    dst,
                    Register::AH | Register::BH | Register::CH | Register::DH
                ) {
                    8
                } else {
                    0
                };
                let slot = reg(dst.full_register());
                let mask = u32::from(ins.immediate8()) << shift;
                let effect = match ins.code() {
                    Or_rm8_imm8 | Or_AL_imm8 => ByteLogic32(slot, !mask, mask),
                    Xor_rm8_imm8 | Xor_AL_imm8 => ByteLogic32(slot, u32::MAX, mask),
                    _ => ByteLogic32(slot, mask | !(0xff << shift), 0),
                };
                return (Some(slot), effect);
            }
            Test_rm8_imm8
                if dst.is_gpr8()
                    && !matches!(
                        dst,
                        Register::AH | Register::BH | Register::CH | Register::DH
                    ) =>
            {
                return (
                    Some(ir::ZF),
                    MaskedZero(reg(dst.full_register()), ins.immediate8()),
                );
            }
            Test_rm8_imm8
                if matches!(
                    dst,
                    Register::AH | Register::BH | Register::CH | Register::DH
                ) =>
            {
                return (
                    Some(ir::ZF),
                    TestHighByteImm(reg(dst.full_register()), ins.immediate8()),
                );
            }
            Lea_r32_m
                if dst.is_gpr32()
                    && ins.memory_base().is_gpr64()
                    && ins.memory_index().is_gpr64() =>
            {
                ScaledAdd(
                    reg(ins.memory_base()),
                    reg(ins.memory_index()),
                    ins.memory_index_scale(),
                    ins.memory_displacement64() as u32,
                )
            }
            Cmp_rm32_imm8 if dst.is_gpr32() => {
                return (
                    Some(ir::ZF),
                    EqualImmediate(reg(dst), ins.immediate8to32() as u32),
                );
            }
            Cmp_rm32_imm32 | Cmp_EAX_imm32 if dst.is_gpr32() => {
                return (Some(ir::ZF), EqualImmediate(reg(dst), ins.immediate32()));
            }
            Xor_rm32_imm8 if dst.is_gpr32() => XorImmediate(reg(dst), ins.immediate8to32() as u32),
            Xor_rm32_imm32 | Xor_EAX_imm32 if dst.is_gpr32() => {
                XorImmediate(reg(dst), ins.immediate32())
            }
            Or_rm32_imm8 if dst.is_gpr32() => OrImmediate(reg(dst), ins.immediate8to32() as u32),
            Or_rm32_imm32 | Or_EAX_imm32 if dst.is_gpr32() => {
                OrImmediate(reg(dst), ins.immediate32())
            }
            Not_rm32 if dst.is_gpr32() => Not32(reg(dst)),
            Neg_rm32 if dst.is_gpr32() => Neg32(reg(dst)),
            Mov_rm8_r8 | Mov_r8_rm8 | Mov_rm16_r16 | Mov_r16_rm16
                if (dst.is_gpr8() && src.is_gpr8()) || (dst.is_gpr16() && src.is_gpr16()) =>
            {
                let to = reg(dst.full_register());
                let dst_shift = if matches!(
                    dst,
                    Register::AH | Register::BH | Register::CH | Register::DH
                ) {
                    8
                } else {
                    0
                };
                let src_shift = if matches!(
                    src,
                    Register::AH | Register::BH | Register::CH | Register::DH
                ) {
                    8
                } else {
                    0
                };
                let bits = if dst.is_gpr16() { 16 } else { 8 };
                return (
                    Some(to),
                    InsertLane64 {
                        dst: to,
                        src: reg(src.full_register()),
                        dst_shift,
                        src_shift,
                        bits,
                    },
                );
            }
            Movzx_r32_rm8 | Movzx_r32_rm16 if dst.is_gpr32() && low_lane(src) => {
                ZeroExtend(reg(src.full_register()), width(src))
            }
            Movsx_r32_rm8 | Movsx_r32_rm16 if dst.is_gpr32() && low_lane(src) => {
                SignExtend(reg(src.full_register()), width(src))
            }
            Rol_rm32_1 | Ror_rm32_1 | Rol_rm32_imm8 | Ror_rm32_imm8 if dst.is_gpr32() => {
                let n = if matches!(ins.code(), Rol_rm32_1 | Ror_rm32_1) {
                    1
                } else {
                    ins.immediate8()
                };
                RotateImmediate(
                    reg(dst),
                    if matches!(ins.code(), Ror_rm32_1 | Ror_rm32_imm8) {
                        n.wrapping_neg()
                    } else {
                        n
                    } & 31,
                )
            }
            Mov_rm32_r32
                if src.is_gpr32()
                    && ins.memory_base().is_gpr64()
                    && !matches!(ins.memory_base(), Register::RSP | Register::RBP)
                    && ins.memory_index() == Register::None
                    && ins.memory_displacement64() <= 4092 =>
            {
                return (
                    Some(stack::FIELD_WRITE),
                    WriteField32 {
                        base: reg(ins.memory_base()),
                        offset: ins.memory_displacement64() as u32,
                        source: reg(src),
                    },
                );
            }
            Mov_r32_rm32 | Movzx_r32_rm8 | Movzx_r32_rm16 | Movsx_r32_rm8 | Movsx_r32_rm16
                if dst.is_gpr32()
                    && ins.memory_base().is_gpr64()
                    && !matches!(ins.memory_base(), Register::RSP | Register::RBP)
                    && ins.memory_index() == Register::None
                    && ins.memory_displacement64() <= 4092 =>
            {
                let base = reg(ins.memory_base());
                let offset = ins.memory_displacement64() as u32;
                match ins.code() {
                    Mov_r32_rm32 => Field32 { base, offset },
                    Movsx_r32_rm8 | Movsx_r32_rm16 => SignedField {
                        base,
                        offset,
                        width: if ins.code() == Movsx_r32_rm8 {
                            ir::Narrow::Byte
                        } else {
                            ir::Narrow::Half
                        },
                    },
                    _ => NarrowField {
                        base,
                        offset,
                        width: if ins.code() == Movzx_r32_rm8 {
                            ir::Narrow::Byte
                        } else {
                            ir::Narrow::Half
                        },
                    },
                }
            }
            Mov_r32_imm32 if dst.is_gpr32() => Constant32(ins.immediate32()),
            Sub_rm32_imm8 if dst.is_gpr32() => SubImmediate(reg(dst), ins.immediate8to32() as u32),
            Sub_rm32_imm32 | Sub_EAX_imm32 if dst.is_gpr32() => {
                SubImmediate(reg(dst), ins.immediate32())
            }
            Dec_rm32 if dst.is_gpr32() => SubImmediate(reg(dst), 1),
            Imul_r32_rm32_imm8 if dst.is_gpr32() && src.is_gpr32() => {
                Multiply(reg(src), ins.immediate8to32() as u32)
            }
            Imul_r32_rm32_imm32 if dst.is_gpr32() && src.is_gpr32() => {
                Multiply(reg(src), ins.immediate32())
            }
            Rol_rm32_CL if dst.is_gpr32() => RotateLeft32(reg(dst), Slot(1)),
            Ror_rm32_CL if dst.is_gpr32() => RotateRight32(reg(dst), Slot(1)),
            And_rm32_imm32 | And_EAX_imm32 if dst.is_gpr32() => {
                AndImmediate(reg(dst), ins.immediate32())
            }
            And_rm32_imm8 if dst.is_gpr32() => AndImmediate(reg(dst), ins.immediate8to32() as u32),
            Shl_rm32_imm8 if dst.is_gpr32() => ShiftLeft(reg(dst), ins.immediate8() & 31),
            Shr_rm32_imm8 if dst.is_gpr32() => ShiftRight(reg(dst), ins.immediate8() & 31),
            Shl_rm32_1 if dst.is_gpr32() => ShiftLeft(reg(dst), 1),
            Shr_rm32_1 if dst.is_gpr32() => ShiftRight(reg(dst), 1),
            Inc_rm32 if dst.is_gpr32() => AddImmediate(reg(dst), 1),
            Add_rm32_imm8 if dst.is_gpr32() => AddImmediate(reg(dst), ins.immediate8to32() as u32),
            Add_rm32_imm32 | Add_EAX_imm32 if dst.is_gpr32() => {
                AddImmediate(reg(dst), ins.immediate32())
            }
            Mov_r32_rm32 if dst.is_gpr32() && rip => {
                let va = ins.ip_rel_memory_address();
                let (backing, Some(span)) = data_ref::classify_va(self, va, 4) else {
                    return (None, Opaque(Stop::MissingBytes));
                };
                if backing != DataBacking::RoFile {
                    return (None, Opaque(Stop::Unsupported));
                }
                let Some(raw) = self.bytes.get_slice(span.file, 4) else {
                    return (None, Opaque(Stop::MissingBytes));
                };
                let Ok(bytes) = raw.try_into() else {
                    return (None, Opaque(Stop::MissingBytes));
                };
                ReadLe32 { span, bytes }
            }
            _ if !(dst.is_gpr32() && src.is_gpr32()) => return (None, Opaque(Stop::Unsupported)),
            And_r32_rm32 | And_rm32_r32 => And32(reg(dst), reg(src)),
            Or_r32_rm32 | Or_rm32_r32 => Or32(reg(dst), reg(src)),
            Imul_r32_rm32 => Multiply32(reg(dst), reg(src)),
            Test_rm32_r32 => return (Some(ir::ZF), Test32(reg(dst), reg(src))),
            Cmp_rm32_r32 | Cmp_r32_rm32 => return (Some(ir::ZF), Equal32(reg(dst), reg(src))),
            Mov_rm32_r32 | Mov_r32_rm32 => Copy32(reg(src)),
            Add_rm32_r32 | Add_r32_rm32 => Add32(reg(dst), reg(src)),
            Sub_rm32_r32 | Sub_r32_rm32 => Sub32(reg(dst), reg(src)),
            Xor_rm32_r32 | Xor_r32_rm32 => Xor32(reg(dst), reg(src)),
            _ => return (None, Opaque(Stop::Unsupported)),
        };
        (Some(reg(dst)), op)
    }

    pub(super) fn is_rodata_word(&self, va: u64) -> bool {
        self.is_rodata_sized(va, 4)
    }

    pub(super) fn is_rodata_qword(&self, va: u64) -> bool {
        self.is_rodata_sized(va, 8)
    }

    fn is_rodata_sized(&self, va: u64, len: u64) -> bool {
        let Some(end) = va.checked_add(len) else {
            return false;
        };
        let mut touched = self.segments.iter().filter(|s| {
            let start = s.mapping.va_start().0;
            start < end && start.saturating_add(s.mapping.memory_size()) > va
        });
        let Some(seg) = touched.next() else {
            return false;
        };
        if !seg.read_only || seg.executable || touched.next().is_some() {
            return false;
        }
        let Resolution::Unique(Backing::File(file)) = self.backing(Va(va)) else {
            return false;
        };
        for i in 1..len {
            let Some(cur) = va.checked_add(i) else {
                return false;
            };
            if self.backing(Va(cur)) != Resolution::Unique(Backing::File(FileOffset(file.0 + i))) {
                return false;
            }
        }
        let Some(end_file) = file.0.checked_add(len) else {
            return false;
        };
        let mapping = &seg.mapping;
        if end_file > mapping.file_start().0 + mapping.file_size()
            || self.segments.iter().map(|s| &s.mapping).any(|other| {
                let start = other.file_start().0;
                !std::ptr::eq(other, mapping)
                    && other.file_size() != 0
                    && start < end_file
                    && start + other.file_size() > file.0
            })
        {
            return false;
        }
        self.bytes.get_slice(file.0, len as usize).is_some()
    }

    fn word_at(&self, va: u64) -> Option<(Span, [u8; 4])> {
        let Resolution::Unique(Backing::File(file)) = self.backing(Va(va)) else {
            return None;
        };
        for i in 1..4 {
            if self.backing(Va(va.checked_add(i)?))
                != Resolution::Unique(Backing::File(FileOffset(file.0 + i)))
            {
                return None;
            }
        }
        let raw = self.bytes.get_slice(file.0, 4)?;
        let bytes: [u8; 4] = raw.try_into().ok()?;
        Some((
            Span {
                va,
                file: file.0,
                len: 4,
            },
            bytes,
        ))
    }
}

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../tests/support/mod.rs"]
mod support;
#[cfg(test)]
mod tests;
