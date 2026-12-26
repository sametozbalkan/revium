use super::types::{CallSummary, SummaryMemoryEffect, SummaryStatus, abi_argument_position};
use crate::semantics::{
    Slot, Span, display,
    llil::{self, LlilKind, LlilOperand, LlilReport, RegLane},
};
use crate::structure::{Kind, Structure};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct CalleeFlowState {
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
    /// Must-defined bit for architectural carry flag (`CF`).
    cf_defined: bool,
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
            cf_defined: false,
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
        self.cf_defined &= other.cf_defined;
    }
}

fn binop_defines_cf(op: llil::LlilBinOp, rhs: LlilOperand, width_bits: u8) -> bool {
    match op {
        llil::LlilBinOp::Add
        | llil::LlilBinOp::Sub
        | llil::LlilBinOp::And
        | llil::LlilBinOp::Or
        | llil::LlilBinOp::Xor
        | llil::LlilBinOp::Imul => true,
        llil::LlilBinOp::Shl | llil::LlilBinOp::Shr | llil::LlilBinOp::Sar => {
            if let LlilOperand::Imm(imm) = rhs {
                let mask = if width_bits == 64 { 63 } else { 31 };
                let count = imm & mask;
                count != 0 && count <= u64::from(width_bits)
            } else {
                false
            }
        }
        llil::LlilBinOp::Rol | llil::LlilBinOp::Ror => {
            if let LlilOperand::Imm(imm) = rhs {
                let mask = if width_bits == 64 { 63 } else { 31 };
                (imm & mask) != 0
            } else {
                false
            }
        }
    }
}

pub(super) struct CalleeFlowOutput {
    pub first_reads: [Option<(u8, Span)>; 16],
    pub ptr_reads: [bool; 16],
    pub ptr_writes: [bool; 16],
    pub mem_effects: BTreeMap<(u64, String, u8, i64), SummaryMemoryEffect>,
    pub unknown_mem_sites: BTreeSet<u64>,
    pub unknown_mem_reason: Option<String>,
    pub clobbers_flags: bool,
    pub return_sites: BTreeSet<u64>,
    pub return_writers: BTreeSet<u64>,
    pub return_wide: bool,
    pub return_kind: Option<String>,
    pub return_may_be_entry: bool,
    pub has_indirect_jump: bool,
    pub all_returns_balanced: bool,
    pub final_clobbered_unsaved: u16,
    pub has_unmodeled_xmm_effect: bool,
    pub has_conservative_barrier: bool,
}

pub(super) fn analyze_callee_flow(
    callee_va: u64,
    pe: bool,
    graph: &Structure,
    llil_report: &LlilReport,
    sub_summaries: &BTreeMap<u64, CallSummary>,
) -> Option<CalleeFlowOutput> {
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
    let mut has_unmodeled_xmm_effect = false;
    let mut has_conservative_barrier = false;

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
            return None;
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
                        st.cf_defined = binop_defines_cf(*bop, *rhs, dst.width_bits);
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
                    op: uop,
                    dst,
                    src,
                    sets_flags,
                } => {
                    record_read(*src, span, st.written_any, &mut first_reads);
                    if *sets_flags {
                        clobbers_flags = true;
                        if matches!(uop, llil::LlilUnaryOp::Neg) {
                            st.cf_defined = true;
                        }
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
                    st.cf_defined = true;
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
                        if r.slot == 4 {
                            has_conservative_barrier = true;
                            unknown_mem_sites.insert(span.va);
                            unknown_mem_reason
                                .get_or_insert_with(|| "Store of rsp leaks stack pointer".into());
                        }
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
                LlilKind::FloatStore { addr, .. } | LlilKind::VectorStore { addr, .. } => {
                    if let Some(b) = addr.base {
                        record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                    }
                    if let Some((idx, _)) = addr.index {
                        record_read(RegLane::gpr64(idx), span, st.written_any, &mut first_reads);
                    }
                    st.invalidate_save_stack();
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "Scalar/vector float store requires XMM summary modeling".into()
                    });
                    has_unmodeled_xmm_effect = true;
                }
                LlilKind::FloatLoad { addr, .. } => {
                    if let Some(b) = addr.base {
                        record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                    }
                    if let Some((idx, _)) = addr.index {
                        record_read(RegLane::gpr64(idx), span, st.written_any, &mut first_reads);
                    }
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "Scalar float load requires XMM summary modeling".into()
                    });
                    has_unmodeled_xmm_effect = true;
                }
                LlilKind::FloatMove { .. } | LlilKind::FloatZero { .. } => {
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "XMM register operation requires XMM summary modeling".into()
                    });
                    has_unmodeled_xmm_effect = true;
                }
                LlilKind::FloatBinOp { rhs, .. } => {
                    if let llil::FloatOperand::Mem(addr) = rhs {
                        if let Some(b) = addr.base {
                            record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                        }
                        if let Some((idx, _)) = addr.index {
                            record_read(
                                RegLane::gpr64(idx),
                                span,
                                st.written_any,
                                &mut first_reads,
                            );
                        }
                    }
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "Scalar float arithmetic requires XMM summary modeling".into()
                    });
                    has_unmodeled_xmm_effect = true;
                }
                LlilKind::FloatCompare { rhs, .. } => {
                    if let llil::FloatOperand::Mem(addr) = rhs {
                        if let Some(b) = addr.base {
                            record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                        }
                        if let Some((idx, _)) = addr.index {
                            record_read(
                                RegLane::gpr64(idx),
                                span,
                                st.written_any,
                                &mut first_reads,
                            );
                        }
                    }
                    clobbers_flags = true;
                    st.cf_defined = true;
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "Scalar float compare requires XMM summary modeling".into()
                    });
                    has_unmodeled_xmm_effect = true;
                }
                LlilKind::IntToFloat { src, .. } => {
                    if let LlilOperand::Reg(r) = src {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "Integer-to-float conversion requires XMM summary modeling".into()
                    });
                    has_unmodeled_xmm_effect = true;
                }
                LlilKind::FloatToIntTrunc { dst, src, .. } => {
                    if let llil::FloatOperand::Mem(addr) = src {
                        if let Some(b) = addr.base {
                            record_read(RegLane::gpr64(b), span, st.written_any, &mut first_reads);
                        }
                        if let Some((idx, _)) = addr.index {
                            record_read(
                                RegLane::gpr64(idx),
                                span,
                                st.written_any,
                                &mut first_reads,
                            );
                        }
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "Float-to-integer conversion requires XMM summary modeling".into()
                    });
                    has_unmodeled_xmm_effect = true;
                }
                LlilKind::BinOpFromMem {
                    op: bop,
                    dst,
                    addr,
                    width_bits,
                    sets_flags,
                } => {
                    record_read(*dst, span, st.written_any, &mut first_reads);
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
                    if *sets_flags {
                        clobbers_flags = true;
                        st.cf_defined = matches!(
                            bop,
                            llil::LlilBinOp::Add
                                | llil::LlilBinOp::Sub
                                | llil::LlilBinOp::And
                                | llil::LlilBinOp::Or
                                | llil::LlilBinOp::Xor
                                | llil::LlilBinOp::Imul
                        );
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::CarryBinOp { dst, rhs, .. } => {
                    if !st.cf_defined {
                        has_conservative_barrier = true;
                        unknown_mem_sites.insert(span.va);
                        unknown_mem_reason.get_or_insert_with(|| {
                            "Carry-flag consumer depends on undefined or live-in CF".into()
                        });
                    }
                    record_read(*dst, span, st.written_any, &mut first_reads);
                    if let LlilOperand::Reg(r) = rhs {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    clobbers_flags = true;
                    st.cf_defined = true;
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::SignExtSplit {
                    src_width_bits,
                    writes_rdx,
                } => {
                    let read_w = (*src_width_bits).max(8);
                    record_read(
                        RegLane {
                            slot: 0,
                            width_bits: read_w,
                            high_byte: false,
                        },
                        span,
                        st.written_any,
                        &mut first_reads,
                    );
                    if *writes_rdx {
                        st.mark_write(2, read_w, span.va, "computed");
                    } else {
                        let dst_w = (*src_width_bits).saturating_mul(2).min(64);
                        st.mark_write(0, dst_w, span.va, "computed");
                    }
                }
                LlilKind::WideningMul {
                    src, width_bits, ..
                } => {
                    record_read(
                        RegLane {
                            slot: 0,
                            width_bits: *width_bits,
                            high_byte: false,
                        },
                        span,
                        st.written_any,
                        &mut first_reads,
                    );
                    if let LlilOperand::Reg(r) = src {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    clobbers_flags = true;
                    st.cf_defined = true;
                    if *width_bits == 8 {
                        st.mark_write(0, 16, span.va, "computed");
                    } else {
                        st.mark_write(0, *width_bits, span.va, "computed");
                        st.mark_write(2, *width_bits, span.va, "computed");
                    }
                }
                LlilKind::DivRem {
                    divisor,
                    width_bits,
                    ..
                } => {
                    let read_ax_w = if *width_bits == 8 { 16 } else { *width_bits };
                    record_read(
                        RegLane {
                            slot: 0,
                            width_bits: read_ax_w,
                            high_byte: false,
                        },
                        span,
                        st.written_any,
                        &mut first_reads,
                    );
                    if *width_bits != 8 {
                        record_read(
                            RegLane {
                                slot: 2,
                                width_bits: *width_bits,
                                high_byte: false,
                            },
                            span,
                            st.written_any,
                            &mut first_reads,
                        );
                    }
                    if let LlilOperand::Reg(r) = divisor {
                        record_read(*r, span, st.written_any, &mut first_reads);
                    }
                    clobbers_flags = true;
                    st.cf_defined = false;
                    if *width_bits == 8 {
                        st.mark_write(0, 16, span.va, "computed");
                    } else {
                        st.mark_write(0, *width_bits, span.va, "computed");
                        st.mark_write(2, *width_bits, span.va, "computed");
                    }
                    unknown_mem_sites.insert(span.va);
                    unknown_mem_reason.get_or_insert_with(|| {
                        "Integer division trap/overflow requires conservative summary".into()
                    });
                    has_conservative_barrier = true;
                }
                LlilKind::MemTest {
                    addr,
                    rhs,
                    width_bits,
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
                    clobbers_flags = true;
                    st.cf_defined = true;
                }
                LlilKind::MemBinOp {
                    op: bop,
                    addr,
                    rhs,
                    width_bits,
                    sets_flags,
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
                        st.cf_defined = binop_defines_cf(*bop, *rhs, *width_bits);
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
                    st.cf_defined = true;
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
                    st.cf_defined = true;
                }
                LlilKind::Push { src, width_bits } => {
                    st.rsp_delta = st
                        .rsp_delta
                        .and_then(|d| d.checked_sub((*width_bits / 8) as i64));
                    if let LlilOperand::Reg(r) = src {
                        if r.slot == 4 {
                            has_conservative_barrier = true;
                            unknown_mem_sites.insert(span.va);
                            unknown_mem_reason
                                .get_or_insert_with(|| "Push of rsp leaks stack pointer".into());
                            record_read(*r, span, st.written_any, &mut first_reads);
                        } else if r.width_bits == 64
                            && r.slot < 16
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
                        st.cf_defined = false;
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
                        st.cf_defined = false;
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
                        st.cf_defined = false;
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

    Some(CalleeFlowOutput {
        first_reads,
        ptr_reads,
        ptr_writes,
        mem_effects,
        unknown_mem_sites,
        unknown_mem_reason,
        clobbers_flags,
        return_sites,
        return_writers,
        return_wide,
        return_kind,
        return_may_be_entry,
        has_indirect_jump,
        all_returns_balanced,
        final_clobbered_unsaved,
        has_unmodeled_xmm_effect,
        has_conservative_barrier,
    })
}
