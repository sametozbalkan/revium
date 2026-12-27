use super::callee_state::{CalleeFlowState, FlowAcc, SavedFrameSlot, binop_defines_cf};
use super::modref::{ModRefKind, ModRefSummary};
use super::types::{CallSummary, RegClass, ReturnEvidenceKind, ReturnKind};
use crate::semantics::{
    Span,
    llil::{self, FloatOperand, LlilKind, LlilOperand, LlilReport, RegLane},
};
use crate::structure::{Kind, Structure};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) struct CalleeFlowOutput {
    pub first_reads: [Option<(u8, Span)>; 16],
    pub first_xmm_reads: [Option<(u8, Span)>; 16],
    pub ptr_reads: [bool; 16],
    pub ptr_writes: [bool; 16],
    pub modref: ModRefSummary,
    pub clobbers_flags: bool,
    pub return_sites: BTreeSet<u64>,
    pub return_writers: BTreeSet<u64>,
    pub return_kind_str: Option<String>,
    pub return_xmm0_writers: BTreeSet<u64>,
    pub return_kind: ReturnKind,
    pub return_evidence: ReturnEvidenceKind,
    pub scratch_return_reg: Option<String>,
    pub has_indirect_jump: bool,
    pub all_returns_balanced: bool,
    pub final_clobbered_unsaved: u16,
    pub final_xmm_clobbered_unsaved: u16,
    pub has_conservative_barrier: bool,
    pub barrier_sites: BTreeSet<u64>,
    pub barrier_reason: Option<String>,
}

pub(super) fn analyze_callee_flow(
    callee_va: u64,
    pe: bool,
    graph: &Structure,
    llil_report: &LlilReport,
    sub_summaries: &BTreeMap<u64, CallSummary>,
    tail_targets: &BTreeSet<u64>,
) -> Option<CalleeFlowOutput> {
    let block_map: BTreeMap<u64, &llil::LlilBlock> =
        llil_report.blocks.iter().map(|b| (b.start, b)).collect();
    let block_last: BTreeMap<u64, u64> = graph.blocks.iter().map(|b| (b.start, b.last)).collect();
    let mut in_states = BTreeMap::from([(callee_va, CalleeFlowState::entry())]);
    let mut work = VecDeque::from([callee_va]);
    let mut queued = BTreeSet::from([callee_va]);
    let mut visits = 0usize;
    let visit_limit = (graph.blocks.len().max(1)) * 16;
    let mut acc = FlowAcc::new();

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
        let mut block_returned = false;

        for op in &lb.ops {
            let span = op.source;
            match &op.kind {
                LlilKind::Nop | LlilKind::EntryMarker => {}
                LlilKind::Const { dst, .. } => {
                    st.mark_write(dst.slot, dst.width_bits, span.va, "constant");
                }
                LlilKind::Move { dst, src } => {
                    acc.record_gpr_read(*src, span, st.written_any);
                    if src.slot == 4 && dst.slot != 4 {
                        st.rsp_escaped = true;
                    }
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
                    acc.record_gpr_read(*src, span, st.written_any);
                    if src.slot == 4 && dst.slot != 4 {
                        st.rsp_escaped = true;
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::BinOp {
                    op: bop,
                    dst,
                    lhs,
                    rhs,
                    sets_flags,
                } => {
                    let is_self_zero = dst.width_bits >= 32
                        && matches!(bop, llil::LlilBinOp::Xor | llil::LlilBinOp::Sub)
                        && matches!(
                            (lhs, rhs),
                            (LlilOperand::Reg(a), LlilOperand::Reg(b))
                                if a.slot == b.slot
                                    && a.width_bits == b.width_bits
                                    && a.high_byte == b.high_byte
                        );
                    if !is_self_zero {
                        if let LlilOperand::Reg(r) = lhs {
                            acc.record_gpr_read(*r, span, st.written_any);
                            if r.slot == 4 && dst.slot != 4 {
                                st.rsp_escaped = true;
                            }
                        }
                        if let LlilOperand::Reg(r) = rhs {
                            acc.record_gpr_read(*r, span, st.written_any);
                            if r.slot == 4 && dst.slot != 4 {
                                st.rsp_escaped = true;
                            }
                        }
                    }
                    if *sets_flags {
                        acc.clobbers_flags = true;
                        st.cf_defined = binop_defines_cf(*bop, *rhs, dst.width_bits);
                    }
                    let old_rsp = st.rsp_delta;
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
                        if is_self_zero { "constant" } else { "computed" },
                    );
                    if dst.slot == 4 {
                        st.rsp_delta = next_rsp;
                        match (old_rsp, next_rsp) {
                            (_, None) => st.invalidate_all_saves(),
                            (Some(old_d), Some(new_d)) if new_d > old_d => {
                                st.invalidate_below(new_d);
                            }
                            _ => {}
                        }
                    }
                }
                LlilKind::UnaryOp {
                    op: uop,
                    dst,
                    src,
                    sets_flags,
                } => {
                    acc.record_gpr_read(*src, span, st.written_any);
                    if *sets_flags {
                        acc.clobbers_flags = true;
                        if matches!(uop, llil::LlilUnaryOp::Neg) {
                            st.cf_defined = true;
                        }
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::Compare { lhs, rhs, .. } => {
                    if let LlilOperand::Reg(r) = lhs {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    if let LlilOperand::Reg(r) = rhs {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    acc.clobbers_flags = true;
                    st.cf_defined = true;
                }
                LlilKind::CondMove { dst, src, .. } => {
                    acc.record_gpr_read(*dst, span, st.written_any);
                    acc.record_gpr_read(*src, span, st.written_any);
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::EffectiveAddr { dst, addr } => {
                    if let Some(b) = addr.base {
                        acc.record_gpr_read(RegLane::gpr64(b), span, st.written_any);
                        if b == 4 && dst.slot != 4 {
                            st.rsp_escaped = true;
                        }
                    }
                    if let Some((idx, _)) = addr.index {
                        acc.record_gpr_read(RegLane::gpr64(idx), span, st.written_any);
                        if idx == 4 && dst.slot != 4 {
                            st.rsp_escaped = true;
                        }
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::Load {
                    dst,
                    addr,
                    width_bits,
                    ..
                } => {
                    let byte_len = i64::from((*width_bits).div_ceil(8));
                    let restored = dst.width_bits == 64
                        && dst.slot < 16
                        && st
                            .local_entry_offset(addr, pe, byte_len)
                            .is_some_and(|off| {
                                matches!(
                                    st.saved_slots.get(&off),
                                    Some(SavedFrameSlot {
                                        reg_class: RegClass::Gpr,
                                        slot,
                                        byte_len: bl
                                    }) if *slot == dst.slot && *bl == byte_len
                                )
                            });
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::Ref,
                        span,
                        pe,
                        &mut st,
                        restored,
                    );
                    if restored {
                        st.needs_restore_gprs &= !(1u16 << dst.slot);
                        st.origins[dst.slot as usize] = Some(dst.slot);
                        if dst.slot == 0 {
                            st.rax_writers.clear();
                            st.rax_wide = false;
                            st.rax_kind = None;
                            st.rax_may_be_entry = true;
                            st.rax_used_as_store_val_or_addr = false;
                        }
                    } else {
                        st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                    }
                }
                LlilKind::Store {
                    addr,
                    src,
                    width_bits,
                } => {
                    let byte_len = i64::from((*width_bits).div_ceil(8));
                    let mut is_save = false;
                    if let LlilOperand::Reg(r) = src {
                        if r.slot == 4 {
                            st.rsp_escaped = true;
                            acc.has_conservative_barrier = true;
                            acc.barrier_sites.insert(span.va);
                            acc.barrier_reason
                                .get_or_insert_with(|| "Store of rsp leaks stack pointer".into());
                            acc.modref
                                .mark_unknown_mod(span.va, "Store of rsp leaks stack pointer");
                        } else if r.width_bits == 64
                            && r.slot < 16
                            && (st.clobbered_unsaved & (1u16 << r.slot)) == 0
                            && st.origins[r.slot as usize] == Some(r.slot)
                            && let Some(entry_off) = st.local_entry_offset(addr, pe, byte_len)
                            && !st.is_saved_gpr(r.slot)
                        {
                            st.invalidate_overlapping_saves(
                                entry_off,
                                entry_off.saturating_add(byte_len),
                            );
                            st.saved_slots.insert(
                                entry_off,
                                SavedFrameSlot {
                                    reg_class: RegClass::Gpr,
                                    slot: r.slot,
                                    byte_len,
                                },
                            );
                            st.needs_restore_gprs |= 1u16 << r.slot;
                            is_save = true;
                        }
                        if !is_save {
                            acc.record_gpr_read(*r, span, st.written_any);
                            if r.slot == 0 && st.local_entry_offset(addr, pe, byte_len).is_none() {
                                st.rax_used_as_store_val_or_addr = true;
                            }
                        }
                    }
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::Mod,
                        span,
                        pe,
                        &mut st,
                        is_save,
                    );
                }
                LlilKind::FloatLoad {
                    dst_xmm,
                    addr,
                    width_bits,
                } => {
                    let byte_len = i64::from((*width_bits).div_ceil(8));
                    let restored = *dst_xmm < 16
                        && st
                            .local_entry_offset(addr, pe, byte_len)
                            .is_some_and(|off| {
                                matches!(
                                    st.saved_slots.get(&off),
                                    Some(SavedFrameSlot {
                                        reg_class: RegClass::Xmm,
                                        slot,
                                        byte_len: bl
                                    }) if *slot == *dst_xmm && *bl == byte_len
                                )
                            });
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::Ref,
                        span,
                        pe,
                        &mut st,
                        restored,
                    );
                    if restored {
                        st.needs_restore_xmms &= !(1u16 << dst_xmm);
                        st.xmm_is_entry |= 1u16 << dst_xmm;
                        if *dst_xmm == 0 {
                            st.xmm0_writers.clear();
                            st.xmm0_may_be_entry = true;
                            st.xmm0_used_as_store_val = false;
                        }
                    } else {
                        st.mark_xmm_write(*dst_xmm, *width_bits, span.va);
                    }
                }
                LlilKind::FloatStore {
                    addr,
                    src_xmm,
                    width_bits,
                } => {
                    let byte_len = i64::from((*width_bits).div_ceil(8));
                    let mut is_save = false;
                    if *src_xmm < 16
                        && (st.xmm_clobbered_unsaved & (1u16 << src_xmm)) == 0
                        && (st.xmm_is_entry & (1u16 << src_xmm)) != 0
                        && !st.is_saved_xmm(*src_xmm)
                        && let Some(entry_off) = st.local_entry_offset(addr, pe, byte_len)
                    {
                        st.invalidate_overlapping_saves(
                            entry_off,
                            entry_off.saturating_add(byte_len),
                        );
                        st.saved_slots.insert(
                            entry_off,
                            SavedFrameSlot {
                                reg_class: RegClass::Xmm,
                                slot: *src_xmm,
                                byte_len,
                            },
                        );
                        st.needs_restore_xmms |= 1u16 << src_xmm;
                        is_save = true;
                    }
                    if !is_save {
                        acc.record_xmm_read(*src_xmm, *width_bits, span, st.xmm_written_any);
                        if *src_xmm == 0 && st.local_entry_offset(addr, pe, byte_len).is_none() {
                            st.xmm0_used_as_store_val = true;
                        }
                    }
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::Mod,
                        span,
                        pe,
                        &mut st,
                        is_save,
                    );
                }
                LlilKind::VectorStore {
                    addr,
                    src_xmm,
                    width_bits,
                    ..
                } => {
                    let byte_len = i64::from((*width_bits).div_ceil(8));
                    let mut is_save = false;
                    if *src_xmm < 16
                        && (st.xmm_clobbered_unsaved & (1u16 << src_xmm)) == 0
                        && (st.xmm_is_entry & (1u16 << src_xmm)) != 0
                        && !st.is_saved_xmm(*src_xmm)
                        && let Some(entry_off) = st.local_entry_offset(addr, pe, byte_len)
                    {
                        st.invalidate_overlapping_saves(
                            entry_off,
                            entry_off.saturating_add(byte_len),
                        );
                        st.saved_slots.insert(
                            entry_off,
                            SavedFrameSlot {
                                reg_class: RegClass::Xmm,
                                slot: *src_xmm,
                                byte_len,
                            },
                        );
                        st.needs_restore_xmms |= 1u16 << src_xmm;
                        is_save = true;
                    }
                    if !is_save {
                        if let Some(b) = addr.base {
                            acc.record_gpr_read(RegLane::gpr64(b), span, st.written_any);
                        }
                        if let Some((idx, _)) = addr.index {
                            acc.record_gpr_read(RegLane::gpr64(idx), span, st.written_any);
                        }
                        acc.record_xmm_read(*src_xmm, *width_bits, span, st.xmm_written_any);
                        st.invalidate_all_saves();
                        acc.has_conservative_barrier = true;
                        acc.barrier_sites.insert(span.va);
                        acc.barrier_reason.get_or_insert_with(|| {
                            "Vector store requires conservative barrier".into()
                        });
                        acc.modref.mark_unknown_mod(
                            span.va,
                            "Vector store requires conservative barrier",
                        );
                    }
                }
                LlilKind::FloatMove {
                    dst_xmm,
                    src_xmm,
                    width_bits,
                } => {
                    acc.record_xmm_read(*src_xmm, *width_bits, span, st.xmm_written_any);
                    st.mark_xmm_write(*dst_xmm, *width_bits, span.va);
                }
                LlilKind::FloatZero { dst_xmm } => {
                    st.mark_xmm_write(*dst_xmm, 64, span.va);
                }
                LlilKind::FloatBinOp {
                    dst_xmm,
                    rhs,
                    width_bits,
                    ..
                } => {
                    acc.record_xmm_read(*dst_xmm, *width_bits, span, st.xmm_written_any);
                    match rhs {
                        FloatOperand::Xmm(r) => {
                            acc.record_xmm_read(*r, *width_bits, span, st.xmm_written_any);
                        }
                        FloatOperand::Mem(addr) => {
                            acc.record_addr_effect(
                                addr,
                                *width_bits,
                                ModRefKind::Ref,
                                span,
                                pe,
                                &mut st,
                                false,
                            );
                        }
                    }
                    st.mark_xmm_write(*dst_xmm, *width_bits, span.va);
                }
                LlilKind::FloatCompare {
                    lhs_xmm,
                    rhs,
                    width_bits,
                    ..
                } => {
                    acc.record_xmm_read(*lhs_xmm, *width_bits, span, st.xmm_written_any);
                    match rhs {
                        FloatOperand::Xmm(r) => {
                            acc.record_xmm_read(*r, *width_bits, span, st.xmm_written_any);
                        }
                        FloatOperand::Mem(addr) => {
                            acc.record_addr_effect(
                                addr,
                                *width_bits,
                                ModRefKind::Ref,
                                span,
                                pe,
                                &mut st,
                                false,
                            );
                        }
                    }
                    acc.clobbers_flags = true;
                    st.cf_defined = true;
                }
                LlilKind::IntToFloat {
                    dst_xmm,
                    src,
                    dst_width_bits,
                    ..
                } => {
                    if let LlilOperand::Reg(r) = src {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    st.mark_xmm_write(*dst_xmm, *dst_width_bits, span.va);
                }
                LlilKind::FloatToIntTrunc {
                    dst,
                    src,
                    src_width_bits,
                    ..
                } => {
                    match src {
                        FloatOperand::Xmm(r) => {
                            acc.record_xmm_read(*r, *src_width_bits, span, st.xmm_written_any);
                        }
                        FloatOperand::Mem(addr) => {
                            acc.record_addr_effect(
                                addr,
                                *src_width_bits,
                                ModRefKind::Ref,
                                span,
                                pe,
                                &mut st,
                                false,
                            );
                        }
                    }
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::BinOpFromMem {
                    op: bop,
                    dst,
                    addr,
                    width_bits,
                    sets_flags,
                } => {
                    acc.record_gpr_read(*dst, span, st.written_any);
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::Ref,
                        span,
                        pe,
                        &mut st,
                        false,
                    );
                    if *sets_flags {
                        acc.clobbers_flags = true;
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
                LlilKind::CarryBinOp {
                    op: cop, dst, rhs, ..
                } => {
                    if !st.cf_defined {
                        acc.has_conservative_barrier = true;
                        acc.barrier_sites.insert(span.va);
                        acc.barrier_reason.get_or_insert_with(|| {
                            "Carry-flag consumer depends on undefined or live-in CF".into()
                        });
                    }
                    let is_self_sbb = dst.width_bits >= 32
                        && matches!(cop, llil::CarryOp::Sbb)
                        && matches!(
                            rhs,
                            LlilOperand::Reg(r)
                                if r.slot == dst.slot
                                    && r.width_bits == dst.width_bits
                                    && r.high_byte == dst.high_byte
                        );
                    if !is_self_sbb {
                        acc.record_gpr_read(*dst, span, st.written_any);
                        if let LlilOperand::Reg(r) = rhs {
                            acc.record_gpr_read(*r, span, st.written_any);
                        }
                    }
                    acc.clobbers_flags = true;
                    st.cf_defined = true;
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::SignExtSplit {
                    src_width_bits,
                    writes_rdx,
                } => {
                    let read_w = (*src_width_bits).max(8);
                    acc.record_gpr_read(
                        RegLane {
                            slot: 0,
                            width_bits: read_w,
                            high_byte: false,
                        },
                        span,
                        st.written_any,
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
                    acc.record_gpr_read(
                        RegLane {
                            slot: 0,
                            width_bits: *width_bits,
                            high_byte: false,
                        },
                        span,
                        st.written_any,
                    );
                    if let LlilOperand::Reg(r) = src {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    acc.clobbers_flags = true;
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
                    acc.record_gpr_read(
                        RegLane {
                            slot: 0,
                            width_bits: read_ax_w,
                            high_byte: false,
                        },
                        span,
                        st.written_any,
                    );
                    if *width_bits != 8 {
                        acc.record_gpr_read(
                            RegLane {
                                slot: 2,
                                width_bits: *width_bits,
                                high_byte: false,
                            },
                            span,
                            st.written_any,
                        );
                    }
                    if let LlilOperand::Reg(r) = divisor {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    acc.clobbers_flags = true;
                    st.cf_defined = false;
                    if *width_bits == 8 {
                        st.mark_write(0, 16, span.va, "computed");
                    } else {
                        st.mark_write(0, *width_bits, span.va, "computed");
                        st.mark_write(2, *width_bits, span.va, "computed");
                    }
                    acc.barrier_sites.insert(span.va);
                    acc.barrier_reason.get_or_insert_with(|| {
                        "Integer division trap/overflow requires conservative summary".into()
                    });
                    acc.has_conservative_barrier = true;
                }
                LlilKind::MemTest {
                    addr,
                    rhs,
                    width_bits,
                } => {
                    if let LlilOperand::Reg(r) = rhs {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::Ref,
                        span,
                        pe,
                        &mut st,
                        false,
                    );
                    acc.clobbers_flags = true;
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
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    if *sets_flags {
                        acc.clobbers_flags = true;
                        st.cf_defined = binop_defines_cf(*bop, *rhs, *width_bits);
                    }
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::ModRef,
                        span,
                        pe,
                        &mut st,
                        false,
                    );
                }
                LlilKind::MemCompare {
                    addr,
                    rhs,
                    width_bits,
                    ..
                } => {
                    if let LlilOperand::Reg(r) = rhs {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    acc.record_addr_effect(
                        addr,
                        *width_bits,
                        ModRefKind::Ref,
                        span,
                        pe,
                        &mut st,
                        false,
                    );
                    acc.clobbers_flags = true;
                    st.cf_defined = true;
                }
                LlilKind::SetCond { dst, .. } => {
                    st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                }
                LlilKind::BitTest { base, bit, .. } => {
                    if let LlilOperand::Reg(r) = base {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    if let LlilOperand::Reg(r) = bit {
                        acc.record_gpr_read(*r, span, st.written_any);
                    }
                    acc.clobbers_flags = true;
                    st.cf_defined = true;
                }
                LlilKind::Push { src, width_bits } => {
                    let byte_len = i64::from((*width_bits / 8).max(1));
                    let next_rsp = st.rsp_delta.and_then(|d| d.checked_sub(byte_len));
                    st.rsp_delta = next_rsp;
                    if let Some(delta_after_push) = next_rsp {
                        st.invalidate_overlapping_saves(
                            delta_after_push,
                            delta_after_push.saturating_add(byte_len),
                        );
                    } else {
                        st.invalidate_all_saves();
                    }
                    if let LlilOperand::Reg(r) = src {
                        if r.slot == 4 {
                            st.rsp_escaped = true;
                            acc.has_conservative_barrier = true;
                            acc.barrier_sites.insert(span.va);
                            acc.barrier_reason
                                .get_or_insert_with(|| "Push of rsp leaks stack pointer".into());
                            acc.modref
                                .mark_unknown_mod(span.va, "Push of rsp leaks stack pointer");
                            acc.record_gpr_read(*r, span, st.written_any);
                        } else if r.width_bits == 64
                            && r.slot < 16
                            && (st.clobbered_unsaved & (1u16 << r.slot)) == 0
                            && st.origins[r.slot as usize] == Some(r.slot)
                            && !st.is_saved_gpr(r.slot)
                            && let Some(delta_after_push) = next_rsp
                        {
                            st.save_stack.push((r.slot, delta_after_push));
                        } else {
                            acc.record_gpr_read(*r, span, st.written_any);
                        }
                    }
                }
                LlilKind::Pop { dst, width_bits } => {
                    let delta_before_pop = st.rsp_delta;
                    let next_rsp = st
                        .rsp_delta
                        .and_then(|d| d.checked_add((*width_bits / 8) as i64));
                    st.rsp_delta = next_rsp;
                    if dst.width_bits == 64
                        && let Some(cur_delta) = delta_before_pop
                        && st.save_stack.last() == Some(&(dst.slot, cur_delta))
                    {
                        st.save_stack.pop();
                        st.origins[dst.slot as usize] = Some(dst.slot);
                        if dst.slot == 0 {
                            st.rax_writers.clear();
                            st.rax_wide = false;
                            st.rax_kind = None;
                            st.rax_may_be_entry = true;
                            st.rax_used_as_store_val_or_addr = false;
                        }
                    } else {
                        if let Some(cur_delta) = delta_before_pop
                            && st.save_stack.last().is_some_and(|&(_, sd)| sd == cur_delta)
                            && let Some((r, _)) = st.save_stack.pop()
                        {
                            st.clobbered_unsaved |= 1u16 << r;
                        }
                        st.mark_write(dst.slot, dst.width_bits, span.va, "computed");
                    }
                    if let Some(new_d) = next_rsp {
                        st.invalidate_below(new_d);
                    } else {
                        st.invalidate_all_saves();
                    }
                }
                LlilKind::Call { target, .. } => {
                    if let Some(t) = target
                        && let Some(sub) = sub_summaries.get(t)
                        && sub.status == super::types::SummaryStatus::Verified
                    {
                        acc.apply_call_summary(sub, span, false, pe, &mut st);
                    } else {
                        acc.clobbers_flags = true;
                        st.cf_defined = false;
                        st.invalidate_all_saves();
                        st.clobber_mask(0xffff, span.va);
                        st.clobber_xmm_mask(0xffff, span.va);
                        acc.modref
                            .mark_unknown_mod(span.va, "Unverified call inside callee");
                    }
                }
                LlilKind::Jump { target } if tail_targets.contains(target) => {
                    if st.rsp_delta != Some(0)
                        || !st.save_stack.is_empty()
                        || st.needs_restore_gprs != 0
                        || st.needs_restore_xmms != 0
                    {
                        acc.all_returns_balanced = false;
                    }
                    if let Some(sub) = sub_summaries.get(target)
                        && sub.status == super::types::SummaryStatus::Verified
                    {
                        acc.apply_call_summary(sub, span, true, pe, &mut st);
                    } else {
                        acc.has_conservative_barrier = true;
                        acc.barrier_sites.insert(span.va);
                        acc.barrier_reason
                            .get_or_insert_with(|| "Tail jump to unverified callee".into());
                        acc.modref
                            .mark_unknown_mod(span.va, "Tail jump to unverified callee");
                    }
                    acc.finish_return(span, &mut st);
                    block_returned = true;
                    break;
                }
                LlilKind::Return => {
                    acc.finish_return(span, &mut st);
                    block_returned = true;
                }
                LlilKind::IndirectJump => acc.has_indirect_jump = true,
                LlilKind::CondBranch { .. } | LlilKind::Jump { .. } => {}
                LlilKind::OpaqueEffect(barrier) => {
                    st.clobber_mask(barrier.clobbered_mask, span.va);
                    st.clobber_xmm_mask(0xffff, span.va);
                    if barrier.clobbers_flags {
                        acc.clobbers_flags = true;
                        st.cf_defined = false;
                    }
                    if barrier.memory_barrier {
                        st.invalidate_all_saves();
                        acc.modref
                            .mark_unknown_mod(span.va, "Opaque memory barrier");
                    }
                }
            }
        }

        if block_returned {
            continue;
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

    acc.modref.normalize(callee_va);
    let (return_kind, return_evidence, scratch_return_reg) = acc.classify_return();
    Some(CalleeFlowOutput {
        first_reads: acc.first_reads,
        first_xmm_reads: acc.first_xmm_reads,
        ptr_reads: acc.ptr_reads,
        ptr_writes: acc.ptr_writes,
        modref: acc.modref,
        clobbers_flags: acc.clobbers_flags,
        return_sites: acc.return_sites,
        return_writers: acc.return_writers,
        return_kind_str: acc.return_kind_str,
        return_xmm0_writers: acc.return_xmm0_writers,
        return_kind,
        return_evidence,
        scratch_return_reg,
        has_indirect_jump: acc.has_indirect_jump,
        all_returns_balanced: acc.all_returns_balanced,
        final_clobbered_unsaved: acc.final_clobbered_unsaved,
        final_xmm_clobbered_unsaved: acc.final_xmm_clobbered_unsaved,
        has_conservative_barrier: acc.has_conservative_barrier,
        barrier_sites: acc.barrier_sites,
        barrier_reason: acc.barrier_reason,
    })
}
