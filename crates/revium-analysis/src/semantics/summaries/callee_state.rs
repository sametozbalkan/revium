//! Abstract state, frame-slot tracking, Mod/Ref recording, return
//! classification, and call-summary transfer helpers for `callee_flow.rs`.

use super::modref::{MemAnchor, ModRefKind, ModRefSummary};
use super::types::{
    CallSummary, RegClass, ReturnEvidenceKind, ReturnKind, abi_argument_position_for_class,
};
use crate::semantics::{
    Span,
    llil::{self, LlilOperand, MemExpr, RegLane},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct SavedFrameSlot {
    pub(super) reg_class: RegClass,
    pub(super) slot: u8,
    pub(super) byte_len: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct CalleeFlowState {
    pub(super) origins: [Option<u8>; 16],
    pub(super) save_stack: Vec<(u8, i64)>,
    pub(super) saved_slots: BTreeMap<i64, SavedFrameSlot>,
    pub(super) needs_restore_gprs: u16,
    pub(super) needs_restore_xmms: u16,
    pub(super) clobbered_unsaved: u16,
    pub(super) xmm_clobbered_unsaved: u16,
    pub(super) written_any: u16,
    pub(super) xmm_written_any: u16,
    pub(super) xmm_is_entry: u16,
    pub(super) rsp_delta: Option<i64>,
    pub(super) rsp_escaped: bool,
    pub(super) rax_writers: BTreeSet<u64>,
    pub(super) rax_wide: bool,
    pub(super) rax_kind: Option<String>,
    pub(super) rax_may_be_entry: bool,
    pub(super) rax_used_as_store_val_or_addr: bool,
    pub(super) rax_from_nested_call: bool,
    pub(super) rax_from_tail_call: bool,
    pub(super) xmm0_writers: BTreeSet<u64>,
    pub(super) xmm0_width: u8,
    pub(super) xmm0_may_be_entry: bool,
    pub(super) xmm0_used_as_store_val: bool,
    pub(super) xmm0_from_nested_call: bool,
    pub(super) xmm0_from_tail_call: bool,
    pub(super) cf_defined: bool,
}

impl CalleeFlowState {
    pub(super) fn entry() -> Self {
        Self {
            origins: std::array::from_fn(|i| Some(i as u8)),
            save_stack: Vec::new(),
            saved_slots: BTreeMap::new(),
            needs_restore_gprs: 0,
            needs_restore_xmms: 0,
            clobbered_unsaved: 0,
            xmm_clobbered_unsaved: 0,
            written_any: 0,
            xmm_written_any: 0,
            xmm_is_entry: 0xffff,
            rsp_delta: Some(0),
            rsp_escaped: false,
            rax_writers: BTreeSet::new(),
            rax_wide: false,
            rax_kind: None,
            rax_may_be_entry: true,
            rax_used_as_store_val_or_addr: false,
            rax_from_nested_call: false,
            rax_from_tail_call: false,
            xmm0_writers: BTreeSet::new(),
            xmm0_width: 0,
            xmm0_may_be_entry: true,
            xmm0_used_as_store_val: false,
            xmm0_from_nested_call: false,
            xmm0_from_tail_call: false,
            cf_defined: false,
        }
    }

    pub(super) fn is_saved_gpr(&self, slot: u8) -> bool {
        self.save_stack.iter().any(|&(s, _)| s == slot)
            || (slot < 16 && (self.needs_restore_gprs & (1u16 << slot)) != 0)
    }

    pub(super) fn is_saved_xmm(&self, xmm: u8) -> bool {
        xmm < 16 && (self.needs_restore_xmms & (1u16 << xmm)) != 0
    }

    pub(super) fn invalidate_all_saves(&mut self) {
        for &(r, _) in &self.save_stack {
            self.clobbered_unsaved |= 1u16 << r;
        }
        self.save_stack.clear();
        self.clobbered_unsaved |= self.needs_restore_gprs;
        self.xmm_clobbered_unsaved |= self.needs_restore_xmms;
        self.needs_restore_gprs = 0;
        self.needs_restore_xmms = 0;
        self.saved_slots.clear();
    }

    pub(super) fn invalidate_overlapping_saves(&mut self, lo: i64, hi: i64) {
        self.save_stack.retain(|&(r, sd)| {
            let sd_hi = sd.saturating_add(8);
            if lo < sd_hi && sd < hi {
                self.clobbered_unsaved |= 1u16 << r;
                false
            } else {
                true
            }
        });
        let mut dropped = Vec::new();
        for (&slot_lo, info) in &self.saved_slots {
            let slot_hi = slot_lo.saturating_add(info.byte_len);
            if lo < slot_hi && slot_lo < hi {
                dropped.push((slot_lo, info.reg_class, info.slot));
            }
        }
        for (slot_lo, rc, reg) in dropped {
            self.saved_slots.remove(&slot_lo);
            match rc {
                RegClass::Gpr if reg < 16 && (self.needs_restore_gprs & (1u16 << reg)) != 0 => {
                    self.needs_restore_gprs &= !(1u16 << reg);
                    self.clobbered_unsaved |= 1u16 << reg;
                }
                RegClass::Xmm if reg < 16 && (self.needs_restore_xmms & (1u16 << reg)) != 0 => {
                    self.needs_restore_xmms &= !(1u16 << reg);
                    self.xmm_clobbered_unsaved |= 1u16 << reg;
                }
                _ => {}
            }
        }
    }

    pub(super) fn invalidate_below(&mut self, new_rsp_delta: i64) {
        self.save_stack.retain(|&(r, sd)| {
            if sd < new_rsp_delta {
                self.clobbered_unsaved |= 1u16 << r;
                false
            } else {
                true
            }
        });
        let mut dropped = Vec::new();
        for (&slot_lo, info) in &self.saved_slots {
            if slot_lo < new_rsp_delta {
                dropped.push((slot_lo, info.reg_class, info.slot));
            }
        }
        for (slot_lo, rc, reg) in dropped {
            self.saved_slots.remove(&slot_lo);
            match rc {
                RegClass::Gpr if reg < 16 && (self.needs_restore_gprs & (1u16 << reg)) != 0 => {
                    self.needs_restore_gprs &= !(1u16 << reg);
                    self.clobbered_unsaved |= 1u16 << reg;
                }
                RegClass::Xmm if reg < 16 && (self.needs_restore_xmms & (1u16 << reg)) != 0 => {
                    self.needs_restore_xmms &= !(1u16 << reg);
                    self.xmm_clobbered_unsaved |= 1u16 << reg;
                }
                _ => {}
            }
        }
    }

    pub(super) fn mark_write(&mut self, slot: u8, width_bits: u8, site: u64, kind: &str) {
        if slot >= 16 {
            return;
        }
        if slot == 4 {
            self.rsp_delta = None;
        }
        if slot != 4 && !self.is_saved_gpr(slot) {
            self.clobbered_unsaved |= 1u16 << slot;
        }
        // Only a 32- or 64-bit write fully defines a GPR (zeroing the upper 32 bits).
        if width_bits >= 32 {
            self.written_any |= 1u16 << slot;
        }
        self.origins[slot as usize] = None;
        if slot == 0 {
            self.rax_writers.clear();
            self.rax_writers.insert(site);
            self.rax_wide = width_bits == 64;
            self.rax_kind = Some(kind.into());
            if width_bits >= 32 {
                self.rax_may_be_entry = false;
                self.rax_used_as_store_val_or_addr = false;
                self.rax_from_nested_call = false;
                self.rax_from_tail_call = false;
            }
        }
    }

    pub(super) fn mark_xmm_write(&mut self, xmm: u8, width_bits: u8, site: u64) {
        if xmm >= 16 {
            return;
        }
        if !self.is_saved_xmm(xmm) {
            self.xmm_clobbered_unsaved |= 1u16 << xmm;
        }
        self.xmm_written_any |= 1u16 << xmm;
        self.xmm_is_entry &= !(1u16 << xmm);
        if xmm == 0 {
            self.xmm0_writers.clear();
            self.xmm0_writers.insert(site);
            self.xmm0_width = width_bits;
            self.xmm0_may_be_entry = false;
            self.xmm0_used_as_store_val = false;
            self.xmm0_from_nested_call = false;
            self.xmm0_from_tail_call = false;
        }
    }

    pub(super) fn clobber_mask(&mut self, mask: u16, site: u64) {
        for slot in 0..16u8 {
            if (mask & (1u16 << slot)) != 0 {
                self.mark_write(slot, 64, site, "unknown");
            }
        }
    }

    pub(super) fn clobber_xmm_mask(&mut self, mask: u16, site: u64) {
        for xmm in 0..16u8 {
            if (mask & (1u16 << xmm)) != 0 {
                self.mark_xmm_write(xmm, 64, site);
            }
        }
    }

    pub(super) fn local_entry_offset(
        &self,
        addr: &MemExpr,
        pe: bool,
        byte_len: i64,
    ) -> Option<i64> {
        if addr.base != Some(4) || addr.index.is_some() || addr.segment.is_some() {
            return None;
        }
        let d = self.rsp_delta?;
        let entry_off = d.checked_add(addr.disp)?;
        let entry_hi = entry_off.checked_add(byte_len)?;
        let in_local = d < 0 && entry_off >= d && entry_hi <= 0;
        let in_shadow = pe && d <= 0 && entry_off >= 8 && entry_hi <= 40;
        (in_local || in_shadow).then_some(entry_off)
    }

    pub(super) fn join(&mut self, other: &Self) {
        for i in 0..16 {
            if self.origins[i] != other.origins[i] {
                self.origins[i] = None;
            }
        }
        self.clobbered_unsaved |= other.clobbered_unsaved;
        self.xmm_clobbered_unsaved |= other.xmm_clobbered_unsaved;
        self.written_any &= other.written_any;
        self.xmm_written_any &= other.xmm_written_any;
        self.xmm_is_entry &= other.xmm_is_entry;
        if self.rsp_delta != other.rsp_delta {
            self.rsp_delta = None;
        }
        self.rsp_escaped |= other.rsp_escaped;
        if self.save_stack != other.save_stack {
            for &(r, _) in self.save_stack.iter().chain(other.save_stack.iter()) {
                self.clobbered_unsaved |= 1u16 << r;
            }
            self.save_stack.clear();
        }
        if self.saved_slots != other.saved_slots {
            self.clobbered_unsaved |= self.needs_restore_gprs | other.needs_restore_gprs;
            self.xmm_clobbered_unsaved |= self.needs_restore_xmms | other.needs_restore_xmms;
            self.needs_restore_gprs = 0;
            self.needs_restore_xmms = 0;
            self.saved_slots.clear();
        } else {
            self.needs_restore_gprs |= other.needs_restore_gprs;
            self.needs_restore_xmms |= other.needs_restore_xmms;
        }
        self.rax_writers.extend(other.rax_writers.iter().copied());
        self.rax_wide |= other.rax_wide;
        self.rax_may_be_entry |= other.rax_may_be_entry;
        self.rax_used_as_store_val_or_addr |= other.rax_used_as_store_val_or_addr;
        self.rax_from_nested_call &= other.rax_from_nested_call;
        self.rax_from_tail_call &= other.rax_from_tail_call;
        self.rax_kind = match (&self.rax_kind, &other.rax_kind) {
            (Some(a), Some(b)) if a == b => Some(a.clone()),
            (Some(_), Some(_)) => Some("computed".into()),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };
        self.xmm0_writers.extend(other.xmm0_writers.iter().copied());
        self.xmm0_width = self.xmm0_width.max(other.xmm0_width);
        self.xmm0_may_be_entry |= other.xmm0_may_be_entry;
        self.xmm0_used_as_store_val |= other.xmm0_used_as_store_val;
        self.xmm0_from_nested_call &= other.xmm0_from_nested_call;
        self.xmm0_from_tail_call &= other.xmm0_from_tail_call;
        self.cf_defined &= other.cf_defined;
    }
}

pub(super) struct FlowAcc {
    pub(super) first_reads: [Option<(u8, Span)>; 16],
    pub(super) first_xmm_reads: [Option<(u8, Span)>; 16],
    pub(super) ptr_reads: [bool; 16],
    pub(super) ptr_writes: [bool; 16],
    pub(super) modref: ModRefSummary,
    pub(super) clobbers_flags: bool,
    pub(super) return_sites: BTreeSet<u64>,
    pub(super) return_writers: BTreeSet<u64>,
    pub(super) return_wide: bool,
    pub(super) return_kind_str: Option<String>,
    pub(super) return_may_be_entry: bool,
    pub(super) return_rax_used_as_scratch: bool,
    pub(super) return_rax_from_nested: bool,
    pub(super) return_rax_from_tail: bool,
    pub(super) return_xmm0_writers: BTreeSet<u64>,
    pub(super) return_xmm0_width: u8,
    pub(super) return_xmm0_may_be_entry: bool,
    pub(super) return_xmm0_used_as_scratch: bool,
    pub(super) return_xmm0_from_nested: bool,
    pub(super) return_xmm0_from_tail: bool,
    pub(super) has_indirect_jump: bool,
    pub(super) all_returns_balanced: bool,
    pub(super) final_clobbered_unsaved: u16,
    pub(super) final_xmm_clobbered_unsaved: u16,
    pub(super) has_conservative_barrier: bool,
    pub(super) barrier_sites: BTreeSet<u64>,
    pub(super) barrier_reason: Option<String>,
}

impl FlowAcc {
    pub(super) fn new() -> Self {
        Self {
            first_reads: [None; 16],
            first_xmm_reads: [None; 16],
            ptr_reads: [false; 16],
            ptr_writes: [false; 16],
            modref: ModRefSummary::none(),
            clobbers_flags: false,
            return_sites: BTreeSet::new(),
            return_writers: BTreeSet::new(),
            return_wide: false,
            return_kind_str: None,
            return_may_be_entry: false,
            return_rax_used_as_scratch: false,
            return_rax_from_nested: true,
            return_rax_from_tail: true,
            return_xmm0_writers: BTreeSet::new(),
            return_xmm0_width: 0,
            return_xmm0_may_be_entry: false,
            return_xmm0_used_as_scratch: false,
            return_xmm0_from_nested: true,
            return_xmm0_from_tail: true,
            has_indirect_jump: false,
            all_returns_balanced: true,
            final_clobbered_unsaved: 0,
            final_xmm_clobbered_unsaved: 0,
            has_conservative_barrier: false,
            barrier_sites: BTreeSet::new(),
            barrier_reason: None,
        }
    }

    pub(super) fn record_gpr_read(&mut self, lane: RegLane, span: Span, written_any: u16) {
        if lane.slot < 16
            && lane.slot != 4
            && (written_any & (1u16 << lane.slot)) == 0
            && self.first_reads[lane.slot as usize].is_none()
        {
            self.first_reads[lane.slot as usize] = Some((lane.width_bits, span));
        }
    }

    pub(super) fn record_xmm_read(
        &mut self,
        xmm: u8,
        width_bits: u8,
        span: Span,
        xmm_written_any: u16,
    ) {
        if xmm < 16
            && (xmm_written_any & (1u16 << xmm)) == 0
            && self.first_xmm_reads[xmm as usize].is_none()
        {
            self.first_xmm_reads[xmm as usize] = Some((width_bits, span));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_addr_effect(
        &mut self,
        addr: &MemExpr,
        width_bits: u8,
        kind: ModRefKind,
        span: Span,
        pe: bool,
        st: &mut CalleeFlowState,
        is_save_or_restore_slot: bool,
    ) {
        if let Some(b) = addr.base {
            self.record_gpr_read(RegLane::gpr64(b), span, st.written_any);
        }
        if let Some((idx, _)) = addr.index {
            self.record_gpr_read(RegLane::gpr64(idx), span, st.written_any);
        }
        let byte_len = i64::from(width_bits.div_ceil(8));
        let base_is_rsp_origin = addr.base.and_then(|b| st.origins[b as usize]) == Some(4);
        let idx_is_rsp_origin = addr.index.and_then(|(idx, _)| st.origins[idx as usize]) == Some(4);
        let uses_rsp_or_derived = addr.base == Some(4)
            || addr.index.is_some_and(|(idx, _)| idx == 4)
            || base_is_rsp_origin
            || idx_is_rsp_origin;
        if addr.base == Some(4) {
            if let Some(entry_off) = st.local_entry_offset(addr, pe, byte_len) {
                if kind.is_write() && !is_save_or_restore_slot {
                    st.invalidate_overlapping_saves(entry_off, entry_off.saturating_add(byte_len));
                }
                return;
            }
            if kind.is_read() {
                self.modref.reads_caller_stack = true;
            }
            if kind.is_write() {
                st.invalidate_all_saves();
                self.modref
                    .mark_unknown_mod(span.va, "Stack write outside local frame");
            } else {
                self.modref
                    .mark_unknown_ref(span.va, "Stack read outside local frame");
            }
            return;
        }
        if kind.is_read() && uses_rsp_or_derived {
            self.modref.reads_caller_stack = true;
        }
        if let Some(rip_va) = addr.rip_target
            && addr.index.is_none()
            && addr.segment.is_none()
        {
            if kind.is_write() {
                st.invalidate_all_saves();
            }
            self.modref.record_access(
                MemAnchor::Global { va: rip_va },
                0,
                u16::from(width_bits),
                kind,
                span.va,
                true,
            );
            return;
        }
        if let Some(base) = addr.base
            && addr.index.is_none()
            && addr.segment.is_none()
            && let Some(orig) = st.origins[base as usize]
            && orig != 4
        {
            if kind.is_read() {
                self.ptr_reads[orig as usize] = true;
            }
            if kind.is_write() {
                self.ptr_writes[orig as usize] = true;
            }
            self.modref.record_access(
                MemAnchor::ArgPtr {
                    slot: orig,
                    arg_pos: abi_argument_position_for_class(orig, RegClass::Gpr, pe),
                },
                addr.disp,
                u16::from(width_bits),
                kind,
                span.va,
                true,
            );
            return;
        }
        if kind.is_read() && (uses_rsp_or_derived || st.rsp_delta.is_none() || st.rsp_escaped) {
            self.modref.reads_caller_stack = true;
        }
        if kind.is_write() {
            st.invalidate_all_saves();
            self.modref
                .mark_unknown_mod(span.va, "Unproven memory write target");
        } else {
            self.modref
                .mark_unknown_ref(span.va, "Unproven memory read target");
        }
    }

    pub(super) fn apply_call_summary(
        &mut self,
        sub: &CallSummary,
        span: Span,
        is_tail: bool,
        pe: bool,
        st: &mut CalleeFlowState,
    ) {
        for inp in &sub.inputs {
            match inp.reg_class {
                RegClass::Gpr => {
                    if inp.slot < 16
                        && (st.written_any & (1u16 << inp.slot)) == 0
                        && self.first_reads[inp.slot as usize].is_none()
                    {
                        self.first_reads[inp.slot as usize] =
                            Some((inp.width_bits, inp.first_read_span));
                    }
                }
                RegClass::Xmm => {
                    self.record_xmm_read(
                        inp.slot,
                        inp.width_bits,
                        inp.first_read_span,
                        st.xmm_written_any,
                    );
                }
            }
        }
        self.modref.reads_caller_stack |= sub.modref.reads_caller_stack;
        if sub.modref.unknown_mem_mod {
            st.invalidate_all_saves();
            self.modref.mark_unknown_mod(
                span.va,
                sub.modref
                    .reason
                    .clone()
                    .unwrap_or_else(|| "Nested callee has unknown memory writes".into()),
            );
        } else if sub.modref.unknown_mem_ref {
            self.modref.mark_unknown_ref(
                span.va,
                sub.modref
                    .reason
                    .clone()
                    .unwrap_or_else(|| "Nested callee has unknown memory reads".into()),
            );
        }
        for r in &sub.modref.ranges {
            match r.anchor {
                MemAnchor::Global { va } => {
                    let mut mapped = r.clone();
                    mapped.anchor = MemAnchor::Global { va };
                    if mapped.kind.is_write() {
                        st.invalidate_all_saves();
                    }
                    self.modref.record_range(mapped, span.va);
                }
                MemAnchor::ArgPtr { slot, .. } => {
                    if let Some(orig) = st.origins.get(slot as usize).copied().flatten()
                        && orig != 4
                    {
                        if r.kind.is_read() {
                            self.ptr_reads[orig as usize] = true;
                        }
                        if r.kind.is_write() {
                            self.ptr_writes[orig as usize] = true;
                        }
                        let mut mapped = r.clone();
                        mapped.anchor = MemAnchor::ArgPtr {
                            slot: orig,
                            arg_pos: abi_argument_position_for_class(orig, RegClass::Gpr, pe),
                        };
                        self.modref.record_range(mapped, span.va);
                    } else if r.kind.is_write() {
                        st.invalidate_all_saves();
                        self.modref.mark_unknown_mod(
                            span.va,
                            "Nested callee writes through non-entry pointer base",
                        );
                    } else {
                        self.modref.mark_unknown_ref(
                            span.va,
                            "Nested callee reads through non-entry pointer base",
                        );
                    }
                }
            }
        }
        if sub.clobbers_flags {
            self.clobbers_flags = true;
        }
        st.cf_defined = false;
        if sub.rsp_delta != Some(0) {
            st.rsp_delta = None;
            st.invalidate_all_saves();
        } else if !is_tail && pe {
            // Win64 nested call owns [rsp, rsp + 32) as its shadow space.
            match st.rsp_delta {
                Some(d) if d <= -32 => {
                    st.invalidate_overlapping_saves(d, d.saturating_add(32));
                }
                _ => {
                    st.invalidate_all_saves();
                    self.modref.mark_unknown_mod(
                        span.va,
                        "Nested Win64 call shadow space extends into caller stack",
                    );
                }
            }
        }
        st.clobber_mask(sub.clobbered_mask(), span.va);
        st.clobber_xmm_mask(sub.clobbered_xmm_mask(), span.va);
        match sub.return_kind {
            ReturnKind::Gpr { width_bits } => {
                st.rax_writers.clear();
                st.rax_writers.insert(span.va);
                st.rax_wide = width_bits == 64;
                st.rax_kind = Some("computed".into());
                st.rax_may_be_entry = false;
                st.rax_used_as_store_val_or_addr = false;
                st.rax_from_nested_call = !is_tail;
                st.rax_from_tail_call = is_tail;
            }
            ReturnKind::Xmm32 | ReturnKind::Xmm64 => {
                st.xmm0_writers.clear();
                st.xmm0_writers.insert(span.va);
                st.xmm0_width = if sub.return_kind == ReturnKind::Xmm32 {
                    32
                } else {
                    64
                };
                st.xmm0_may_be_entry = false;
                st.xmm0_used_as_store_val = false;
                st.xmm0_from_nested_call = !is_tail;
                st.xmm0_from_tail_call = is_tail;
            }
            ReturnKind::Void | ReturnKind::Unresolved => {
                if let Some(ret) = &sub.return_value {
                    st.rax_writers.clear();
                    st.rax_writers.insert(span.va);
                    st.rax_wide = ret.width_bits == 64;
                    st.rax_kind = Some(ret.kind.clone());
                    st.rax_may_be_entry = false;
                    st.rax_used_as_store_val_or_addr = false;
                    st.rax_from_nested_call = !is_tail;
                    st.rax_from_tail_call = is_tail;
                } else if sub.return_kind == ReturnKind::Void {
                    if (sub.clobbered_mask() & 1) != 0 {
                        st.rax_writers.clear();
                        st.rax_may_be_entry = true;
                        st.rax_used_as_store_val_or_addr = false;
                    }
                    if (sub.clobbered_xmm_mask() & 1) != 0 {
                        st.xmm0_writers.clear();
                        st.xmm0_may_be_entry = true;
                        st.xmm0_used_as_store_val = false;
                    }
                }
            }
        }
    }

    pub(super) fn finish_return(&mut self, span: Span, st: &mut CalleeFlowState) {
        self.return_sites.insert(span.va);
        if st.rsp_delta != Some(0)
            || !st.save_stack.is_empty()
            || st.needs_restore_gprs != 0
            || st.needs_restore_xmms != 0
        {
            self.all_returns_balanced = false;
            for &(r, _) in &st.save_stack {
                st.clobbered_unsaved |= 1u16 << r;
            }
            st.clobbered_unsaved |= st.needs_restore_gprs;
            st.xmm_clobbered_unsaved |= st.needs_restore_xmms;
        }
        self.final_clobbered_unsaved |= st.clobbered_unsaved;
        self.final_xmm_clobbered_unsaved |= st.xmm_clobbered_unsaved;
        if st.rax_may_be_entry {
            self.return_may_be_entry = true;
        }
        if !st.rax_writers.is_empty() {
            self.return_writers.extend(st.rax_writers.iter().copied());
            self.return_wide |= st.rax_wide;
            self.return_rax_used_as_scratch |= st.rax_used_as_store_val_or_addr;
            self.return_rax_from_nested &= st.rax_from_nested_call;
            self.return_rax_from_tail &= st.rax_from_tail_call;
            self.return_kind_str = match (self.return_kind_str.as_ref(), st.rax_kind.as_ref()) {
                (Some(a), Some(b)) if a == b => Some(a.clone()),
                (Some(_), Some(_)) => Some("computed".into()),
                (Some(a), None) => Some(a.clone()),
                (None, Some(b)) => Some(b.clone()),
                (None, None) => None,
            };
        }
        if st.xmm0_may_be_entry {
            self.return_xmm0_may_be_entry = true;
        }
        if !st.xmm0_writers.is_empty() {
            self.return_xmm0_writers
                .extend(st.xmm0_writers.iter().copied());
            self.return_xmm0_width = self.return_xmm0_width.max(st.xmm0_width);
            self.return_xmm0_used_as_scratch |= st.xmm0_used_as_store_val;
            self.return_xmm0_from_nested &= st.xmm0_from_nested_call;
            self.return_xmm0_from_tail &= st.xmm0_from_tail_call;
        }
    }

    pub(super) fn classify_return(&self) -> (ReturnKind, ReturnEvidenceKind, Option<String>) {
        if self.return_sites.is_empty() {
            return (ReturnKind::Unresolved, ReturnEvidenceKind::MixedExits, None);
        }
        // M4: do NOT permanently downgrade `*p = v; return v;` to Void in the
        // shared SummaryStore from callee bytes alone. Caller-local output-trial
        // refinement in `report.rs::refine_report_summaries` refines side-effecting
        // callees to Void strictly for callers that do not consume `rax`/`xmm0`.
        let rax_live = !self.return_writers.is_empty() && !self.return_may_be_entry;
        let xmm0_live = !self.return_xmm0_writers.is_empty() && !self.return_xmm0_may_be_entry;

        if rax_live && !xmm0_live {
            let ev = if self.return_rax_from_tail {
                ReturnEvidenceKind::TailForwarded
            } else if self.return_rax_from_nested {
                ReturnEvidenceKind::NestedCallReturn
            } else {
                ReturnEvidenceKind::AllExitsDefined
            };
            return (
                ReturnKind::Gpr {
                    width_bits: if self.return_wide { 64 } else { 32 },
                },
                ev,
                None,
            );
        }
        if xmm0_live && !rax_live {
            let ev = if self.return_xmm0_from_tail {
                ReturnEvidenceKind::TailForwarded
            } else if self.return_xmm0_from_nested {
                ReturnEvidenceKind::NestedCallReturn
            } else {
                ReturnEvidenceKind::AllExitsDefined
            };
            let kind = if self.return_xmm0_width == 32 {
                ReturnKind::Xmm32
            } else {
                ReturnKind::Xmm64
            };
            return (kind, ev, None);
        }
        if rax_live && xmm0_live {
            if self.return_xmm0_from_nested && !self.return_rax_from_nested {
                let kind = if self.return_xmm0_width == 32 {
                    ReturnKind::Xmm32
                } else {
                    ReturnKind::Xmm64
                };
                return (kind, ReturnEvidenceKind::NestedCallReturn, None);
            }
            return (
                ReturnKind::Gpr {
                    width_bits: if self.return_wide { 64 } else { 32 },
                },
                ReturnEvidenceKind::AllExitsDefined,
                None,
            );
        }
        if self.return_writers.is_empty() && self.return_xmm0_writers.is_empty() {
            return (
                ReturnKind::Void,
                ReturnEvidenceKind::NoExitWritesReturnReg,
                None,
            );
        }
        let ev = if (!self.return_writers.is_empty() && self.return_may_be_entry)
            || (!self.return_xmm0_writers.is_empty() && self.return_xmm0_may_be_entry)
        {
            ReturnEvidenceKind::EntryPassthrough
        } else {
            ReturnEvidenceKind::MixedExits
        };
        (ReturnKind::Unresolved, ev, None)
    }
}

pub(super) fn binop_defines_cf(op: llil::LlilBinOp, rhs: LlilOperand, width_bits: u8) -> bool {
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
