//! Byte-range Mod/Ref effect tracking for interprocedural summaries.
//!
//! Modeled after LLVM's conservative `NoModRef < Ref, Mod < ModRef` lattice
//! (`llvm/docs/AliasAnalysis.md`). Implemented independently in safe Rust.
//!
//! Soundness invariant: a missing `ModRefRange` NEVER proves preservation if
//! `unknown_mem_mod` (or `unknown_mem_ref` for reads) is set. Checked signed
//! arithmetic widens to explicit unknown barriers on overflow or cap exceed.

use super::types::{SummaryMemory, SummaryMemoryEffect, abi_argument_position};
use crate::semantics::{Slot, Span, display};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Maximum number of distinct byte ranges kept per summary before widening
/// excess ranges conservatively into `unknown_mem_ref` / `unknown_mem_mod`.
pub const MAX_MODREF_RANGES: usize = 64;
const MAX_SITES_PER_RANGE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModRefKind {
    Ref,
    Mod,
    ModRef,
}

impl ModRefKind {
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Ref, Self::Ref) => Self::Ref,
            (Self::Mod, Self::Mod) => Self::Mod,
            _ => Self::ModRef,
        }
    }

    pub fn is_read(self) -> bool {
        matches!(self, Self::Ref | Self::ModRef)
    }

    pub fn is_write(self) -> bool {
        matches!(self, Self::Mod | Self::ModRef)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemAnchor {
    ArgPtr { slot: u8, arg_pos: Option<usize> },
    Global { va: u64 },
}

/// Half-open byte range `[offset_lo, offset_hi)` relative to `anchor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModRefRange {
    pub anchor: MemAnchor,
    pub offset_lo: i64,
    pub offset_hi: i64,
    pub kind: ModRefKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<u64>,
    #[serde(default = "default_true")]
    pub exact: bool,
}

fn default_true() -> bool {
    true
}

impl ModRefRange {
    pub fn overlaps_interval(&self, lo: i64, hi: i64) -> bool {
        !self.exact || (lo < self.offset_hi && self.offset_lo < hi)
    }

    fn can_merge(&self, other: &Self) -> bool {
        self.anchor == other.anchor
            && self.kind == other.kind
            && self.exact == other.exact
            && self.offset_lo <= other.offset_hi
            && other.offset_lo <= self.offset_hi
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModRefSummary {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<ModRefRange>,
    #[serde(default)]
    pub unknown_mem_ref: bool,
    #[serde(default)]
    pub unknown_mem_mod: bool,
    /// True only when a memory read targets `[rsp + disp]` outside the callee's
    /// own local frame (or when `rsp_delta` is unknown). Chained heap/pointer
    /// reads keep `unknown_mem_ref = true` with `reads_caller_stack = false`.
    #[serde(default)]
    pub reads_caller_stack: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub barrier_sites: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ModRefSummary {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn conservative_unknown(sites: Vec<u64>, reason: impl Into<String>) -> Self {
        let mut barrier_sites = sites;
        barrier_sites.sort_unstable();
        barrier_sites.dedup();
        Self {
            ranges: Vec::new(),
            unknown_mem_ref: true,
            unknown_mem_mod: true,
            reads_caller_stack: true,
            barrier_sites,
            reason: Some(reason.into()),
        }
    }

    /// Mark an unproven memory read barrier without discarding already recorded ranges.
    pub fn mark_unknown_ref(&mut self, site: u64, reason: impl Into<String>) {
        self.unknown_mem_ref = true;
        if !self.barrier_sites.contains(&site) {
            self.barrier_sites.push(site);
            self.barrier_sites.sort_unstable();
        }
        if self.reason.is_none() {
            self.reason = Some(reason.into());
        }
    }

    /// Mark an unproven memory write (and conservatively read) barrier.
    pub fn mark_unknown_mod(&mut self, site: u64, reason: impl Into<String>) {
        self.unknown_mem_mod = true;
        self.unknown_mem_ref = true;
        if !self.barrier_sites.contains(&site) {
            self.barrier_sites.push(site);
            self.barrier_sites.sort_unstable();
        }
        if self.reason.is_none() {
            self.reason = Some(reason.into());
        }
    }

    /// Record a point access of `width_bits` bytes at `anchor + offset`.
    /// Widens conservatively to `unknown_mem_*` on integer overflow or range cap exceed.
    pub fn record_access(
        &mut self,
        anchor: MemAnchor,
        offset: i64,
        width_bits: u16,
        kind: ModRefKind,
        site: u64,
        exact: bool,
    ) {
        let byte_len = if width_bits == 0 {
            0i64
        } else {
            i64::from(width_bits.div_ceil(8))
        };
        let Some(offset_hi) = offset.checked_add(byte_len) else {
            if kind.is_write() {
                self.mark_unknown_mod(site, "Mod/Ref byte offset overflow");
            } else {
                self.mark_unknown_ref(site, "Mod/Ref byte offset overflow");
            }
            return;
        };
        if offset_hi < offset {
            if kind.is_write() {
                self.mark_unknown_mod(site, "Invalid inverted Mod/Ref range");
            } else {
                self.mark_unknown_ref(site, "Invalid inverted Mod/Ref range");
            }
            return;
        }
        self.record_range(
            ModRefRange {
                anchor,
                offset_lo: offset,
                offset_hi,
                kind,
                sites: vec![site],
                exact: exact && byte_len > 0,
            },
            site,
        );
    }

    /// Insert and deterministically merge a `ModRefRange`, enforcing `MAX_MODREF_RANGES`.
    pub fn record_range(&mut self, mut incoming: ModRefRange, fallback_site: u64) {
        if incoming.offset_hi < incoming.offset_lo {
            if incoming.kind.is_write() {
                self.mark_unknown_mod(fallback_site, "Invalid inverted Mod/Ref range");
            } else {
                self.mark_unknown_ref(fallback_site, "Invalid inverted Mod/Ref range");
            }
            return;
        }
        incoming.sites.sort_unstable();
        incoming.sites.dedup();
        if incoming.sites.len() > MAX_SITES_PER_RANGE {
            incoming.sites.truncate(MAX_SITES_PER_RANGE);
        }

        // First absorb into any matching exact/adjacent range.
        let mut merged = false;
        for existing in &mut self.ranges {
            if existing.anchor == incoming.anchor
                && existing.exact == incoming.exact
                && existing.offset_lo == incoming.offset_lo
                && existing.offset_hi == incoming.offset_hi
            {
                existing.kind = existing.kind.union(incoming.kind);
                merge_sites(&mut existing.sites, &incoming.sites);
                merged = true;
                break;
            }
            if existing.can_merge(&incoming) {
                existing.offset_lo = existing.offset_lo.min(incoming.offset_lo);
                existing.offset_hi = existing.offset_hi.max(incoming.offset_hi);
                merge_sites(&mut existing.sites, &incoming.sites);
                merged = true;
                break;
            }
        }
        if !merged {
            self.ranges.push(incoming);
        }
        self.normalize(fallback_site);
    }

    /// Sort, coalesce adjacent/overlapping same-kind ranges, and enforce cap.
    pub fn normalize(&mut self, fallback_site: u64) {
        self.ranges.sort_by(|a, b| {
            (&a.anchor, a.offset_lo, a.offset_hi, a.kind, a.exact).cmp(&(
                &b.anchor,
                b.offset_lo,
                b.offset_hi,
                b.kind,
                b.exact,
            ))
        });
        let mut out: Vec<ModRefRange> = Vec::with_capacity(self.ranges.len());
        for range in self.ranges.drain(..) {
            if let Some(last) = out.last_mut()
                && last.can_merge(&range)
            {
                last.offset_lo = last.offset_lo.min(range.offset_lo);
                last.offset_hi = last.offset_hi.max(range.offset_hi);
                merge_sites(&mut last.sites, &range.sites);
                continue;
            }
            out.push(range);
        }
        if out.len() > MAX_MODREF_RANGES {
            for dropped in out.drain(MAX_MODREF_RANGES..) {
                let site = dropped.sites.first().copied().unwrap_or(fallback_site);
                if dropped.kind.is_write() {
                    self.mark_unknown_mod(site, "Mod/Ref range cap exceeded");
                } else {
                    self.mark_unknown_ref(site, "Mod/Ref range cap exceeded");
                }
            }
        }
        self.ranges = out;
        self.barrier_sites.sort_unstable();
        self.barrier_sites.dedup();
    }

    /// True if the function has NO known or unknown memory reads or writes.
    pub fn is_pure(&self) -> bool {
        !self.unknown_mem_ref && !self.unknown_mem_mod && self.ranges.is_empty()
    }

    /// True if the function performs NO writes (known or unknown).
    pub fn is_read_only(&self) -> bool {
        !self.unknown_mem_mod && !self.ranges.iter().any(|r| r.kind.is_write())
    }

    /// True if any unproven read or write barrier is present.
    pub fn has_unknown_barrier(&self) -> bool {
        self.unknown_mem_ref || self.unknown_mem_mod
    }

    /// Conservative alias-safe check: may this summary modify `[arg(slot) + offset, +width_bits)`?
    ///
    /// Returns `true` if:
    /// - `unknown_mem_mod` is set (missing range NEVER proves preservation),
    /// - offset arithmetic overflows or `width_bits == 0`,
    /// - any write hits a `Global` or another `ArgPtr` (which may alias `slot`), or
    /// - any write hits `ArgPtr(slot)` overlapping `[lo, hi)` (or is inexact).
    pub fn may_modify_arg(&self, slot: u8, offset: i64, width_bits: u16) -> bool {
        if self.unknown_mem_mod || width_bits == 0 {
            return true;
        }
        let byte_len = i64::from(width_bits.div_ceil(8));
        let Some(hi) = offset.checked_add(byte_len) else {
            return true;
        };
        for r in &self.ranges {
            if !r.kind.is_write() {
                continue;
            }
            match r.anchor {
                MemAnchor::Global { .. } => return true,
                MemAnchor::ArgPtr { slot: rslot, .. } if rslot != slot => return true,
                MemAnchor::ArgPtr { .. } => {
                    if r.overlaps_interval(offset, hi) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Conservative alias-safe check: may this summary read `[arg(slot) + offset, +width_bits)`?
    pub fn may_read_arg(&self, slot: u8, offset: i64, width_bits: u16) -> bool {
        if self.unknown_mem_ref || width_bits == 0 {
            return true;
        }
        let byte_len = i64::from(width_bits.div_ceil(8));
        let Some(hi) = offset.checked_add(byte_len) else {
            return true;
        };
        for r in &self.ranges {
            if !r.kind.is_read() {
                continue;
            }
            match r.anchor {
                MemAnchor::Global { .. } => return true,
                MemAnchor::ArgPtr { slot: rslot, .. } if rslot != slot => return true,
                MemAnchor::ArgPtr { .. } => {
                    if r.overlaps_interval(offset, hi) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Point-wise exact check against only ranges anchored at `ArgPtr(slot)`
    /// (still returns `true` whenever `unknown_mem_mod` is set).
    pub fn modifies_arg_range(&self, slot: u8, offset: i64, width_bits: u16) -> bool {
        if self.unknown_mem_mod || width_bits == 0 {
            return true;
        }
        let byte_len = i64::from(width_bits.div_ceil(8));
        let Some(hi) = offset.checked_add(byte_len) else {
            return true;
        };
        self.ranges.iter().any(|r| {
            r.kind.is_write()
                && matches!(r.anchor, MemAnchor::ArgPtr { slot: s, .. } if s == slot)
                && r.overlaps_interval(offset, hi)
        })
    }

    /// Point-wise union of two `ModRefSummary` values (sound over-approximation).
    pub fn union(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.unknown_mem_ref |= other.unknown_mem_ref;
        out.unknown_mem_mod |= other.unknown_mem_mod;
        out.reads_caller_stack |= other.reads_caller_stack;
        for &site in &other.barrier_sites {
            if !out.barrier_sites.contains(&site) {
                out.barrier_sites.push(site);
            }
        }
        if out.reason.is_none() {
            out.reason = other.reason.clone();
        }
        let fallback = other.barrier_sites.first().copied().unwrap_or(0);
        for range in &other.ranges {
            out.record_range(range.clone(), fallback);
        }
        out.normalize(fallback);
        out
    }

    /// Synchronize legacy `SummaryMemory` from this `ModRefSummary`.
    pub fn to_summary_memory(
        &self,
        pe: bool,
        span_of: impl Fn(u64) -> Option<Span>,
    ) -> SummaryMemory {
        if self.unknown_mem_mod || self.unknown_mem_ref {
            return SummaryMemory::unknown_barrier(
                self.barrier_sites.clone(),
                self.reason
                    .clone()
                    .unwrap_or_else(|| "Unproven memory effect".into()),
            );
        }
        if self.ranges.is_empty() {
            return SummaryMemory::none();
        }
        let mut effects = Vec::new();
        for range in &self.ranges {
            let directions: &[&str] = match range.kind {
                ModRefKind::Ref => &["read"],
                ModRefKind::Mod => &["write"],
                ModRefKind::ModRef => &["read", "write"],
            };
            let width_bytes = range.offset_hi.saturating_sub(range.offset_lo).max(0);
            let width_bits = width_bytes.saturating_mul(8).min(255) as u8;
            let site = range.sites.first().copied().unwrap_or(0);
            let site_span = span_of(site).unwrap_or(Span {
                va: site,
                file: 0,
                len: 0,
            });
            for &direction in directions {
                match range.anchor {
                    MemAnchor::ArgPtr { slot, arg_pos } => {
                        effects.push(SummaryMemoryEffect {
                            direction: direction.into(),
                            base_register: display::slot(Slot(slot)).into(),
                            base_slot: slot,
                            argument_position: arg_pos.or_else(|| abi_argument_position(slot, pe)),
                            offset: range.offset_lo,
                            width_bits,
                            site,
                            site_span,
                            verified: range.exact,
                        });
                    }
                    MemAnchor::Global { va } => {
                        effects.push(SummaryMemoryEffect {
                            direction: direction.into(),
                            base_register: format!("global_{va:#x}"),
                            base_slot: u8::MAX,
                            argument_position: None,
                            offset: range.offset_lo,
                            width_bits,
                            site,
                            site_span,
                            verified: range.exact,
                        });
                    }
                }
            }
        }
        SummaryMemory {
            kind: "Proven".into(),
            effects,
            barrier_sites: Vec::new(),
            reason: None,
        }
    }
}

fn merge_sites(dst: &mut Vec<u64>, src: &[u64]) {
    let mut set: BTreeSet<u64> = dst.iter().copied().collect();
    set.extend(src.iter().copied());
    dst.clear();
    dst.extend(set.into_iter().take(MAX_SITES_PER_RANGE));
}
