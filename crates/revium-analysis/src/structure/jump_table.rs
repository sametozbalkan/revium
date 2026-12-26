//! Verified read-only jump table recovery and byte-level validation.
//!
//! Only read-only tables backed by unique file bytes are accepted.
//! Mutable tables, ambiguous segments, and unbounded dispatches fail closed.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod pattern;
mod verify;

#[cfg(test)]
mod tests;

pub(crate) use pattern::analyze_dispatch_pattern;
#[cfg(test)]
pub(crate) use verify::verify_structure_jump_tables;
pub(crate) use verify::{
    has_side_entry, has_side_entry_for_branch, pe_image_base, recover_jump_table_ctx,
    verify_structure_jump_tables_with_boundaries,
};
#[allow(unused_imports)]
pub(crate) use verify::{recover_jump_table, verify_jump_table_bytes};

pub const MAX_JUMP_TABLE_CASES: usize = 64;
pub const PROV_PIC_REL32: &str = "ro_pic_rel32";
pub const PROV_RVA32: &str = "ro_rva32";
pub const PROV_ABS64: &str = "ro_abs64";

/// Verified read-only indirect jump table recovered from executable code and
/// read-only section bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    pub branch_va: u64,
    pub table_va: u64,
    pub entry_size: u8,
    pub case_count: u32,
    #[serde(default)]
    pub base_key: u32,
    pub default_va: u64,
    pub targets: Vec<u64>,
    pub provenance: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryKind {
    SignedRel32,
    UnsignedRel32,
    Abs64,
}

impl EntryKind {
    pub(crate) fn entry_size(self) -> u8 {
        match self {
            Self::SignedRel32 | Self::UnsignedRel32 => 4,
            Self::Abs64 => 8,
        }
    }
}

/// Result of matching a bounded jump-table dispatch sequence against decoded lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchMatch {
    pub bound_bias_va: Option<u64>,
    pub bound_cmp_va: u64,
    pub bound_jcc_va: u64,
    pub selector_fam: u8,
    /// Pre-bias GPR family when an explicit `sub`/`add`/`lea` bias precedes `cmp`.
    /// Differs from `selector_fam` for `lea dst, [src - bias]`.
    pub pre_bias_fam: Option<u8>,
    pub base_key: u32,
    pub case_count: u32,
    pub default_va: u64,
    pub table_va: u64,
    pub add_base_va: Option<u64>,
    pub entry_kind: EntryKind,
    pub provenance: &'static str,
    pub dispatch_vas: BTreeSet<u64>,
}
