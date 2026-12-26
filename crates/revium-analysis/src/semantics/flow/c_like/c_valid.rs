//! Self-contained, syntactically valid C99 emission over a verified `Flow::Ready` `Program`.
//!
//! Emits minimal standard headers, strictly used UB-free `static inline` helpers,
//! `static const char[]` read-only strings, `extern` globals/callees, positional ABI
//! parameter lists (filling skipped intermediate slots), hoisted function-scope
//! locals (eliminating C99 §6.8.1 label-before-declaration and cross-scope errors),
//! and deterministic parallel-copy lowering for SSA phis.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CValidCallee {
    pub name: String,
    pub va: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CValidOutput {
    pub signature: String,
    pub source: String,
    pub rows: Vec<SourceRow>,
    pub helpers: Vec<String>,
    pub callees: Vec<CValidCallee>,
    pub is_reconstruction: bool,
    pub forwarded_tail_call: bool,
    pub return_evidence: ReturnEvidence,
    pub call_evidence: Vec<CallEvidence>,
    pub synthetic_decls: Vec<CValidSyntheticDecl>,
    pub assumptions: Vec<String>,
}

impl Program {
    pub fn c_valid(&self, pe: bool) -> Result<CValidOutput> {
        self.c_valid_with_overlay(pe, &AnalystOverlay::default())
    }

    pub fn c_valid_with_overlay(&self, pe: bool, overlay: &AnalystOverlay) -> Result<CValidOutput> {
        self.validate()?;
        let mut emitter = Emitter::new(self, pe, overlay);
        emitter.emit(self)
    }
}

mod control;
mod helpers;
mod init;
mod render_mem_fp;
mod render_scalar;
#[cfg(test)]
mod tests;
mod tu;
mod types;

use helpers::Helper;
use types::*;

#[derive(Clone)]
struct ParamSpec {
    name: String,
    c_ty: CType,
    decl_ty: String,
    overlay_comment: Option<String>,
    used: bool,
}

#[derive(Clone)]
struct CalleeSpec {
    va: u64,
    name: String,
    original_name: Option<String>,
    provenance: crate::semantics::ir::CallProvenance,
    tail: bool,
    ret_ty: CType,
    params: Vec<CType>,
    noreturn: bool,
}

#[derive(Clone)]
enum StaticTable {
    Bytes(Vec<u8>),
    Words(Vec<u32>),
}

const MAX_C_VALID_STACK_BYTES: i64 = 65_536;

struct Emitter<'a> {
    pe: bool,
    overlay: &'a AnalystOverlay,
    plan: Plan,
    root_va: u64,
    fn_name: String,
    ret_ty: CType,
    params: Vec<ParamSpec>,
    param_by_slot: Map<u8, usize>,
    var_names: Map<usize, String>,
    var_types: Map<usize, CType>,
    var_decl_tys: Map<usize, String>,
    var_comments: Map<usize, String>,
    call_evidence_by_site: Map<u64, CallEvidence>,
    return_evidence: ReturnEvidence,
    call_evidence: Vec<CallEvidence>,
    used_defs: Set<usize>,
    read_defs: Set<usize>,
    live_phis: Set<usize>,
    phi_temps: Map<usize, String>,
    used_phi_temps: Set<usize>,
    helpers: Set<Helper>,
    needs_stdbool: bool,
    needs_stddef: bool,
    needs_string: bool,
    needs_math: bool,
    ro_strings_used: Map<u64, String>,
    globals: Map<u64, CType>,
    static_tables: Map<u64, StaticTable>,
    callees: Map<u64, CalleeSpec>,
    callee_name_by_va: Map<u64, String>,
    self_recursive_va: Option<u64>,
    has_stack_ops: bool,
    has_stack_escape_or_barrier: bool,
    stack_min_off: i64,
    stack_max_off: i64,
    label_targets: Set<u64>,
    rows: Vec<SourceRow>,
    covered_vas: Set<u64>,
}
