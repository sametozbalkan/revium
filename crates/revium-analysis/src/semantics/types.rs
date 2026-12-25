//! Conservative type recovery over observed memory accesses, BaseFlow identity,
//! and closed SSA evidence. Preserves competing interpretations and conflicts.

use super::{
    ANALYSIS_VERSION, BaseFlow, CallSummary, Flow, ImportedCallSignature, MemoryAccess, Op, Report,
    Slot, Span, SummaryBudget, SummaryStatus, SummaryStore, address_parts, api_sigs, data_ref,
    display,
    flow::{Exit, Type, Use},
};
use crate::Image;
use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic};
use revium_core::Va;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TYPE_ITERS: usize = 3;
const MAX_FIELD_OFFSET: i64 = 65_536;

const SYSV_ARGS: [(usize, &str); 6] = [
    (1, "rdi"),
    (2, "rsi"),
    (3, "rdx"),
    (4, "rcx"),
    (5, "r8"),
    (6, "r9"),
];

const WIN64_ARGS: [(usize, &str); 4] = [(1, "rcx"), (2, "rdx"), (3, "r8"), (4, "r9")];

fn default_observed_provenance() -> String {
    "observed".into()
}

/// Analyst-visible type recovery report for one analyzed root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeReport {
    pub root: u64,
    pub abi: String,
    pub flow_scope: String,
    pub signature: SignatureProposal,
    pub layouts: Vec<LayoutProposal>,
    pub excluded_sites: Vec<ExcludedSite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analyst_decisions: Vec<AnalystTypeDecision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<StringProposal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<GlobalProposal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported_signatures: Vec<ImportedCallSignature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_propagation: Option<SummaryPropagationStats>,
}

/// Verified read-only null-terminated C-string proposal (R4.18.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringProposal {
    pub target_va: u64,
    pub file_offset: u64,
    pub backing: String,
    pub read_only: bool,
    pub terminated: bool,
    pub byte_len: u32,
    pub value: String,
    pub proposed_type: String,
    pub provenance: String,
    pub referring_sites: Vec<u64>,
}

/// Backing-aware global variable proposal over `.rodata`, `.data`, or `.bss` (R4.18.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalProposal {
    pub target_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    pub backing: String,
    pub read_only: bool,
    pub proposed_type: String,
    pub bits: u32,
    pub actions: Vec<String>,
    pub referring_sites: Vec<u64>,
    pub provenance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<TypeConflict>,
}

/// Convergence metrics for narrowed iterative `SummaryStore -> type_recovery` propagation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryPropagationStats {
    pub iterations: usize,
    pub converged: bool,
    pub summaries_applied: usize,
    pub propagated_fields: usize,
    pub preserved_origins_across_calls: usize,
}

/// Overlay record representing a persisted human choice from the project journal.
/// Never erases inferred observations, alternatives, or conflicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalystTypeDecision {
    pub target: String,
    pub spec: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureProposal {
    pub abi: String,
    pub parameters: Vec<ParameterProposal>,
    pub return_type: String,
    pub return_sites: Vec<u64>,
    pub unknown_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParameterProposal {
    pub slot: usize,
    pub register: String,
    pub proposed_type: String,
    pub alternatives: Vec<String>,
    pub evidence_sites: Vec<u64>,
    pub use_interpretations: Vec<UseInterpretation>,
    pub conflicts: Vec<TypeConflict>,
    pub confidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutProposal {
    pub base_register: String,
    pub abi_param_slot: Option<usize>,
    pub copy_sites: Vec<u64>,
    pub kind_proposals: Vec<LayoutKindProposal>,
    pub fields: Vec<FieldProposal>,
    pub strides: Vec<StrideEvidence>,
    pub conflicts: Vec<TypeConflict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutKindProposal {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_bits: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stride_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_offset: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element_count: Option<u64>,
    pub ambiguous: bool,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldProposal {
    pub offset: i64,
    pub bits: u32,
    pub action: String,
    pub proposed_type: String,
    pub signedness_uses: Vec<UseInterpretation>,
    pub supporting_sites: Vec<u64>,
    pub copy_sites: Vec<u64>,
    pub verified_flow: bool,
    pub conflicts: Vec<TypeConflict>,
    #[serde(default = "default_observed_provenance")]
    pub provenance: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via_call_sites: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrideEvidence {
    pub site: u64,
    pub index_register: String,
    pub scale: u32,
    pub displacement: i64,
    pub bits: u32,
    pub action: String,
    pub verified_flow: bool,
    pub bounds_known: bool,
    pub copy_sites: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseInterpretation {
    pub site: u64,
    pub signed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeConflict {
    pub kind: String,
    pub sites: Vec<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedSite {
    pub site: u64,
    pub reason: String,
    pub stop_site: Option<u64>,
}

#[derive(Default)]
struct FieldAcc {
    read: bool,
    write: bool,
    verified_flow: Option<bool>,
    sites: BTreeSet<u64>,
    copies: BTreeSet<u64>,
    signedness_uses: Vec<UseInterpretation>,
    provenance: Option<&'static str>,
    via_call_sites: BTreeSet<u64>,
}

#[derive(Default)]
struct BaseAcc {
    copies: BTreeSet<u64>,
    fields: BTreeMap<(i64, u32), FieldAcc>,
    strides: Vec<StrideEvidence>,
}

fn format_signed_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-0x{:x}", offset.unsigned_abs())
    } else {
        format!("+0x{offset:x}")
    }
}

fn abi_slot(pe: bool, reg: &str) -> Option<usize> {
    let table: &[(usize, &str)] = if pe { &WIN64_ARGS } else { &SYSV_ARGS };
    table
        .iter()
        .find(|&&(_, name)| name == reg)
        .map(|&(slot, _)| slot)
}

fn decode_signed_hint(bytes: &[u8], va: u64, row: &MemoryAccess) -> Option<(bool, &'static str)> {
    let ins = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE).decode();
    if ins.is_invalid() || ins.len() != bytes.len() {
        return row
            .signed
            .then_some((true, "Signed load observed in memory evidence"));
    }
    match ins.mnemonic() {
        Mnemonic::Movsx | Mnemonic::Movsxd => Some((true, "Sign-extending memory load")),
        Mnemonic::Movzx => Some((false, "Zero-extending memory load")),
        _ => row
            .signed
            .then_some((true, "Signed load observed in memory evidence")),
    }
}

fn format_field_type(bits: u32, uses: &[UseInterpretation]) -> (String, bool) {
    let has_signed = uses.iter().any(|u| u.signed);
    let has_unsigned = uses.iter().any(|u| !u.signed);
    match (has_signed, has_unsigned) {
        (true, true) => (format!("word{bits} (signed/unsigned conflict)"), true),
        (true, false) => (format!("i{bits}"), false),
        (false, true) => (format!("u{bits}"), false),
        (false, false) => (format!("word{bits}"), false),
    }
}

fn combine_action(read: bool, write: bool) -> String {
    match (read, write) {
        (true, true) => "ReadWrite".into(),
        (false, true) => "Write".into(),
        _ => "Read".into(),
    }
}

fn collect_param_uses(
    program: &super::Program,
    reg_name: &str,
) -> (Vec<UseInterpretation>, Vec<TypeConflict>) {
    let mut uses = Vec::new();
    for node in &program.nodes {
        for assign in &node.body {
            // Do not attribute field-value signedness (e.g. SignedField / NarrowField)
            // to the pointer register serving solely as the memory base operand.
            if let Some((Use::Input(base), _, _)) = assign.expr.field()
                && display::slot(base) == reg_name
            {
                continue;
            }
            let mut mentions = false;
            assign.expr.map(|v| {
                if let Use::Input(slot) = v
                    && display::slot(slot) == reg_name
                {
                    mentions = true;
                }
            });
            if !mentions {
                continue;
            }
            if let Some(ev) = program.type_evidence(assign.source.va) {
                let lower = ev.to_ascii_lowercase();
                if lower.contains("unsigned") {
                    uses.push(UseInterpretation {
                        site: assign.source.va,
                        signed: false,
                        detail: ev.into(),
                    });
                } else if lower.contains("signed") {
                    uses.push(UseInterpretation {
                        site: assign.source.va,
                        signed: true,
                        detail: ev.into(),
                    });
                }
            }
        }
    }
    uses.sort_by_key(|u| (u.site, u.signed));
    uses.dedup();
    let has_signed = uses.iter().any(|u| u.signed);
    let has_unsigned = uses.iter().any(|u| !u.signed);
    let mut conflicts = Vec::new();
    if has_signed && has_unsigned {
        let mut sites: Vec<u64> = uses.iter().map(|u| u.site).collect();
        sites.sort_unstable();
        sites.dedup();
        conflicts.push(TypeConflict {
            kind: "signedness_conflict".into(),
            sites,
            detail: format!("Parameter register {reg_name} has both signed and unsigned uses"),
        });
    }
    (uses, conflicts)
}

fn infer_return(report: &Report) -> (String, Vec<u64>, Option<String>) {
    let Flow::Ready(program) = &report.flow else {
        let reason = match &report.flow {
            Flow::Partial(r) => Some(r.clone()),
            Flow::Ready(_) => None,
        };
        return ("unknown".into(), Vec::new(), reason);
    };
    let ro_strings = data_ref::ro_string_map(&report.data_refs);
    let mut def_map: BTreeMap<usize, &Op<Use>> = BTreeMap::new();
    let mut bindings: BTreeMap<usize, Type> = BTreeMap::new();
    for node in &program.nodes {
        for phi in &node.phis {
            bindings.insert(phi.output.id, phi.output.ty);
        }
        for assign in &node.body {
            def_map.insert(assign.output.id, &assign.expr);
            bindings.insert(assign.output.id, assign.output.ty);
        }
    }
    let resolve_ro_string = |mut id: usize| -> bool {
        for _ in 0..8 {
            match def_map.get(&id) {
                Some(Op::Address64(va)) => return ro_strings.contains_key(va),
                Some(Op::CopyWide(Use::Def(inner)) | Op::Move64(Use::Def(inner))) => {
                    id = *inner;
                }
                _ => return false,
            }
        }
        false
    };
    let mut exits = BTreeSet::new();
    let mut sites = BTreeSet::new();
    for node in &program.nodes {
        if let Exit::Return(val) = node.exit {
            sites.insert(node.end.va);
            let ty = match val {
                Some(Use::Def(id)) => {
                    if resolve_ro_string(id) {
                        "const char *"
                    } else {
                        match bindings.get(&id) {
                            Some(Type::Word32) => "eax word32",
                            Some(Type::Wide64) => "rax word64",
                            Some(Type::Address64) => "rax address64",
                            _ => "unknown",
                        }
                    }
                }
                _ => "unknown",
            };
            exits.insert(ty);
        }
    }
    let ret_sites: Vec<u64> = sites.into_iter().collect();
    if exits.len() == 1 {
        let ty = *exits.iter().next().unwrap();
        let reason = (ty == "unknown").then(|| "Return value width is unresolved".into());
        (ty.into(), ret_sites, reason)
    } else if exits.is_empty() {
        (
            "unknown".into(),
            ret_sites,
            Some("No proven return site".into()),
        )
    } else {
        (
            "unknown".into(),
            ret_sites,
            Some("Multiple return value shapes across exits".into()),
        )
    }
}

fn collect_strings(report: &Report) -> Vec<StringProposal> {
    struct StrAcc {
        file_offset: u64,
        backing: String,
        byte_len: u32,
        value: String,
        sites: BTreeSet<u64>,
    }
    let mut by_va: BTreeMap<u64, StrAcc> = BTreeMap::new();
    for d in &report.data_refs {
        if d.kind != "ro_string"
            || !d.read_only
            || d.backing != "ro_file"
            || d.terminated != Some(true)
        {
            continue;
        }
        let Some(ref val) = d.string_value else {
            continue;
        };
        let file_offset = d.span.map(|s| s.file).unwrap_or(0);
        let entry = by_va.entry(d.target_va).or_insert_with(|| StrAcc {
            file_offset,
            backing: d.backing.clone(),
            byte_len: d.byte_len.unwrap_or(val.len() as u32),
            value: val.clone(),
            sites: BTreeSet::new(),
        });
        entry.sites.insert(d.site);
    }
    by_va
        .into_iter()
        .map(|(target_va, acc)| StringProposal {
            target_va,
            file_offset: acc.file_offset,
            backing: acc.backing,
            read_only: true,
            terminated: true,
            byte_len: acc.byte_len,
            value: acc.value,
            proposed_type: "const char *".into(),
            provenance: "observed".into(),
            referring_sites: acc.sites.into_iter().collect(),
        })
        .collect()
}

fn collect_globals(report: &Report, image: Option<&Image>) -> Vec<GlobalProposal> {
    struct GlobAcc {
        file_offset: Option<u64>,
        backing: String,
        read_only: bool,
        bits: u32,
        distinct_bits: BTreeSet<u32>,
        actions: BTreeSet<String>,
        sites: BTreeSet<u64>,
    }
    let mut by_va: BTreeMap<u64, GlobAcc> = BTreeMap::new();
    for d in &report.data_refs {
        if !matches!(d.kind.as_str(), "ro_data" | "rw_global" | "bss_global") {
            continue;
        }
        let entry = by_va.entry(d.target_va).or_insert_with(|| GlobAcc {
            file_offset: d.span.map(|s| s.file),
            backing: d.backing.clone(),
            read_only: d.read_only,
            bits: d.bits.unwrap_or(0),
            distinct_bits: BTreeSet::new(),
            actions: BTreeSet::new(),
            sites: BTreeSet::new(),
        });
        if entry.file_offset.is_none() {
            entry.file_offset = d.span.map(|s| s.file);
        }
        if let Some(b) = d.bits {
            if b > 0 {
                entry.distinct_bits.insert(b);
            }
            entry.bits = entry.bits.max(b);
        }
        entry.actions.insert(d.access.clone());
        entry.sites.insert(d.site);
    }
    by_va
        .into_iter()
        .map(|(target_va, acc)| {
            let bits = if acc.bits == 0 { 64 } else { acc.bits };
            let proposed_type = match (acc.read_only, acc.bits) {
                (true, 8 | 16 | 32 | 64) => format!("const uint{}_t", acc.bits),
                (false, 8 | 16 | 32 | 64) => format!("uint{}_t", acc.bits),
                (true, _) => "const void *".into(),
                (false, _) => "void *".into(),
            };
            let value_preview =
                if acc.read_only && acc.backing == "ro_file" && matches!(acc.bits, 32 | 64) {
                    let byte_len = (acc.bits / 8) as usize;
                    image.zip(acc.file_offset).and_then(|(img, foff)| {
                        if data_ref::classify_va(img, target_va, byte_len).0
                            != super::DataBacking::RoFile
                        {
                            return None;
                        }
                        match acc.bits {
                            32 => img
                                .bytes
                                .get_slice(foff, 4)
                                .and_then(|b| b.try_into().ok())
                                .map(|arr| format!("{:#x}", u32::from_le_bytes(arr))),
                            64 => img
                                .bytes
                                .get_slice(foff, 8)
                                .and_then(|b| b.try_into().ok())
                                .map(|arr| format!("{:#x}", u64::from_le_bytes(arr))),
                            _ => None,
                        }
                    })
                } else {
                    None
                };
            let referring_sites: Vec<u64> = acc.sites.into_iter().collect();
            let mut conflicts = Vec::new();
            if acc.distinct_bits.len() > 1 {
                let widths: Vec<String> =
                    acc.distinct_bits.iter().map(|b| format!("{b}")).collect();
                conflicts.push(TypeConflict {
                    kind: "width_conflict".into(),
                    sites: referring_sites.clone(),
                    detail: format!(
                        "Global {target_va:#x} observed at multiple widths: {}-bit",
                        widths.join("/")
                    ),
                });
            }
            GlobalProposal {
                target_va,
                file_offset: acc.file_offset,
                backing: acc.backing,
                read_only: acc.read_only,
                proposed_type,
                bits,
                actions: acc.actions.into_iter().collect(),
                referring_sites,
                provenance: "observed".into(),
                value_preview,
                conflicts,
            }
        })
        .collect()
}

fn build_layout(base_register: String, pe: bool, acc: BaseAcc) -> LayoutProposal {
    let mut fields = Vec::new();
    let mut conflicts = Vec::new();

    for ((offset, bits), f) in acc.fields {
        let mut uses = f.signedness_uses;
        uses.sort_by_key(|u| (u.site, u.signed));
        uses.dedup();
        let (proposed_type, signed_conflict) = format_field_type(bits, &uses);
        let supporting_sites: Vec<u64> = f.sites.into_iter().collect();
        let copy_sites: Vec<u64> = f.copies.into_iter().collect();
        let mut field_conflicts = Vec::new();
        if signed_conflict {
            let mut conflict_sites: Vec<u64> = uses.iter().map(|u| u.site).collect();
            conflict_sites.sort_unstable();
            conflict_sites.dedup();
            let c = TypeConflict {
                kind: "signedness_conflict".into(),
                sites: conflict_sites,
                detail: format!(
                    "Field {base_register} {} ({bits}-bit) has both signed and unsigned interpretations",
                    format_signed_offset(offset)
                ),
            };
            field_conflicts.push(c.clone());
            conflicts.push(c);
        }
        fields.push(FieldProposal {
            offset,
            bits,
            action: combine_action(f.read, f.write),
            proposed_type,
            signedness_uses: uses,
            supporting_sites,
            copy_sites,
            verified_flow: f.verified_flow.unwrap_or(false),
            conflicts: field_conflicts,
            provenance: f.provenance.unwrap_or("observed").into(),
            via_call_sites: f.via_call_sites.into_iter().collect(),
        });
    }

    // Detect overlapping field byte ranges across all fields on this base.
    let mut has_overlap = false;
    for i in 0..fields.len() {
        let a_start = fields[i].offset;
        let a_end = a_start + i64::from(fields[i].bits / 8).max(1);
        for j in (i + 1)..fields.len() {
            let b_start = fields[j].offset;
            let b_end = b_start + i64::from(fields[j].bits / 8).max(1);
            if a_start < b_end && b_start < a_end {
                has_overlap = true;
                let mut sites: Vec<u64> = fields[i]
                    .supporting_sites
                    .iter()
                    .chain(&fields[j].supporting_sites)
                    .copied()
                    .collect();
                sites.sort_unstable();
                sites.dedup();
                let conflict = TypeConflict {
                    kind: "overlapping_field".into(),
                    sites,
                    detail: format!(
                        "Accesses at {} ({}-bit) and {} ({}-bit) overlap on {base_register}",
                        format_signed_offset(fields[i].offset),
                        fields[i].bits,
                        format_signed_offset(fields[j].offset),
                        fields[j].bits
                    ),
                };
                fields[i].conflicts.push(conflict.clone());
                fields[j].conflicts.push(conflict.clone());
                conflicts.push(conflict);
            }
        }
    }

    // Build competing layout-kind proposals without forcing a single winner on ambiguity.
    let mut kind_proposals = Vec::new();
    let has_strides = !acc.strides.is_empty();
    let has_fields = !fields.is_empty();

    if has_fields {
        // Check if fixed accesses also fit a uniform-width, uniform-stride array.
        let uniform_array_stride = if fields.len() >= 2 && !has_overlap {
            let bits = fields[0].bits;
            let width_bytes = i64::from(bits / 8);
            let stride = fields[1].offset.saturating_sub(fields[0].offset);
            let all_same_width = fields.iter().all(|f| f.bits == bits);
            let uniform_step = stride >= width_bytes
                && stride > 0
                && fields
                    .windows(2)
                    .all(|w| w[1].offset.saturating_sub(w[0].offset) == stride);
            (all_same_width && uniform_step).then_some((bits, stride as u32, fields[0].offset))
        } else {
            None
        };

        let struct_ambiguous = uniform_array_stride.is_some() || has_strides;
        kind_proposals.push(LayoutKindProposal {
            kind: "struct".into(),
            element_bits: None,
            stride_bytes: None,
            base_offset: None,
            element_count: None,
            ambiguous: struct_ambiguous,
            note: if struct_ambiguous {
                "Observed fixed offsets fit a structure, but competing array evidence exists".into()
            } else {
                "Observed fixed offsets from one proven base".into()
            },
        });

        if let Some((elem_bits, stride_bytes, base_off)) = uniform_array_stride {
            kind_proposals.push(LayoutKindProposal {
                kind: "array".into(),
                element_bits: Some(elem_bits),
                stride_bytes: Some(stride_bytes),
                base_offset: Some(base_off),
                element_count: None,
                ambiguous: true,
                note: "Uniform-width, uniform-stride accesses also fit an array; element count unknown".into(),
            });
            let mut sites: Vec<u64> = fields
                .iter()
                .flat_map(|f| f.supporting_sites.iter().copied())
                .collect();
            sites.sort_unstable();
            sites.dedup();
            conflicts.push(TypeConflict {
                kind: "struct_or_array".into(),
                sites,
                detail: format!(
                    "Uniform {elem_bits}-bit accesses spaced by {stride_bytes} bytes on {base_register} fit both a structure and an array (count unknown)"
                ),
            });
        }
    }

    if has_strides {
        let mut seen = BTreeSet::new();
        for st in &acc.strides {
            if seen.insert((st.bits, st.scale, st.displacement)) {
                kind_proposals.push(LayoutKindProposal {
                    kind: "array".into(),
                    element_bits: Some(st.bits),
                    stride_bytes: Some(st.scale),
                    base_offset: Some(st.displacement),
                    element_count: None,
                    ambiguous: has_fields,
                    note: "Indexed stride evidence; element count and runtime bounds unknown"
                        .into(),
                });
            }
        }
    }

    LayoutProposal {
        abi_param_slot: abi_slot(pe, &base_register),
        base_register,
        copy_sites: acc.copies.into_iter().collect(),
        kind_proposals,
        fields,
        strides: acc.strides,
        conflicts,
    }
}

impl Report {
    /// Recover candidate structures, arrays, pointers, and function signatures
    /// from existing observed memory accesses, BaseFlow identity, and SSA.
    pub fn type_recovery(&self, pe: bool) -> TypeReport {
        let memory = self.memory_accesses();
        let base_flow = self.base_flow(&memory);
        let mut out = self.type_recovery_from(pe, &memory, &base_flow);
        out.strings = collect_strings(self);
        out.globals = collect_globals(self, None);
        out
    }

    /// Recover types using optional verified callee summaries with bounded
    /// fixed-point propagation (`MAX_TYPE_ITERS = 3`).
    pub fn type_recovery_with_summaries(
        &self,
        pe: bool,
        summaries: Option<&SummaryStore>,
    ) -> TypeReport {
        self.type_recovery_inner(pe, None, summaries)
    }

    /// Recover types using image backing context, imported API signatures, and
    /// optional callee summaries (auto-collecting direct callees when omitted).
    pub fn type_recovery_with_context(
        &self,
        image: &Image,
        summaries: Option<&SummaryStore>,
    ) -> TypeReport {
        let pe = image.format() == "PE32+";
        let mut local_store;
        let effective = match summaries {
            Some(s) => s.matches_context(&image.sha256(), pe).then_some(s),
            None => {
                local_store = SummaryStore::new(image.sha256(), pe);
                let _ = image.analyze_interprocedural_with_store(
                    Some(Va(self.graph.root)),
                    SummaryBudget::default(),
                    &mut local_store,
                );
                Some(&local_store)
            }
        };
        self.type_recovery_inner(pe, Some(image), effective)
    }

    fn type_recovery_inner(
        &self,
        pe: bool,
        image: Option<&Image>,
        summaries: Option<&SummaryStore>,
    ) -> TypeReport {
        let memory = self.memory_accesses();
        let abi = if pe { "win64" } else { "sysv_amd64" };
        let verified_map: BTreeMap<u64, CallSummary> = summaries
            .map(|store| {
                store
                    .entries()
                    .iter()
                    .filter(|(_, s)| {
                        s.status == SummaryStatus::Verified
                            && s.abi == abi
                            && s.analysis_version == ANALYSIS_VERSION
                            && s.rsp_delta == Some(0)
                    })
                    .map(|(&va, s)| (va, s.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let (base_flow, prop_fields, prop_stats) = if verified_map.is_empty() {
            (self.base_flow(&memory), BTreeMap::new(), None)
        } else {
            let baseline = self.base_flow(&memory);
            let direct_calls: Vec<(u64, u64)> = self
                .graph
                .lines
                .iter()
                .filter_map(|(&va, line)| {
                    let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
                    (ins.code() == Code::Call_rel32_64).then(|| (va, ins.near_branch_target()))
                })
                .collect();

            struct PropFieldAcc {
                read: bool,
                write: bool,
                via_call_sites: BTreeSet<u64>,
                copy_sites: BTreeSet<u64>,
                supporting_sites: BTreeSet<u64>,
            }
            let mut prop: BTreeMap<(u8, i64, u32), PropFieldAcc> = BTreeMap::new();
            let mut applied_call_sites: BTreeSet<u64> = BTreeSet::new();
            let (bf_map, call_origins) =
                self.base_flow_with_call_origins(&memory, Some(&verified_map), Some(abi));
            let preserved_origins_across_calls = bf_map
                .iter()
                .filter(|(site, bf)| {
                    bf.origin.is_some()
                        && baseline.get(site).is_some_and(|base| base.origin.is_none())
                })
                .count();

            for &(call_va, callee_va) in &direct_calls {
                let Some(summary) = verified_map.get(&callee_va) else {
                    continue;
                };
                if summary.memory.kind != "Proven" {
                    continue;
                }
                let Some(snap) = call_origins.get(&call_va) else {
                    continue;
                };
                for eff in &summary.memory.effects {
                    if !eff.verified
                        || !matches!(eff.width_bits, 8 | 16 | 32 | 64)
                        || !(-MAX_FIELD_OFFSET..=MAX_FIELD_OFFSET).contains(&eff.offset)
                    {
                        continue;
                    }
                    let Some(co) = snap.origins.get(&eff.base_slot) else {
                        continue;
                    };
                    if co.origin_reg == 4 {
                        continue;
                    }
                    // Refuse to propagate a callee memory effect across an active
                    // unknown write barrier or potentially aliasing store at `call_va`.
                    if snap.has_alias_barrier(co.origin_reg, eff.offset, eff.width_bits) {
                        continue;
                    }
                    let key = (co.origin_reg, eff.offset, u32::from(eff.width_bits));
                    let entry = prop.entry(key).or_insert_with(|| PropFieldAcc {
                        read: false,
                        write: false,
                        via_call_sites: BTreeSet::new(),
                        copy_sites: BTreeSet::new(),
                        supporting_sites: BTreeSet::new(),
                    });
                    match eff.direction.as_str() {
                        "write" => entry.write = true,
                        "read_write" => {
                            entry.read = true;
                            entry.write = true;
                        }
                        _ => entry.read = true,
                    }
                    entry.via_call_sites.insert(call_va);
                    entry.copy_sites.extend(co.copies.iter().copied());
                    entry.supporting_sites.insert(eff.site);
                    applied_call_sites.insert(call_va);
                }
            }

            let stats = (!applied_call_sites.is_empty() || preserved_origins_across_calls > 0)
                .then_some(SummaryPropagationStats {
                    iterations: 1.min(MAX_TYPE_ITERS),
                    converged: true,
                    summaries_applied: applied_call_sites.len(),
                    propagated_fields: prop.len(),
                    preserved_origins_across_calls,
                });
            type PropagatedFieldEntry = (bool, bool, Vec<u64>, Vec<u64>, Vec<u64>);
            type PropagatedFieldMap = BTreeMap<(u8, i64, u32), PropagatedFieldEntry>;
            let normalized: PropagatedFieldMap = prop
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        (
                            v.read,
                            v.write,
                            v.via_call_sites.into_iter().collect(),
                            v.copy_sites.into_iter().collect(),
                            v.supporting_sites.into_iter().collect(),
                        ),
                    )
                })
                .collect();
            (bf_map, normalized, stats)
        };

        let mut report_types =
            self.type_recovery_from_with_propagated(pe, &memory, &base_flow, &prop_fields);
        report_types.strings = collect_strings(self);
        report_types.globals = collect_globals(self, image);
        report_types.imported_signatures = api_sigs::collect_imported_signatures(self, image, pe);
        report_types.summary_propagation = prop_stats;
        report_types
    }

    /// Reuse precomputed memory accesses and BaseFlow maps when available.
    pub fn type_recovery_from(
        &self,
        pe: bool,
        memory: &[MemoryAccess],
        base_flow: &BTreeMap<u64, BaseFlow>,
    ) -> TypeReport {
        self.type_recovery_from_with_propagated(pe, memory, base_flow, &BTreeMap::new())
    }

    #[allow(clippy::type_complexity)]
    fn type_recovery_from_with_propagated(
        &self,
        pe: bool,
        memory: &[MemoryAccess],
        base_flow: &BTreeMap<u64, BaseFlow>,
        propagated: &BTreeMap<(u8, i64, u32), (bool, bool, Vec<u64>, Vec<u64>, Vec<u64>)>,
    ) -> TypeReport {
        let abi = if pe { "win64" } else { "sysv_amd64" };
        let flow_scope = match &self.flow {
            Flow::Ready(_) => "closed_flow",
            Flow::Partial(_) => "partial",
        };

        let mut bases: BTreeMap<String, BaseAcc> = BTreeMap::new();
        let mut excluded_sites = Vec::new();

        for row in memory {
            if matches!(row.kind.as_str(), "Stack" | "Static" | "Table" | "Global") {
                continue;
            }
            let Some(bf) = base_flow.get(&row.site) else {
                excluded_sites.push(ExcludedSite {
                    site: row.site,
                    reason: "Missing base flow record".into(),
                    stop_site: Some(row.site),
                });
                continue;
            };
            let Some(origin) = bf.origin.as_ref() else {
                excluded_sites.push(ExcludedSite {
                    site: row.site,
                    reason: bf
                        .stop
                        .clone()
                        .unwrap_or_else(|| "Unresolved base register".into()),
                    stop_site: bf.stop_site,
                });
                continue;
            };
            if origin == "rsp" {
                continue;
            }
            let Some(line) = self.graph.lines.get(&row.site) else {
                continue;
            };
            let Some(parts) = address_parts(line) else {
                excluded_sites.push(ExcludedSite {
                    site: row.site,
                    reason: "Address components unavailable".into(),
                    stop_site: Some(row.site),
                });
                continue;
            };
            if parts.segment.is_some() {
                excluded_sites.push(ExcludedSite {
                    site: row.site,
                    reason: "Segment-relative access is outside object layouts".into(),
                    stop_site: Some(row.site),
                });
                continue;
            }

            let acc = bases.entry(origin.clone()).or_default();
            acc.copies.extend(bf.copies.iter().copied());

            if let Some(index_reg) = parts.index {
                acc.strides.push(StrideEvidence {
                    site: row.site,
                    index_register: index_reg,
                    scale: parts.scale,
                    displacement: parts.displacement,
                    bits: row.bits,
                    action: row.action.clone(),
                    verified_flow: row.verified,
                    bounds_known: false,
                    copy_sites: bf.copies.clone(),
                });
                continue;
            }

            let offset = parts.displacement;
            if !(-MAX_FIELD_OFFSET..=MAX_FIELD_OFFSET).contains(&offset) {
                excluded_sites.push(ExcludedSite {
                    site: row.site,
                    reason: "Out-of-range displacement".into(),
                    stop_site: Some(row.site),
                });
                continue;
            }

            let field = acc.fields.entry((offset, row.bits)).or_default();
            match row.action.as_str() {
                "Read" => field.read = true,
                "Write" => field.write = true,
                "ReadWrite" => {
                    field.read = true;
                    field.write = true;
                }
                _ => field.read = true,
            }
            field.provenance = Some("observed");
            field.verified_flow = Some(
                field
                    .verified_flow
                    .map_or(row.verified, |prev| prev && row.verified),
            );
            field.sites.insert(row.site);
            field.copies.extend(bf.copies.iter().copied());
            if let Some((signed, detail)) = decode_signed_hint(&line.bytes, row.site, row) {
                field.signedness_uses.push(UseInterpretation {
                    site: row.site,
                    signed,
                    detail: detail.into(),
                });
            }
        }

        // Merge verified callee summary memory effects mapped back to caller entry bases.
        for (&(origin_slot, offset, bits), (read, write, via_calls, copies, sup_sites)) in
            propagated
        {
            let origin_name = display::slot(Slot(origin_slot)).to_owned();
            let acc = bases.entry(origin_name).or_default();
            acc.copies.extend(copies.iter().copied());
            let field = acc.fields.entry((offset, bits)).or_default();
            field.read |= *read;
            field.write |= *write;
            if field.provenance.is_none() {
                // Newly projected exclusively from a verified callee summary.
                field.provenance = Some("summary");
                field.verified_flow = Some(true);
                field.sites.extend(sup_sites.iter().copied());
                field.copies.extend(copies.iter().copied());
            }
            field.via_call_sites.extend(via_calls.iter().copied());
        }

        let layouts: Vec<LayoutProposal> = bases
            .into_iter()
            .map(|(reg, acc)| build_layout(reg, pe, acc))
            .collect();

        // Build ABI parameter proposals without renumbering missing slots.
        let mut params_by_slot: BTreeMap<usize, ParameterProposal> = BTreeMap::new();
        let layout_regs: BTreeSet<&str> =
            layouts.iter().map(|l| l.base_register.as_str()).collect();

        if let Flow::Ready(program) = &self.flow {
            let wide = program.wide_inputs();
            for hint in program.input_hints(pe) {
                let is_ptr = layout_regs.contains(hint.register);
                let is_wide = wide
                    .iter()
                    .any(|&r| display::slot(Slot(r)) == hint.register);
                let (use_interpretations, conflicts) = collect_param_uses(program, hint.register);
                let (proposed_type, alternatives) = if is_ptr {
                    ("ptr64?".into(), vec!["word64".into()])
                } else if is_wide {
                    ("word64".into(), vec![])
                } else {
                    let has_s = use_interpretations.iter().any(|u| u.signed);
                    let has_u = use_interpretations.iter().any(|u| !u.signed);
                    match (has_s, has_u) {
                        (true, true) => ("word32".into(), vec!["i32".into(), "u32".into()]),
                        (true, false) => ("i32".into(), vec!["word32".into()]),
                        (false, true) => ("u32".into(), vec!["word32".into()]),
                        (false, false) => ("word32".into(), vec![]),
                    }
                };
                let evidence_sites: Vec<u64> = hint.sites.iter().map(|s: &Span| s.va).collect();
                params_by_slot.insert(
                    hint.position,
                    ParameterProposal {
                        slot: hint.position,
                        register: hint.register.into(),
                        proposed_type,
                        alternatives,
                        evidence_sites,
                        use_interpretations,
                        conflicts,
                        confidence: "closed_flow".into(),
                    },
                );
            }
        }

        // Also surface ABI parameters proven as pointer bases via BaseFlow (e.g. copied
        // bases or indexed strides when closed SSA is partial).
        for layout in &layouts {
            if let Some(slot) = layout.abi_param_slot {
                let mut sites: BTreeSet<u64> = layout.copy_sites.iter().copied().collect();
                for f in &layout.fields {
                    sites.extend(f.supporting_sites.iter().copied());
                }
                for st in &layout.strides {
                    sites.insert(st.site);
                }
                params_by_slot
                    .entry(slot)
                    .and_modify(|p| {
                        if !p.proposed_type.contains("ptr") {
                            p.proposed_type = "ptr64?".into();
                            if !p.alternatives.iter().any(|a| a == "word64") {
                                p.alternatives.push("word64".into());
                            }
                        }
                        let mut merged: BTreeSet<u64> = p.evidence_sites.iter().copied().collect();
                        merged.extend(sites.iter().copied());
                        p.evidence_sites = merged.into_iter().collect();
                    })
                    .or_insert_with(|| ParameterProposal {
                        slot,
                        register: layout.base_register.clone(),
                        proposed_type: "ptr64?".into(),
                        alternatives: vec!["word64".into()],
                        evidence_sites: sites.into_iter().collect(),
                        use_interpretations: Vec::new(),
                        conflicts: Vec::new(),
                        confidence: "base_flow_only".into(),
                    });
            }
        }

        let (return_type, return_sites, unknown_reason) = infer_return(self);
        let signature = SignatureProposal {
            abi: abi.into(),
            parameters: params_by_slot.into_values().collect(),
            return_type,
            return_sites,
            unknown_reason,
        };

        TypeReport {
            root: self.graph.root,
            abi: abi.into(),
            flow_scope: flow_scope.into(),
            signature,
            layouts,
            excluded_sites,
            analyst_decisions: Vec::new(),
            strings: Vec::new(),
            globals: Vec::new(),
            imported_signatures: Vec::new(),
            summary_propagation: None,
        }
    }
}

#[cfg(test)]
mod tests;
