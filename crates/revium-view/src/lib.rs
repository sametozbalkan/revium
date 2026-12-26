//! Read-only projection. No project handles, paths, raw bytes, edits or plugin execution.
mod catalog;
mod query;
mod symbols;
use anyhow::{Result, ensure};
pub use catalog::MAX_CATALOG_VIEW_RECORDS;
pub use query::{Session, TOOLS, input_schema};
use revium_analysis::semantics::{
    Flow, InterproceduralReport, MAX_PARTIAL_ROWS, MemoryBarrierKind, MemoryVersionKind, Op,
    PartialRowKind, Report, StackMemoryReport, StackObjectStatus, Stop, StopDiagnostic,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
pub use symbols::MAX_SYMBOL_VIEW_RECORDS;

pub const MAX_VIEW: usize = 8 * 1024 * 1024;
pub const MAX_VIEW_STACK_OBJECTS: usize = 128;
pub const MAX_VIEW_MEMORY_SSA: usize = 128;
pub const MAX_VIEW_MEMORY_BARRIERS: usize = 128;

fn stack_object_status_str(s: StackObjectStatus) -> &'static str {
    match s {
        StackObjectStatus::LocalPromoted => "local_promoted",
        StackObjectStatus::LocalTracked => "local_tracked",
        StackObjectStatus::Escaped => "escaped",
        StackObjectStatus::Overlapping => "overlapping",
        StackObjectStatus::BarrierInvalidated => "barrier_invalidated",
    }
}

fn memory_version_kind_str(k: MemoryVersionKind) -> &'static str {
    match k {
        MemoryVersionKind::LiveIn => "live_in",
        MemoryVersionKind::Store => "store",
        MemoryVersionKind::Rmw => "rmw",
        MemoryVersionKind::ZeroFill => "zero_fill",
        MemoryVersionKind::Phi => "phi",
        MemoryVersionKind::Clobber => "clobber",
    }
}

fn memory_barrier_kind_str(k: MemoryBarrierKind) -> &'static str {
    match k {
        MemoryBarrierKind::EscapeLea => "escape_lea",
        MemoryBarrierKind::EscapeSpCopy => "escape_sp_copy",
        MemoryBarrierKind::UnknownIndex => "unknown_index",
        MemoryBarrierKind::UnknownCall => "unknown_call",
        MemoryBarrierKind::IndirectStore => "indirect_store",
        MemoryBarrierKind::PartialOverlap => "partial_overlap",
        MemoryBarrierKind::UnknownSp => "unknown_sp",
    }
}

fn stack_meta_reserve(sm: Option<&StackMemoryReport>) -> usize {
    let Some(sm) = sm else {
        return 0;
    };
    sm.objects.len().min(MAX_VIEW_STACK_OBJECTS)
        + sm.versions.len().min(MAX_VIEW_MEMORY_SSA)
        + sm.barriers.len().min(MAX_VIEW_MEMORY_BARRIERS)
}

#[allow(clippy::too_many_arguments)]
fn push_stack_memory_records(
    sm: &StackMemoryReport,
    root: u64,
    emitted_insns: &BTreeSet<u64>,
    records: &mut Vec<Record>,
    approx_bytes: &mut usize,
    row_limit: usize,
    byte_limit: usize,
) {
    let root_id = instruction(root);
    let mut emitted_ids: BTreeSet<String> = records.iter().map(|r| r.id.clone()).collect();
    let mut emitted_obj_ids: BTreeSet<String> = BTreeSet::new();
    let mut push = |mut r: Record| -> bool {
        if records.len() >= row_limit || r.id.is_empty() || r.id.len() > 128 {
            return false;
        }
        if r.kind.len() > 32 || emitted_ids.contains(&r.id) {
            return false;
        }
        r.parents.retain(|p| emitted_ids.contains(p));
        if r.parents.is_empty() {
            return false;
        }
        r.text = truncate_text(r.text, 4096);
        let Ok(encoded) = serde_json::to_vec(&r) else {
            return false;
        };
        if encoded.len() > 12_000 || *approx_bytes + encoded.len() + 1 > byte_limit {
            return false;
        }
        *approx_bytes += encoded.len() + 1;
        emitted_ids.insert(r.id.clone());
        records.push(r);
        true
    };

    // 1. Stack objects (prioritize escaped / overlapping / invalidated objects).
    let mut obj_indices: Vec<usize> = (0..sm.objects.len()).collect();
    obj_indices.sort_by_key(|&i| {
        let o = &sm.objects[i];
        let prio = match o.status {
            StackObjectStatus::Escaped => 0u8,
            StackObjectStatus::Overlapping => 1,
            StackObjectStatus::BarrierInvalidated => 2,
            StackObjectStatus::LocalTracked => 3,
            StackObjectStatus::LocalPromoted => 4,
        };
        (prio, o.start, i)
    });
    for idx in obj_indices.into_iter().take(MAX_VIEW_STACK_OBJECTS) {
        let obj = &sm.objects[idx];
        let rec_id = format!("stack_obj:{root:x}:{}", obj.id);
        let va = obj
            .escape_sites
            .first()
            .or_else(|| obj.def_sites.first())
            .or_else(|| obj.read_sites.first())
            .copied()
            .unwrap_or(root);
        let mut parents = Vec::new();
        let mut seen_p = BTreeSet::new();
        for &site in obj
            .escape_sites
            .iter()
            .chain(&obj.def_sites)
            .chain(&obj.read_sites)
        {
            if parents.len() >= 64 {
                break;
            }
            if emitted_insns.contains(&site) {
                let pid = instruction(site);
                if seen_p.insert(pid.clone()) {
                    parents.push(pid);
                }
            }
        }
        if parents.is_empty() && emitted_insns.contains(&root) {
            parents.push(root_id.clone());
        }
        let text = format!(
            "obj={} offset=[{},{}) width={} status={} provenance={} survives={}",
            obj.id,
            obj.start,
            obj.end,
            obj.width_bits,
            stack_object_status_str(obj.status),
            obj.provenance,
            obj.survives_barriers
        );
        if push(native(rec_id, "stack_object", text, va, parents)) {
            emitted_obj_ids.insert(obj.id.clone());
        }
    }

    // 2. Memory SSA versions (prioritize Phi / Clobber / barrier-linked versions).
    let mut ver_indices: Vec<usize> = (0..sm.versions.len()).collect();
    ver_indices.sort_by_key(|&i| {
        let v = &sm.versions[i];
        let prio = match v.kind {
            MemoryVersionKind::Phi => 0u8,
            MemoryVersionKind::Clobber => 1,
            _ if v.has_clobber_incoming || v.barrier_id.is_some() => 2,
            MemoryVersionKind::Store | MemoryVersionKind::Rmw | MemoryVersionKind::ZeroFill => 3,
            MemoryVersionKind::LiveIn => 4,
        };
        (prio, v.id, i)
    });
    for idx in ver_indices.into_iter().take(MAX_VIEW_MEMORY_SSA) {
        let ver = &sm.versions[idx];
        let rec_id = format!("mem_ssa:{root:x}:v{}", ver.id);
        let va = ver.site.unwrap_or(ver.block_va);
        let mut parents = Vec::new();
        if let Some(site) = ver.site
            && emitted_insns.contains(&site)
        {
            parents.push(instruction(site));
        }
        if emitted_obj_ids.contains(&ver.object_id) {
            let oid = format!("stack_obj:{root:x}:{}", ver.object_id);
            if !parents.contains(&oid) {
                parents.push(oid);
            }
        }
        if parents.is_empty() && emitted_insns.contains(&root) {
            parents.push(root_id.clone());
        }
        let text = format!(
            "obj={} v{} kind={} blk=0x{:x} clobber_in={}",
            ver.object_id,
            ver.id,
            memory_version_kind_str(ver.kind),
            ver.block_va,
            ver.has_clobber_incoming
        );
        let _ = push(native(rec_id, "memory_ssa", text, va, parents));
    }

    // 3. Memory barriers.
    for b in sm.barriers.iter().take(MAX_VIEW_MEMORY_BARRIERS) {
        let rec_id = format!("mem_barrier:{root:x}:{}", b.id);
        let mut parents = Vec::new();
        if emitted_insns.contains(&b.site) {
            parents.push(instruction(b.site));
        } else if emitted_insns.contains(&root) {
            parents.push(root_id.clone());
        }
        for obj_id in &b.invalidated_objects {
            if parents.len() >= 64 {
                break;
            }
            if emitted_obj_ids.contains(obj_id) {
                let oid = format!("stack_obj:{root:x}:{obj_id}");
                if !parents.contains(&oid) {
                    parents.push(oid);
                }
            }
        }
        let text = format!(
            "kind={} site=0x{:x} invalidated=[{}] surviving=[{}] detail={}",
            memory_barrier_kind_str(b.kind),
            b.site,
            b.invalidated_objects.join(","),
            b.surviving_objects.join(","),
            b.detail.replace(['\n', '\r'], " ")
        );
        let _ = push(native(rec_id, "memory_barrier", text, b.site, parents));
    }
}
pub fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: String,
    pub kind: String,
    pub text: String,
    pub va: String,
    pub producer: String,
    pub parents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Span {
    pub file: String,
    pub length: u8,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    pub schema: String,
    pub snapshot: String,
    pub revision: String,
    pub root: String,
    pub coverage: String,
    pub records: Vec<Record>,
    pub providers: Vec<String>,
}
fn addr(v: u64) -> String {
    format!("0x{v:x}")
}
fn format_signed_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-0x{:x}", offset.unsigned_abs())
    } else {
        format!("+0x{offset:x}")
    }
}
fn truncate_text(mut text: String, max_len: usize) -> String {
    if text.len() > max_len {
        let mut end = max_len.saturating_sub(3);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}
fn json_escaped_len(s: &str) -> usize {
    s.bytes()
        .map(|b| match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | b'\x08' | b'\x0c' => 2,
            0x00..=0x1f => 6,
            _ => 1,
        })
        .sum()
}
fn approx_record_json_bytes(r: &Record) -> usize {
    let mut n = 128
        + json_escaped_len(&r.id)
        + json_escaped_len(&r.kind)
        + json_escaped_len(&r.text)
        + json_escaped_len(&r.va)
        + json_escaped_len(&r.producer);
    for p in &r.parents {
        n += json_escaped_len(p) + 3;
    }
    if let Some(t) = &r.target {
        n += json_escaped_len(t) + 12;
    }
    if let Some(s) = &r.span {
        n += json_escaped_len(&s.file) + 36;
    }
    n
}
fn instruction(v: u64) -> String {
    format!("insn:{v:x}")
}
fn native(id: String, kind: &str, text: String, va: u64, parents: Vec<String>) -> Record {
    Record {
        id,
        kind: kind.into(),
        text,
        va: addr(va),
        producer: "native".into(),
        parents,
        target: None,
        span: None,
    }
}

impl View {
    /// Counts derive from validated proposal rows, never guest-supplied totals.
    pub fn groups(
        &self,
    ) -> std::collections::BTreeMap<&str, std::collections::BTreeMap<&str, usize>> {
        let mut groups = std::collections::BTreeMap::new();
        for row in self.records.iter().filter(|r| r.kind == "proposal") {
            let counts = groups
                .entry(row.producer.as_str())
                .or_insert_with(std::collections::BTreeMap::new);
            *counts.entry(row.text.as_str()).or_default() += 1;
        }
        groups
    }
    pub fn project(report: &Report, snapshot: String, revision: i64) -> Self {
        Self::project_rows(report, snapshot, revision, None)
    }

    /// Choose a C-like rendering at preparation time. The grant still covers
    /// only a single immutable projection and never triggers analysis.
    pub fn project_c_like(
        report: &Report,
        snapshot: String,
        revision: i64,
        pe: bool,
    ) -> Result<Self> {
        Self::project_c_like_with_overlay(
            report,
            snapshot,
            revision,
            pe,
            &revium_analysis::semantics::AnalystOverlay::default(),
        )
    }

    /// Choose a C-like rendering applying display-only analyst names and type
    /// decisions from the project journal without altering SSA or default views.
    pub fn project_c_like_with_overlay(
        report: &Report,
        snapshot: String,
        revision: i64,
        pe: bool,
        overlay: &revium_analysis::semantics::AnalystOverlay,
    ) -> Result<Self> {
        let rows = match &report.flow {
            Flow::Ready(p) => Some(p.c_like_with_overlay(pe, overlay)?),
            Flow::Partial(_) => None,
        };
        Ok(Self::project_rows(report, snapshot, revision, rows))
    }

    /// Project self-contained valid C99 source rows (`kind = "c_valid"`) for
    /// `Flow::Ready` regions with verified instruction `parents` citations.
    /// On `Flow::Partial`, emits zero `c_valid` records so MCP returns
    /// `UNSUPPORTED` while keeping `instruction` and `partial_pseudocode`.
    pub fn project_c_valid_with_overlay(
        report: &Report,
        snapshot: String,
        revision: i64,
        pe: bool,
        overlay: &revium_analysis::semantics::AnalystOverlay,
    ) -> Result<Self> {
        let cv_opt = match &report.flow {
            Flow::Ready(p) => Some(p.c_valid_with_overlay(pe, overlay)?),
            Flow::Partial(_) => None,
        };
        let extra_meta = cv_opt.as_ref().map_or(0, |cv| {
            1 + cv.synthetic_decls.len() + cv.call_evidence.len()
        });
        let reserve = cv_opt
            .as_ref()
            .map_or(0, |cv| (cv.rows.len() + extra_meta).min(10_000));
        let mut view = Self::project_rows_inner(report, snapshot, revision, None, reserve, false);
        let Some(cv) = cv_opt else {
            return Ok(view);
        };
        let emitted_insns: BTreeSet<String> = view
            .records
            .iter()
            .filter(|r| r.kind == "instruction")
            .map(|r| r.id.clone())
            .collect();
        let mut approx_bytes: usize = 512
            + view
                .records
                .iter()
                .map(|r| serde_json::to_vec(r).map_or(256, |b| b.len() + 1))
                .sum::<usize>();
        let root_id = instruction(report.graph.root);
        let ret_ev = &cv.return_evidence;
        let ret_parents: Vec<String> = if ret_ev.exit_sites.is_empty() {
            vec![root_id.clone()]
        } else {
            ret_ev
                .exit_sites
                .iter()
                .take(16)
                .map(|&va| instruction(va))
                .collect()
        };
        let mut emitted_meta_ids: BTreeSet<String> =
            view.records.iter().map(|r| r.id.clone()).collect();
        let push_meta = |id: String,
                         kind: &str,
                         text: String,
                         va: u64,
                         mut parents: Vec<String>,
                         view: &mut View,
                         approx_bytes: &mut usize,
                         emitted_meta_ids: &mut BTreeSet<String>| {
            if view.records.len() >= 20_000 || emitted_meta_ids.contains(&id) {
                return;
            }
            parents.retain(|p| emitted_insns.contains(p));
            if parents.is_empty() && emitted_insns.contains(&root_id) {
                parents.push(root_id.clone());
            }
            let r = native(id.clone(), kind, truncate_text(text, 4096), va, parents);
            let Ok(encoded) = serde_json::to_vec(&r) else {
                return;
            };
            if encoded.len() > 12_000 || *approx_bytes + encoded.len() + 1 > MAX_VIEW - 1024 {
                return;
            }
            *approx_bytes += encoded.len() + 1;
            emitted_meta_ids.insert(id);
            view.records.push(r);
        };
        push_meta(
            format!("return_contract:{:x}", report.graph.root),
            "return_contract",
            format!(
                "kind={} exit_reg={} consumed_internally={} placeholder={} reconstruction={} tail_forwarded={} detail={}",
                ret_ev.kind.as_str(),
                ret_ev.exit_register.as_deref().unwrap_or("none"),
                ret_ev.exit_def_consumed_internally,
                ret_ev.c99_placeholder_used,
                cv.is_reconstruction,
                cv.forwarded_tail_call,
                ret_ev.detail
            ),
            report.graph.root,
            ret_parents,
            &mut view,
            &mut approx_bytes,
            &mut emitted_meta_ids,
        );

        // 2. Synthetic declaration records (extern callees, globals, renamed stdlib imports).
        for (idx, sd) in cv.synthetic_decls.iter().enumerate() {
            let orig = sd.original_name.as_deref().unwrap_or("none");
            let va_val = sd.va.unwrap_or(report.graph.root);
            push_meta(
                format!("synthetic_decl:{:x}:{idx}", report.graph.root),
                "synthetic_decl",
                format!(
                    "c_name={} original_name={} kind={} provenance={} sig=\"{}\" reason={}",
                    sd.c_name, orig, sd.kind, sd.provenance, sd.assumed_signature, sd.reason
                ),
                va_val,
                vec![root_id.clone()],
                &mut view,
                &mut approx_bytes,
                &mut emitted_meta_ids,
            );
        }

        // 3. Per-call ABI assumption records.
        for (idx, ce) in cv.call_evidence.iter().enumerate() {
            push_meta(
                format!("call_assumption:{:x}:{idx}", ce.site),
                "call_assumption",
                format!(
                    "site={} target={} provenance={} tail={} forwarded_args_unknown={} int_args=[{}] fp_args=[{}] ambig_slots=[{}] fp_ret_src={} mem_unknown={} consumers=[{}]",
                    addr(ce.site),
                    addr(ce.target),
                    ce.provenance,
                    ce.tail,
                    ce.forwarded_args_unknown,
                    ce.observed_int_args.join(","),
                    ce.observed_fp_args.join(","),
                    ce.ambiguous_positional_slots
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    ce.fp_return_source,
                    ce.unknown_memory_effects,
                    ce.observed_return_consumers.join(",")
                ),
                ce.site,
                vec![instruction(ce.site)],
                &mut view,
                &mut approx_bytes,
                &mut emitted_meta_ids,
            );
        }

        // 4. Valid C99 source rows.
        for (i, row) in cv.rows.into_iter().enumerate() {
            if view.records.len() >= 20_000 {
                break;
            }
            let text = truncate_text(row.text, 4096);
            // Cap `parents` so large absorbed-span rows (e.g. closing `}`) never breach
            // the 12,000-byte per-record limit or abort subsequent `c_valid` rows (M13).
            let mut parents = Vec::new();
            let mut parent_bytes = 0usize;
            let parent_budget = 9_500usize.saturating_sub(text.len());
            for s in &row.origins {
                if parents.len() >= 256 {
                    break;
                }
                let pid = instruction(s.va);
                if emitted_insns.contains(&pid) && !parents.contains(&pid) {
                    let cost = pid.len() + 3; // quotes + comma
                    if !parents.is_empty() && parent_bytes + cost > parent_budget {
                        break;
                    }
                    parent_bytes += cost;
                    parents.push(pid);
                }
            }
            if parents.is_empty() && emitted_insns.contains(&root_id) {
                parents.push(root_id.clone());
            }
            let va = row.origins.first().map_or(report.graph.root, |s| s.va);
            let r = native(format!("c_valid:{i}"), "c_valid", text, va, parents);
            let Ok(encoded) = serde_json::to_vec(&r) else {
                continue;
            };
            if encoded.len() > 12_000 || approx_bytes + encoded.len() + 1 > MAX_VIEW - 1024 {
                break;
            }
            approx_bytes += encoded.len() + 1;
            view.records.push(r);
        }
        Ok(view)
    }
    /// Project type recovery findings (signature, layouts, fields, strides,
    /// strings, globals, imported signatures, conflicts, excluded sites, and
    /// optional analyst decisions) as bounded, parent-cited native records.
    pub fn project_types(
        report: &Report,
        snapshot: String,
        revision: i64,
        pe: bool,
        decisions: &[(String, String)],
    ) -> Self {
        let types = report.type_recovery(pe);
        Self::project_type_report(report, &types, snapshot, revision, decisions)
    }

    /// Project a precomputed [`revium_analysis::semantics::TypeReport`]
    /// (for example, from `report.type_recovery_with_context(&image, None)`)
    /// as bounded, parent-cited native records under `MAX_VIEW` and 20,000 rows.
    pub fn project_type_report(
        report: &Report,
        types: &revium_analysis::semantics::TypeReport,
        snapshot: String,
        revision: i64,
        decisions: &[(String, String)],
    ) -> Self {
        let mut reserve = 1usize; // signature
        for lay in &types.layouts {
            reserve += 1 + lay.fields.len() + lay.strides.len() + lay.conflicts.len();
        }
        reserve += types.excluded_sites.len();
        reserve += types.strings.len();
        reserve += types.globals.len();
        reserve += types
            .globals
            .iter()
            .map(|g| g.conflicts.len())
            .sum::<usize>();
        reserve += types.imported_signatures.len();
        reserve += types
            .imported_signatures
            .iter()
            .map(|s| s.conflicts.len())
            .sum::<usize>();
        reserve += decisions.len();
        let reserve = reserve.min(10_000);

        let mut view = Self::project_rows_with_reserve(report, snapshot, revision, None, reserve);
        let has_line = |va: u64| report.graph.lines.contains_key(&va);
        let insn_parents = |sites: &[u64]| -> Vec<String> {
            let mut ids = BTreeSet::new();
            for &va in sites {
                if has_line(va) {
                    ids.insert(instruction(va));
                }
            }
            if ids.is_empty() && has_line(types.root) {
                ids.insert(instruction(types.root));
            }
            ids.into_iter().collect()
        };

        let mut emitted: BTreeSet<String> = view.records.iter().map(|r| r.id.clone()).collect();
        let mut approx_bytes: usize = 512
            + view
                .records
                .iter()
                .map(|r| serde_json::to_vec(r).map_or(256, |b| b.len() + 1))
                .sum::<usize>();
        let mut push_record = |mut r: Record| -> bool {
            if view.records.len() >= 20_000 || r.id.is_empty() || r.id.len() > 128 {
                return false;
            }
            if r.kind.len() > 32 || emitted.contains(&r.id) {
                return false;
            }
            r.parents.retain(|p| emitted.contains(p));
            r.text = truncate_text(r.text, 4096);
            let Ok(encoded) = serde_json::to_vec(&r) else {
                return false;
            };
            if encoded.len() > 12_000 || approx_bytes + encoded.len() + 1 > MAX_VIEW - 1024 {
                return false;
            }
            approx_bytes += encoded.len() + 1;
            emitted.insert(r.id.clone());
            view.records.push(r);
            true
        };

        // 1. Signature record
        let mut sig_sites: Vec<u64> = types
            .signature
            .parameters
            .iter()
            .flat_map(|p| p.evidence_sites.iter().copied())
            .chain(types.signature.return_sites.iter().copied())
            .collect();
        sig_sites.sort_unstable();
        sig_sites.dedup();
        let params_text = if types.signature.parameters.is_empty() {
            "none".to_owned()
        } else {
            types
                .signature
                .parameters
                .iter()
                .map(|p| {
                    format!(
                        "#{} {}:{} ({})",
                        p.slot, p.register, p.proposed_type, p.confidence
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        push_record(native(
            format!("signature:{:x}", types.root),
            "signature",
            format!(
                "{} [{}] fn({}) -> {}",
                types.abi, types.flow_scope, params_text, types.signature.return_type
            ),
            types.root,
            insn_parents(&sig_sites),
        ));

        // 2. Layouts -> Fields / Strides -> Conflicts
        for layout in &types.layouts {
            let layout_id = format!("type_layout:{:x}:{}", types.root, layout.base_register);
            let mut lay_sites: Vec<u64> = layout.copy_sites.clone();
            for f in &layout.fields {
                lay_sites.extend(&f.supporting_sites);
            }
            for st in &layout.strides {
                lay_sites.push(st.site);
            }
            let kinds = layout
                .kind_proposals
                .iter()
                .map(|k| {
                    if let Some(stride) = k.stride_bytes {
                        format!(
                            "{}(stride={},count=unknown{})",
                            k.kind,
                            stride,
                            if k.ambiguous { ",ambiguous" } else { "" }
                        )
                    } else if k.ambiguous {
                        format!("{}(ambiguous)", k.kind)
                    } else {
                        k.kind.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" | ");
            let slot_tag = layout
                .abi_param_slot
                .map_or_else(String::new, |s| format!(" param#{s}"));
            let copy_tag = if layout.copy_sites.is_empty() {
                String::new()
            } else {
                format!(
                    " copies=[{}]",
                    layout
                        .copy_sites
                        .iter()
                        .map(|v| addr(*v))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            };
            push_record(native(
                layout_id.clone(),
                "type_layout",
                format!("base {}{slot_tag}: {kinds}{copy_tag}", layout.base_register),
                types.root,
                insn_parents(&lay_sites),
            ));

            for f in &layout.fields {
                let mut parents = vec![layout_id.clone()];
                let mut field_sites: Vec<u64> = Vec::new();
                field_sites.extend(&f.supporting_sites);
                field_sites.extend(&f.copy_sites);
                if f.provenance == "summary" || !f.via_call_sites.is_empty() {
                    field_sites.extend(&f.via_call_sites);
                }
                for p in insn_parents(&field_sites) {
                    if !parents.contains(&p) {
                        parents.push(p);
                    }
                }
                let flow_tag = if f.verified_flow {
                    "closed_flow"
                } else {
                    "unverified"
                };
                let in_graph_support = f.supporting_sites.iter().copied().find(|&va| has_line(va));
                let site_va = if f.provenance == "summary" {
                    f.via_call_sites
                        .iter()
                        .copied()
                        .find(|&va| has_line(va))
                        .or(in_graph_support)
                        .or_else(|| f.via_call_sites.first().copied())
                        .or_else(|| f.supporting_sites.first().copied())
                        .unwrap_or(types.root)
                } else {
                    in_graph_support
                        .or_else(|| f.supporting_sites.first().copied())
                        .unwrap_or(types.root)
                };
                let (off_id, off_fmt) = if f.offset < 0 {
                    (
                        format!("m{:x}", f.offset.unsigned_abs()),
                        format_signed_offset(f.offset),
                    )
                } else {
                    (format!("{:x}", f.offset), format_signed_offset(f.offset))
                };
                let via_tag = if f.via_call_sites.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", via=[{}]",
                        f.via_call_sites
                            .iter()
                            .map(|v| addr(*v))
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                };
                push_record(native(
                    format!(
                        "type_field:{:x}:{}:{off_id}:{}",
                        types.root, layout.base_register, f.bits
                    ),
                    "type_field",
                    format!(
                        "{}{off_fmt} {} {} ({}, {}, provenance={}{via_tag})",
                        layout.base_register,
                        f.proposed_type,
                        f.action,
                        f.bits,
                        flow_tag,
                        f.provenance
                    ),
                    site_va,
                    parents,
                ));
            }

            for (idx, st) in layout.strides.iter().enumerate() {
                let mut parents = vec![layout_id.clone()];
                for p in insn_parents(&[st.site]) {
                    if !parents.contains(&p) {
                        parents.push(p);
                    }
                }
                push_record(native(
                    format!(
                        "type_stride:{:x}:{}:{idx}",
                        types.root, layout.base_register
                    ),
                    "type_field",
                    format!(
                        "{}+{}*{}{} {} {}-bit (stride, bounds unknown)",
                        layout.base_register,
                        st.index_register,
                        st.scale,
                        format_signed_offset(st.displacement),
                        st.action,
                        st.bits
                    ),
                    st.site,
                    parents,
                ));
            }

            for (idx, c) in layout.conflicts.iter().enumerate() {
                let mut parents = vec![layout_id.clone()];
                for p in insn_parents(&c.sites) {
                    if !parents.contains(&p) {
                        parents.push(p);
                    }
                }
                let site_va = c.sites.first().copied().unwrap_or(types.root);
                push_record(native(
                    format!(
                        "type_conflict:{:x}:{}:{idx}",
                        types.root, layout.base_register
                    ),
                    "type_conflict",
                    format!("[{}] {}", c.kind, c.detail),
                    site_va,
                    parents,
                ));
            }
        }

        // 3. Verified read-only strings (R4.18.8)
        for s in &types.strings {
            push_record(native(
                format!("type_string:{:x}:{:x}", types.root, s.target_va),
                "type_string",
                format!(
                    "{} {} {:?} (len={}, {}, {}, provenance={})",
                    s.proposed_type,
                    addr(s.target_va),
                    s.value,
                    s.byte_len,
                    s.backing,
                    if s.read_only { "ro" } else { "rw" },
                    s.provenance
                ),
                s.target_va,
                insn_parents(&s.referring_sites),
            ));
        }

        // 4. Backing-aware global proposals (R4.18.8)
        for g in &types.globals {
            let global_id = format!("type_global:{:x}:{:x}", types.root, g.target_va);
            let preview = g
                .value_preview
                .as_deref()
                .map_or_else(String::new, |p| format!(" preview={p}"));
            let pushed = push_record(native(
                global_id.clone(),
                "type_global",
                format!(
                    "{} {} backing={} read_only={} bits={} actions=[{}] provenance={}{preview}",
                    addr(g.target_va),
                    g.proposed_type,
                    g.backing,
                    g.read_only,
                    g.bits,
                    g.actions.join(","),
                    g.provenance
                ),
                g.target_va,
                insn_parents(&g.referring_sites),
            ));
            for (cidx, c) in g.conflicts.iter().enumerate() {
                let mut parents = Vec::new();
                if pushed {
                    parents.push(global_id.clone());
                }
                for p in insn_parents(&c.sites) {
                    if !parents.contains(&p) {
                        parents.push(p);
                    }
                }
                let site_va = c.sites.first().copied().unwrap_or(g.target_va);
                push_record(native(
                    format!(
                        "type_conflict:{:x}:glob:{:x}:{cidx}",
                        types.root, g.target_va
                    ),
                    "type_conflict",
                    format!("[{}] {}", c.kind, c.detail),
                    site_va,
                    parents,
                ));
            }
        }

        // 5. Imported API signatures and non-destructive mismatch conflicts (R4.18.8)
        for sig in &types.imported_signatures {
            let sig_id = format!("imported_sig:{:x}:{:x}", types.root, sig.call_site);
            let lib_part = sig
                .library
                .as_deref()
                .map_or_else(String::new, |l| format!("{l}, "));
            let params = sig
                .parameters
                .iter()
                .map(|p| format!("#{} {}:{}", p.slot, p.register, p.declared_type))
                .collect::<Vec<_>>()
                .join(", ");
            let observed = sig
                .observed_args
                .iter()
                .map(|a| {
                    let detail = if let Some(va) = a.string_va {
                        format!(" str={}", addr(va))
                    } else if let Some(va) = a.global_va {
                        format!(" glob={}", addr(va))
                    } else if let Some(val) = a.constant_value {
                        format!(" val={val}")
                    } else {
                        String::new()
                    };
                    format!(
                        "#{} {}:{} ({}{detail})",
                        a.slot, a.register, a.observed_type, a.provenance
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let pushed = push_record(native(
                sig_id.clone(),
                "imported_sig",
                format!(
                    "{} ({lib_part}provenance={}, {}) fn({}) -> {} observed=[{observed}]",
                    sig.import_name, sig.provenance, sig.abi, params, sig.return_type
                ),
                sig.call_site,
                insn_parents(&[sig.call_site]),
            ));
            for (cidx, c) in sig.conflicts.iter().enumerate() {
                let mut parents = Vec::new();
                if pushed {
                    parents.push(sig_id.clone());
                }
                let mut site_list = vec![sig.call_site];
                site_list.extend(&c.sites);
                for p in insn_parents(&site_list) {
                    if !parents.contains(&p) {
                        parents.push(p);
                    }
                }
                let site_va = c.sites.first().copied().unwrap_or(sig.call_site);
                push_record(native(
                    format!(
                        "type_conflict:{:x}:imp:{:x}:{cidx}",
                        types.root, sig.call_site
                    ),
                    "type_conflict",
                    format!("[{}] {}", c.kind, c.detail),
                    site_va,
                    parents,
                ));
            }
        }

        // 6. Excluded sites
        for (idx, ex) in types.excluded_sites.iter().enumerate() {
            let mut sites = vec![ex.site];
            if let Some(stop) = ex.stop_site {
                sites.push(stop);
            }
            push_record(native(
                format!("type_excluded:{:x}:{idx}", types.root),
                "type_conflict",
                format!("[excluded] {} at {}", ex.reason, addr(ex.site)),
                ex.site,
                insn_parents(&sites),
            ));
        }

        // 7. Optional analyst decisions overlay (never erases inferred proposals/conflicts)
        for (idx, (target, spec)) in decisions.iter().enumerate() {
            push_record(native(
                format!("type_decision:{:x}:{idx}", types.root),
                "type_decision",
                format!("{target} = {spec} (analyst choice; inferred observations retained)"),
                types.root,
                insn_parents(&[types.root]),
            ));
        }

        view
    }

    /// Project interprocedural call summaries, caller↔callee provenance,
    /// proven memory effects, and layered LLIL non-fatal opaque barriers as
    /// bounded, parent-cited native records without altering default R4 views.
    pub fn project_calls(
        report: &Report,
        interprocedural: &InterproceduralReport,
        snapshot: String,
        revision: i64,
    ) -> Self {
        let call_assumptions = match &report.flow {
            Flow::Ready(program) => {
                let is_pe = interprocedural.abi.contains("win");
                program.call_evidence(is_pe)
            }
            Flow::Partial(_) => Vec::new(),
        };
        let mut reserve = 1usize; // llil_summary
        reserve += interprocedural.llil.barriers.len();
        for s in &interprocedural.summaries {
            reserve += 1 + s.memory.effects.len();
        }
        reserve += interprocedural.calls.len();
        reserve += call_assumptions.len();
        let reserve = reserve.min(10_000);

        let mut view = Self::project_rows_with_reserve(report, snapshot, revision, None, reserve);
        let has_line = |va: u64| report.graph.lines.contains_key(&va);
        let insn_parents = |sites: &[u64]| -> Vec<String> {
            let mut ids = BTreeSet::new();
            for &va in sites {
                if has_line(va) {
                    ids.insert(instruction(va));
                }
            }
            if ids.is_empty() && has_line(interprocedural.root) {
                ids.insert(instruction(interprocedural.root));
            }
            ids.into_iter().collect()
        };

        let mut emitted: BTreeSet<String> = view.records.iter().map(|r| r.id.clone()).collect();
        let mut approx_bytes: usize = 512
            + view
                .records
                .iter()
                .map(|r| approx_record_json_bytes(r) + 1)
                .sum::<usize>();
        let mut push_record = |mut r: Record| -> bool {
            if view.records.len() >= 20_000 || r.id.is_empty() || r.id.len() > 128 {
                return false;
            }
            if r.kind.len() > 32 || emitted.contains(&r.id) {
                return false;
            }
            r.parents.retain(|p| emitted.contains(p));
            r.text = truncate_text(r.text, 4096);
            let Ok(encoded) = serde_json::to_vec(&r) else {
                return false;
            };
            if encoded.len() > 12_000 || approx_bytes + encoded.len() + 1 > MAX_VIEW - 1024 {
                return false;
            }
            approx_bytes += encoded.len() + 1;
            emitted.insert(r.id.clone());
            view.records.push(r);
            true
        };

        // 1. Layered LLIL coverage summary and non-fatal opaque barriers
        push_record(native(
            format!("llil_summary:{:x}", interprocedural.root),
            "llil_summary",
            format!(
                "abi={} version={} total={} lifted={} opaque={} continued_after_opaque={}",
                interprocedural.abi,
                interprocedural.analysis_version,
                interprocedural.llil.total_instructions,
                interprocedural.llil.lifted_instructions,
                interprocedural.llil.opaque_instructions,
                interprocedural.llil.continued_after_opaque
            ),
            interprocedural.root,
            insn_parents(&[interprocedural.root]),
        ));

        for (idx, b) in interprocedural.llil.barriers.iter().enumerate() {
            push_record(native(
                format!("llil_barrier:{:x}:{idx}", b.va),
                "llil_barrier",
                format!(
                    "{} ({:?}) clobbers=[{}] flags={} mem_barrier={} fatal={}",
                    b.mnemonic,
                    b.stop,
                    b.clobbered_regs.join(","),
                    b.clobbers_flags,
                    b.memory_barrier,
                    b.fatal_control
                ),
                b.va,
                insn_parents(&[b.va]),
            ));
        }

        // 2. Reusable callee summaries
        let mut emitted_summaries = BTreeSet::new();
        for s in &interprocedural.summaries {
            let mut cite_sites: Vec<u64> = interprocedural
                .calls
                .iter()
                .filter(|c| c.target == Some(s.callee))
                .map(|c| c.site)
                .collect();
            if has_line(s.callee) {
                cite_sites.push(s.callee);
            }
            let summary_id = format!("call_summary:{:x}", s.callee);
            let nested = if s.nested_calls.is_empty() {
                "none".to_owned()
            } else {
                s.nested_calls
                    .iter()
                    .map(|va| addr(*va))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let ret = s.return_value.as_ref().map_or_else(
                || "none".to_owned(),
                |r| format!("{}:{}b", r.register, r.width_bits),
            );
            let pushed = push_record(native(
                summary_id.clone(),
                "call_summary",
                format!(
                    "callee={} status={} ret={} preserved=[{}] clobbers=[{}] mem={} nested=[{}]",
                    addr(s.callee),
                    s.status.as_str(),
                    ret,
                    s.preserved_regs.join(","),
                    s.clobbered_regs.join(","),
                    s.memory.kind,
                    nested
                ),
                s.callee,
                insn_parents(&cite_sites),
            ));
            if pushed {
                emitted_summaries.insert(s.callee);
            }

            for (midx, eff) in s.memory.effects.iter().enumerate() {
                let mut mparents = insn_parents(&cite_sites);
                if pushed {
                    mparents.push(summary_id.clone());
                }
                let off_fmt = if eff.offset < 0 {
                    format!("-0x{:x}", eff.offset.unsigned_abs())
                } else {
                    format!("+0x{:x}", eff.offset)
                };
                push_record(native(
                    format!("call_memory:{:x}:{midx}", s.callee),
                    "call_memory_effect",
                    format!(
                        "{} [{}{}] ({}b) at {} verified={}",
                        eff.direction,
                        eff.base_register,
                        off_fmt,
                        eff.width_bits,
                        addr(eff.site),
                        eff.verified
                    ),
                    eff.site,
                    mparents,
                ));
            }
        }

        // 3. Per-site caller↔callee provenance records (bounded text length)
        for c in &interprocedural.calls {
            let mut sites = vec![c.site];
            for hop in &c.provenance {
                if has_line(hop.va) {
                    sites.push(hop.va);
                }
            }
            let mut parents = insn_parents(&sites);
            if let Some(t) = c.target
                && emitted_summaries.contains(&t)
            {
                parents.push(format!("call_summary:{t:x}"));
            }
            const MAX_INLINE_HOPS: usize = 24;
            let mut hops: Vec<String> = c
                .provenance
                .iter()
                .take(MAX_INLINE_HOPS)
                .map(|h| format!("{}@{}", h.role, addr(h.va)))
                .collect();
            if c.provenance.len() > MAX_INLINE_HOPS {
                hops.push(format!("(+{} more)", c.provenance.len() - MAX_INLINE_HOPS));
            }
            let target_str = c.target.map_or_else(|| "unknown".into(), addr);
            let mut text = format!(
                "site={} target={} status={} verified={} reused={} mem_barrier={} hops=[{}]",
                addr(c.site),
                target_str,
                c.status,
                c.verified,
                c.summary_reused,
                c.memory_barrier,
                hops.join(" -> ")
            );
            if text.len() > 4000 {
                text.truncate(3997);
                text.push_str("...");
            }
            push_record(native(
                format!("call_provenance:{:x}", c.site),
                "call_provenance",
                text,
                c.site,
                parents,
            ));
        }

        // 4. R4.18.14 B call-assumption records derived from Flow::Ready Program.
        for (idx, ce) in call_assumptions.into_iter().enumerate() {
            push_record(native(
                format!("call_assumption:{:x}:{idx}", ce.site),
                "call_assumption",
                format!(
                    "site={} target={} provenance={} tail={} forwarded_args_unknown={} int_args=[{}] fp_args=[{}] ambig_slots=[{}] fp_ret_src={} mem_unknown={} consumers=[{}]",
                    addr(ce.site),
                    addr(ce.target),
                    ce.provenance,
                    ce.tail,
                    ce.forwarded_args_unknown,
                    ce.observed_int_args.join(","),
                    ce.observed_fp_args.join(","),
                    ce.ambiguous_positional_slots
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    ce.fp_return_source,
                    ce.unknown_memory_effects,
                    ce.observed_return_consumers.join(",")
                ),
                ce.site,
                insn_parents(&[ce.site]),
            ));
        }

        view
    }

    fn project_rows(
        report: &Report,
        snapshot: String,
        revision: i64,
        rows: Option<Vec<revium_analysis::semantics::SourceRow>>,
    ) -> Self {
        Self::project_rows_with_reserve(report, snapshot, revision, rows, 0)
    }

    fn project_rows_with_reserve(
        report: &Report,
        snapshot: String,
        revision: i64,
        rows: Option<Vec<revium_analysis::semantics::SourceRow>>,
        reserve_extra: usize,
    ) -> Self {
        Self::project_rows_inner(report, snapshot, revision, rows, reserve_extra, true)
    }

    fn project_rows_inner(
        report: &Report,
        snapshot: String,
        revision: i64,
        rows: Option<Vec<revium_analysis::semantics::SourceRow>>,
        reserve_extra: usize,
        include_pseudocode: bool,
    ) -> Self {
        let graph = &report.graph;
        let valid_pp = match &report.flow {
            Flow::Partial(_) => report
                .partial_pseudocode
                .as_ref()
                .filter(|pp| pp.entry == graph.root),
            Flow::Ready(_) => None,
        };
        let diag_entries: [(&str, Option<&StopDiagnostic>); 3] = match &report.flow {
            Flow::Partial(_) => match &report.diagnostics {
                Some(d) => [
                    ("first", d.first.as_ref()),
                    ("summary", d.summary.as_ref()),
                    ("abi", d.abi.as_ref()),
                ],
                None => [("first", None), ("summary", None), ("abi", None)],
            },
            Flow::Ready(_) => [("first", None), ("summary", None), ("abi", None)],
        };
        let diag_count = diag_entries.iter().filter(|(_, d)| d.is_some()).count();
        let partial_count = valid_pp.map_or(0, |pp| pp.rows.len().min(MAX_PARTIAL_ROWS));
        let reserved_partial = (partial_count + diag_count).min(260);
        let reserved_stack_meta = stack_meta_reserve(report.stack_memory.as_ref());
        let row_limit = 20_000usize.saturating_sub(reserve_extra);
        let non_partial_limit = row_limit
            .saturating_sub(reserved_partial)
            .saturating_sub(reserved_stack_meta);
        let byte_headroom = (if diag_count > 0 || valid_pp.is_some() {
            128 * 1024
        } else {
            0
        }) + (if reserved_stack_meta > 0 {
            128 * 1024
        } else {
            0
        });
        let non_partial_byte_limit = (MAX_VIEW - 1024).saturating_sub(byte_headroom);

        let mut records = vec![];
        let mut approx_non_partial_bytes: usize = 512;
        let mut emitted_insns = BTreeSet::new();
        if graph.lines.len() <= non_partial_limit {
            for (&va, line) in &graph.lines {
                let mut r = native(
                    instruction(va),
                    "instruction",
                    line.text.clone(),
                    va,
                    vec![],
                );
                r.span = Some(Span {
                    file: addr(line.file),
                    length: line.bytes.len() as u8,
                });
                let est = approx_record_json_bytes(&r) + 1;
                if approx_non_partial_bytes + est > non_partial_byte_limit {
                    break;
                }
                approx_non_partial_bytes += est;
                emitted_insns.insert(va);
                records.push(r);
            }
        } else {
            // Preserve every instruction cited by partial_pseudocode/diagnostics first,
            // then emit in ascending VA order so get_listing("instruction") stays sorted.
            let mut cited_vas = BTreeSet::new();
            if let Some(pp) = valid_pp {
                for row in pp.rows.iter().take(MAX_PARTIAL_ROWS) {
                    if row.kind != PartialRowKind::Notice {
                        for origin in &row.origins {
                            if graph.lines.contains_key(&origin.va) {
                                cited_vas.insert(origin.va);
                            }
                        }
                    }
                }
            }
            for (_, diag) in diag_entries {
                if let Some(va) = diag.and_then(|d| d.site)
                    && graph.lines.contains_key(&va)
                {
                    cited_vas.insert(va);
                }
            }
            let mut selected_vas = BTreeSet::new();
            for &va in &cited_vas {
                if selected_vas.len() >= non_partial_limit {
                    break;
                }
                selected_vas.insert(va);
            }
            for &va in graph.lines.keys() {
                if selected_vas.len() >= non_partial_limit {
                    break;
                }
                selected_vas.insert(va);
            }
            for &va in &selected_vas {
                let line = &graph.lines[&va];
                let mut r = native(
                    instruction(va),
                    "instruction",
                    line.text.clone(),
                    va,
                    vec![],
                );
                r.span = Some(Span {
                    file: addr(line.file),
                    length: line.bytes.len() as u8,
                });
                let est = approx_record_json_bytes(&r) + 1;
                if approx_non_partial_bytes + est > non_partial_byte_limit {
                    break;
                }
                approx_non_partial_bytes += est;
                emitted_insns.insert(va);
                records.push(r);
            }
        }
        for (&va, names) in &graph.functions {
            if records.len() >= non_partial_limit {
                break;
            }
            if !emitted_insns.contains(&va) {
                continue;
            }
            let (kind, text) = match names.first() {
                Some(s) => ("symbol", s.clone()),
                None => ("candidate", format!("sub_{va:x}")),
            };
            let r = native(
                format!("function:{va:x}"),
                kind,
                text,
                va,
                vec![instruction(va)],
            );
            let est = approx_record_json_bytes(&r) + 1;
            if approx_non_partial_bytes + est > non_partial_byte_limit {
                break;
            }
            approx_non_partial_bytes += est;
            records.push(r);
        }
        for step in report.traces.values().flat_map(|t| &t.steps) {
            if records.len() >= non_partial_limit {
                break;
            }
            let va = step.source.va;
            if !emitted_insns.contains(&va) {
                continue;
            }
            let (kind, text, span) = match step.raw {
                Op::ReadLe32 { span, bytes } => (
                    "word",
                    format!(
                        "{} (u32 LE file value, unit unknown)",
                        u32::from_le_bytes(bytes)
                    ),
                    Some(span),
                ),
                Op::Opaque(Stop::MissingBytes) => {
                    ("unresolved", "Read lacks four file bytes".into(), None)
                }
                _ => continue,
            };
            let mut r = native(
                format!("read:{va:x}"),
                kind,
                text,
                va,
                vec![instruction(va)],
            );
            if let Some(s) = span {
                r.span = Some(Span {
                    file: addr(s.file),
                    length: s.len,
                });
                r.va = addr(s.va);
            }
            let est = approx_record_json_bytes(&r) + 1;
            if approx_non_partial_bytes + est > non_partial_byte_limit {
                break;
            }
            approx_non_partial_bytes += est;
            records.push(r);
        }
        for (i, edge) in graph.edges.iter().enumerate() {
            if records.len() >= non_partial_limit {
                break;
            }
            if !emitted_insns.contains(&edge.from) {
                continue;
            }
            let mut r = native(
                format!("ref:{i}"),
                "reference",
                format!("{:?}", edge.kind).to_lowercase(),
                edge.from,
                vec![instruction(edge.from)],
            );
            r.target = edge.to.map(addr);
            let est = approx_record_json_bytes(&r) + 1;
            if approx_non_partial_bytes + est > non_partial_byte_limit {
                break;
            }
            approx_non_partial_bytes += est;
            records.push(r);
        }
        if let Some(sm) = report.stack_memory.as_ref() {
            let stack_byte_limit =
                (MAX_VIEW - 1024).saturating_sub(if diag_count > 0 || valid_pp.is_some() {
                    128 * 1024
                } else {
                    0
                });
            push_stack_memory_records(
                sm,
                graph.root,
                &emitted_insns,
                &mut records,
                &mut approx_non_partial_bytes,
                row_limit.saturating_sub(reserved_partial),
                stack_byte_limit,
            );
        }
        let status = match &report.flow {
            Flow::Ready(p) => {
                let c_like = rows.is_some();
                if include_pseudocode {
                    for (i, row) in rows.unwrap_or_else(|| p.rows(true)).into_iter().enumerate() {
                        if records.len() >= row_limit {
                            break;
                        }
                        records.push(native(
                            format!("expr:{i}"),
                            "pseudocode",
                            if c_like {
                                format!("{}{}", "    ".repeat(row.depth), row.text)
                            } else {
                                row.text
                            },
                            row.origins[0].va,
                            row.origins.iter().map(|s| instruction(s.va)).collect(),
                        ));
                    }
                }
                let status = p.loop_kind().map_or_else(
                    || "closed region".to_string(),
                    |kind| format!("{}, termination unknown", kind.to_ascii_lowercase()),
                );
                if c_like {
                    format!("{status}, C-like pseudocode (inferred)")
                } else {
                    status
                }
            }
            Flow::Partial(reason) => {
                let mut approx_bytes: Option<usize> =
                    (diag_count > 0 || valid_pp.is_some()).then_some(approx_non_partial_bytes);
                let mut push_bounded_partial = |r: Record| -> bool {
                    if records.len() >= row_limit {
                        return false;
                    }
                    let Ok(encoded) = serde_json::to_vec(&r) else {
                        return false;
                    };
                    if encoded.len() > 12_000 {
                        return false;
                    }
                    if let Some(bytes) = approx_bytes.as_mut() {
                        if *bytes + encoded.len() + 1 > MAX_VIEW - 1024 {
                            return false;
                        }
                        *bytes += encoded.len() + 1;
                    }
                    records.push(r);
                    true
                };

                for (strategy, diag) in diag_entries {
                    let Some(diag) = diag else {
                        continue;
                    };
                    let (va_str, parents) = match diag.site.filter(|va| emitted_insns.contains(va))
                    {
                        Some(va) => (addr(va), vec![instruction(va)]),
                        None => (String::new(), Vec::new()),
                    };
                    let text = truncate_text(
                        format!("{strategy}: {}", diag.reason.replace(['\n', '\r'], " ")),
                        4096,
                    );
                    let r = Record {
                        id: format!("diag:{strategy}"),
                        kind: "diagnostic".into(),
                        text,
                        va: va_str,
                        producer: "native".into(),
                        parents,
                        target: None,
                        span: None,
                    };
                    if !push_bounded_partial(r) {
                        break;
                    }
                }

                if let Some(pp) = valid_pp {
                    for (i, row) in pp.rows.iter().take(MAX_PARTIAL_ROWS).enumerate() {
                        let text =
                            truncate_text(format!("{}{}", "  ".repeat(row.indent), row.text), 4096);
                        let r = if row.kind == PartialRowKind::Notice {
                            Record {
                                id: format!("partial_notice:{i}"),
                                kind: "partial_notice".into(),
                                text,
                                va: String::new(),
                                producer: "native".into(),
                                parents: Vec::new(),
                                target: None,
                                span: None,
                            }
                        } else {
                            let mut parents = Vec::new();
                            let mut first_valid_va = None;
                            let mut parent_bytes = 0usize;
                            let parent_budget = 9_500usize.saturating_sub(text.len());
                            for origin in &row.origins {
                                if !emitted_insns.contains(&origin.va) {
                                    continue;
                                }
                                if first_valid_va.is_none() {
                                    first_valid_va = Some(origin.va);
                                }
                                if parents.len() >= 256 {
                                    continue;
                                }
                                let pid = instruction(origin.va);
                                if !parents.contains(&pid) {
                                    let cost = pid.len() + 3;
                                    if !parents.is_empty() && parent_bytes + cost > parent_budget {
                                        break;
                                    }
                                    parent_bytes += cost;
                                    parents.push(pid);
                                }
                            }
                            let Some(va) = first_valid_va else {
                                continue;
                            };
                            native(
                                format!("partial:{i}"),
                                "partial_pseudocode",
                                text,
                                va,
                                parents,
                            )
                        };
                        if !push_bounded_partial(r) {
                            break;
                        }
                    }
                }

                let truncated_suffix = if valid_pp.is_some_and(|pp| pp.truncated) {
                    " (truncated)"
                } else {
                    ""
                };
                let mut status = format!("partial: {reason}");
                let max_status = 384usize.saturating_sub(truncated_suffix.len());
                if status.len() > max_status {
                    let mut end = max_status.saturating_sub(3);
                    while end > 0 && !status.is_char_boundary(end) {
                        end -= 1;
                    }
                    status.truncate(end);
                    status.push_str("...");
                }
                status.push_str(truncated_suffix);
                status
            }
        };
        Self {
            schema: "revium.view/1".into(),
            snapshot,
            revision: revision.to_string(),
            root: addr(graph.root),
            coverage: format!(
                "{} / {} modeled, {} gaps, {status}",
                report.covered(),
                graph.lines.len(),
                graph.gaps.len()
            ),
            records,
            providers: vec![],
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_VIEW, "view too large");
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_VIEW, "view too large");
        let v: Self = serde_json::from_slice(bytes)?;
        v.validate()?;
        Ok(v)
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == "revium.view/1"
                && self.snapshot.len() == 64
                && self.snapshot.bytes().all(|b| b.is_ascii_hexdigit())
                && self.revision.parse::<u64>().is_ok(),
            "invalid view"
        );
        ensure!(
            self.records.len() <= 20000
                && self.coverage.len() <= 512
                && self.root.len() <= 18
                && self.providers.len() <= 8
                && self.providers.iter().all(|s| s.len() <= 160),
            "view exceeds limits"
        );
        let mut known = BTreeSet::new();
        let mut proposed = 0;
        let mut stack_objs = 0;
        let mut mem_ssa = 0;
        let mut mem_barriers = 0;
        for r in &self.records {
            if r.kind == "proposal" {
                proposed += 1;
                ensure!(
                    proposed <= 10000
                        && self.providers.contains(&r.producer)
                        && r.parents.len() == 1
                        && matches!(
                            r.text.as_str(),
                            "Symbol-backed candidate"
                                | "Inferred candidate"
                                | "Four-byte field"
                                | "Unresolved read"
                        ),
                    "invalid proposal"
                );
            } else {
                ensure!(r.producer == "native", "unknown producer");
            }
            match r.kind.as_str() {
                "partial_notice" => ensure!(
                    r.va.is_empty() && r.parents.is_empty(),
                    "invalid partial_notice record"
                ),
                "partial_pseudocode" => ensure!(
                    !r.va.is_empty() && !r.parents.is_empty(),
                    "invalid partial_pseudocode record"
                ),
                "diagnostic" if r.va.is_empty() => {
                    ensure!(r.parents.is_empty(), "invalid site-less diagnostic record")
                }
                "stack_object" => {
                    stack_objs += 1;
                    ensure!(
                        stack_objs <= MAX_VIEW_STACK_OBJECTS
                            && !r.va.is_empty()
                            && !r.parents.is_empty()
                            && r.id.starts_with("stack_obj:")
                            && r.text.starts_with("obj="),
                        "invalid stack_object record"
                    );
                }
                "memory_ssa" => {
                    mem_ssa += 1;
                    ensure!(
                        mem_ssa <= MAX_VIEW_MEMORY_SSA
                            && !r.va.is_empty()
                            && !r.parents.is_empty()
                            && r.id.starts_with("mem_ssa:")
                            && r.text.starts_with("obj="),
                        "invalid memory_ssa record"
                    );
                }
                "memory_barrier" => {
                    mem_barriers += 1;
                    ensure!(
                        mem_barriers <= MAX_VIEW_MEMORY_BARRIERS
                            && !r.va.is_empty()
                            && !r.parents.is_empty()
                            && r.id.starts_with("mem_barrier:")
                            && r.text.starts_with("kind="),
                        "invalid memory_barrier record"
                    );
                }
                _ => {}
            }
            ensure!(
                r.parents.iter().all(|p| known.contains(p)) && known.insert(&r.id),
                "invalid citation order or duplicate ID"
            );
            ensure!(
                !r.id.is_empty()
                    && r.id.len() <= 128
                    && r.kind.len() <= 32
                    && r.text.len() <= 4096
                    && r.producer.len() <= 160
                    && r.va.len() <= 18
                    && serde_json::to_vec(r)?.len() <= 12_000,
                "record exceeds limits"
            );
        }
        Ok(())
    }
}
