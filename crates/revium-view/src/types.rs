use super::{
    MAX_VIEW, Record, View, addr, format_signed_offset, instruction, native, truncate_text,
};
use revium_analysis::semantics::Report;
use std::collections::BTreeSet;

impl View {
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
}
