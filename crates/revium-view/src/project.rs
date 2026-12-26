use super::{
    MAX_VIEW, Record, Span, View, addr, approx_record_json_bytes, instruction, native,
    stack_memory::{push_stack_memory_records, stack_meta_reserve},
    truncate_text,
};
use anyhow::Result;
use revium_analysis::semantics::{
    Flow, MAX_PARTIAL_ROWS, Op, PartialRowKind, Report, Stop, StopDiagnostic,
};
use std::collections::BTreeSet;

impl View {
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
            if view.records.len() >= 19_998 || emitted_meta_ids.contains(&id) {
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
            if view.records.len() >= 19_998 {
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

    fn project_rows(
        report: &Report,
        snapshot: String,
        revision: i64,
        rows: Option<Vec<revium_analysis::semantics::SourceRow>>,
    ) -> Self {
        Self::project_rows_with_reserve(report, snapshot, revision, rows, 0)
    }

    pub(super) fn project_rows_with_reserve(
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
        let row_limit = 19_998usize.saturating_sub(reserve_extra);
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
}
