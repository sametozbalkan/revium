//! Source-linked partial pseudocode emitted when whole-function SSA cannot
//! prove a closed region.
use super::{Flow, FlowDiagnostics, StopDiagnostic};
use crate::semantics::{Op, Span, Trace};
use crate::structure::{Block, BoundaryKind, Kind, Structure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

/// Cap emitted partial rows so large (>512-block) functions remain bounded
/// for CLI output, JSON reports, and MCP projections.
pub const MAX_PARTIAL_ROWS: usize = 256;

/// Classification of an unresolved barrier preventing whole-function lifting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialBarrierKind {
    OpaqueInstruction,
    UnresolvedIndirectJump,
    UnresolvedIndirectCall,
    AmbiguousExit,
    DecodeGap,
    RegionBudget,
    Cancelled,
    AnalysisStop,
}

impl PartialBarrierKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::OpaqueInstruction => "opaque_instruction",
            Self::UnresolvedIndirectJump => "unresolved_indirect_jump",
            Self::UnresolvedIndirectCall => "unresolved_indirect_call",
            Self::AmbiguousExit => "ambiguous_exit",
            Self::DecodeGap => "decode_gap",
            Self::RegionBudget => "region_budget",
            Self::Cancelled => "cancelled",
            Self::AnalysisStop => "analysis_stop",
        }
    }
}

/// Structural role of a single row in [`PartialPseudocode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialRowKind {
    BlockHeader,
    ModeledStep,
    Barrier,
    Edge,
    Notice,
}

/// Ownership scope of a single row in [`PartialPseudocode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartialRowScope {
    Root,
    Shared,
    Callee,
    Notice,
}

/// Classify a decoded line/block's owner set relative to the selected `root`.
pub fn scope_for_owners(owners: &Set<u64>, root: u64) -> PartialRowScope {
    if owners.contains(&root) {
        if owners.len() > 1 {
            PartialRowScope::Shared
        } else {
            PartialRowScope::Root
        }
    } else {
        PartialRowScope::Callee
    }
}

/// Exact address (when known) and reason for an unresolved site in a partial region.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedSite {
    pub va: Option<u64>,
    pub kind: PartialBarrierKind,
    pub reason: String,
}

/// Single display row linked to immutable source instruction spans.
///
/// [`PartialRowKind::Notice`] rows carry empty `origins` and [`PartialRowScope::Notice`]
/// so notices are never mistaken for instruction evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialRow {
    pub indent: usize,
    pub text: String,
    pub origins: Vec<Span>,
    pub kind: PartialRowKind,
    pub scope: PartialRowScope,
}

/// Source-linked partial pseudocode produced strictly for `Flow::Partial(_)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialPseudocode {
    pub entry: u64,
    pub total_blocks: usize,
    pub modeled_blocks: usize,
    pub total_instructions: usize,
    pub modeled_instructions: usize,
    pub truncated: bool,
    pub unresolved_sites: Vec<UnresolvedSite>,
    pub rows: Vec<PartialRow>,
}

fn sanitize_text(raw: &str) -> String {
    let cleaned = raw
        .replace("C-like pseudocode", "partial listing")
        .replace("uint32_t sub_", "fn_")
        .replace(['\n', '\r'], " ");
    let trimmed = cleaned.trim();
    if trimmed.len() <= 240 {
        trimmed.to_owned()
    } else {
        let mut end = 237;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

fn is_cancelled_reason(text: &str) -> bool {
    text.to_ascii_lowercase().contains("cancelled")
}

fn is_budget_reason(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("abi call exceeds") {
        return false;
    }
    lower.contains("exceeds")
        || lower.contains("exceeded")
        || lower.contains("budget")
        || lower.contains("region limits")
}

fn classify_stop_kind(text: &str) -> PartialBarrierKind {
    if is_cancelled_reason(text) {
        PartialBarrierKind::Cancelled
    } else if is_budget_reason(text) {
        PartialBarrierKind::RegionBudget
    } else {
        PartialBarrierKind::AnalysisStop
    }
}

fn valid_span(graph: &Structure, va: u64) -> Option<Span> {
    let line = graph.lines.get(&va)?;
    let len = u8::try_from(line.bytes.len()).ok()?;
    (len > 0).then_some(Span {
        va,
        file: line.file,
        len,
    })
}

fn block_header_text(va: u64, scope: PartialRowScope) -> String {
    match scope {
        PartialRowScope::Root => format!("block_{va:x}:"),
        PartialRowScope::Shared => format!("block_{va:x}: /* shared */"),
        PartialRowScope::Callee | PartialRowScope::Notice => {
            format!("block_{va:x}: /* callee */")
        }
    }
}

impl PartialPseudocode {
    /// Derive source-linked partial pseudocode strictly for `Flow::Partial(_)`.
    ///
    /// Returns `None` for `Flow::Ready(_)` or when `graph.lines` is empty.
    ///
    /// Blocks are ordered deterministically with the selected entry block first,
    /// followed by remaining root-owned and shared blocks (ascending VA, retaining
    /// lower-VA back-edges and split `.cold` fragments), followed by callee context
    /// blocks (ascending VA). Known-VA stop diagnostics from `first`, `summary`,
    /// and `abi` are pinned so truncation never drops them, and site-less stops
    /// and truncation notices carry empty `origins` with `PartialRowKind::Notice`
    /// and `PartialRowScope::Notice`.
    pub fn derive(
        graph: &Structure,
        traces: &Map<u64, Trace>,
        flow: &Flow,
        diagnostics: &FlowDiagnostics,
    ) -> Option<Self> {
        let Flow::Partial(reason) = flow else {
            return None;
        };
        if graph.lines.is_empty() {
            return None;
        }
        let entry = graph.root;
        let entry_present = graph.lines.contains_key(&entry);
        let total_blocks = graph.blocks.len();
        let total_instructions = graph.lines.len();

        let mut blocks: Vec<&Block> = graph.blocks.iter().collect();
        blocks.sort_by_key(|b| {
            let tier = if !entry_present || !b.owners.contains(&entry) {
                2u8
            } else if b.start == entry {
                0u8
            } else {
                1u8
            };
            (tier, b.start)
        });

        let mut unresolved_sites: Vec<UnresolvedSite> = Vec::new();
        let mut body_rows: Vec<PartialRow> = Vec::with_capacity(MAX_PARTIAL_ROWS.min(64));
        let mut total_body_rows = 0usize;
        let mut modeled_blocks = 0usize;
        let mut modeled_instructions = 0usize;

        let mut push_body_row = |row: PartialRow| {
            total_body_rows += 1;
            if body_rows.len() < MAX_PARTIAL_ROWS {
                body_rows.push(row);
            }
        };

        for block in blocks {
            let Some(first_span) = valid_span(graph, block.start) else {
                continue;
            };
            let block_scope = if entry_present {
                scope_for_owners(&block.owners, entry)
            } else {
                PartialRowScope::Callee
            };
            push_body_row(PartialRow {
                indent: 0,
                text: block_header_text(block.start, block_scope),
                origins: vec![first_span],
                kind: PartialRowKind::BlockHeader,
                scope: block_scope,
            });

            let trace = traces.get(&block.start);
            let mut step_idx = 0usize;
            let mut block_has_barrier = false;
            let mut block_all_modeled = true;
            let mut block_insn_count = 0usize;
            let mut last_span = first_span;
            let mut last_scope = block_scope;
            let mut emitted_barriers: Set<(u64, PartialBarrierKind)> = Set::new();

            for (&va, line) in graph.lines.range(block.start..=block.last) {
                let Some(span) = valid_span(graph, va) else {
                    continue;
                };
                let row_scope = if entry_present {
                    scope_for_owners(&line.owners, entry)
                } else {
                    PartialRowScope::Callee
                };
                last_span = span;
                last_scope = row_scope;
                block_insn_count += 1;

                let step = trace.and_then(|t| {
                    while let Some(candidate) = t.steps.get(step_idx) {
                        if candidate.source.va < va {
                            step_idx += 1;
                            continue;
                        }
                        if candidate.source.va == va {
                            step_idx += 1;
                            return Some(candidate);
                        }
                        break;
                    }
                    None
                });

                match step {
                    Some(step) if matches!(step.raw, Op::Opaque(_)) => {
                        let Op::Opaque(stop) = step.raw else {
                            unreachable!()
                        };
                        let boundary = graph.boundaries.get(&va);
                        let (kind, detail) = if graph
                            .outgoing(va)
                            .any(|e| e.kind == Kind::Call && e.to.is_none())
                            || boundary
                                .is_some_and(|b| b.provenance.contains("unresolved_indirect_call"))
                        {
                            (
                                PartialBarrierKind::UnresolvedIndirectCall,
                                boundary
                                    .map(|b| b.provenance.as_str())
                                    .unwrap_or("unresolved indirect call")
                                    .to_owned(),
                            )
                        } else if graph
                            .outgoing(va)
                            .any(|e| e.kind == Kind::Jump && e.to.is_none())
                            || boundary
                                .is_some_and(|b| b.provenance.contains("unresolved_indirect_jump"))
                        {
                            (
                                PartialBarrierKind::UnresolvedIndirectJump,
                                boundary
                                    .map(|b| b.provenance.as_str())
                                    .unwrap_or("unresolved indirect jump")
                                    .to_owned(),
                            )
                        } else if boundary.is_some_and(|b| b.kind == BoundaryKind::AmbiguousExit) {
                            (
                                PartialBarrierKind::AmbiguousExit,
                                boundary
                                    .map(|b| b.provenance.as_str())
                                    .unwrap_or("ambiguous exit")
                                    .to_owned(),
                            )
                        } else {
                            (
                                PartialBarrierKind::OpaqueInstruction,
                                format!("{stop:?}: {}", line.text),
                            )
                        };
                        let clean = sanitize_text(&detail);
                        unresolved_sites.push(UnresolvedSite {
                            va: Some(va),
                            kind,
                            reason: clean.clone(),
                        });
                        emitted_barriers.insert((va, kind));
                        push_body_row(PartialRow {
                            indent: 1,
                            text: format!("/* {}: {clean} */", kind.as_str()),
                            origins: vec![span],
                            kind: PartialRowKind::Barrier,
                            scope: row_scope,
                        });
                        block_has_barrier = true;
                        block_all_modeled = false;
                    }
                    Some(step) => {
                        modeled_instructions += 1;
                        let rendered = step.effect();
                        let text = sanitize_text(if rendered.is_empty() {
                            &line.text
                        } else {
                            &rendered
                        });
                        push_body_row(PartialRow {
                            indent: 1,
                            text,
                            origins: vec![step.source],
                            kind: PartialRowKind::ModeledStep,
                            scope: row_scope,
                        });
                    }
                    None => {
                        block_all_modeled = false;
                    }
                }
            }

            for edge in graph.outgoing(block.last) {
                if edge.kind == Kind::Data {
                    continue;
                }
                match edge.to {
                    None => {
                        let boundary = graph.boundaries.get(&block.last);
                        let (kind, detail) = match edge.kind {
                            Kind::Call => (
                                PartialBarrierKind::UnresolvedIndirectCall,
                                boundary
                                    .map(|b| b.provenance.as_str())
                                    .unwrap_or("unresolved indirect call"),
                            ),
                            Kind::Jump => (
                                PartialBarrierKind::UnresolvedIndirectJump,
                                boundary
                                    .map(|b| b.provenance.as_str())
                                    .unwrap_or("unresolved indirect jump"),
                            ),
                            _ => (
                                PartialBarrierKind::AmbiguousExit,
                                boundary
                                    .map(|b| b.provenance.as_str())
                                    .unwrap_or("unresolved outgoing edge"),
                            ),
                        };
                        let clean = sanitize_text(detail);
                        if !unresolved_sites
                            .iter()
                            .any(|s| s.va == Some(block.last) && s.kind == kind)
                        {
                            unresolved_sites.push(UnresolvedSite {
                                va: Some(block.last),
                                kind,
                                reason: clean.clone(),
                            });
                        }
                        // Always emit the unresolved outgoing-edge barrier unless an
                        // identical `(block.last, kind)` barrier was already emitted
                        // during the instruction loop.
                        if emitted_barriers.insert((block.last, kind)) {
                            push_body_row(PartialRow {
                                indent: 1,
                                text: format!("/* {}: {clean} */", kind.as_str()),
                                origins: vec![last_span],
                                kind: PartialRowKind::Barrier,
                                scope: last_scope,
                            });
                        }
                        block_has_barrier = true;
                        block_all_modeled = false;
                    }
                    Some(target) => {
                        if graph.lines.contains_key(&target) {
                            push_body_row(PartialRow {
                                indent: 1,
                                text: format!("/* -> block_{target:x} ({:?}) */", edge.kind),
                                origins: vec![last_span],
                                kind: PartialRowKind::Edge,
                                scope: last_scope,
                            });
                        } else if matches!(
                            edge.kind,
                            Kind::Jump | Kind::Taken | Kind::Next | Kind::Unknown
                        ) {
                            block_has_barrier = true;
                            block_all_modeled = false;
                        }
                    }
                }
            }

            if block_insn_count > 0 && block_all_modeled && !block_has_barrier {
                modeled_blocks += 1;
            }
        }

        // Record decode gaps without placing non-line VAs into row.origins.
        for (&gap_va, gap_reason) in &graph.gaps {
            unresolved_sites.push(UnresolvedSite {
                va: Some(gap_va),
                kind: PartialBarrierKind::DecodeGap,
                reason: sanitize_text(gap_reason),
            });
        }

        let mut leading_rows: Vec<PartialRow> = Vec::new();
        let mut siteless_notices: Vec<PartialRow> = Vec::new();
        let mut seen_siteless: Set<(PartialBarrierKind, String)> = Set::new();
        let push_siteless = |unresolved_sites: &mut Vec<UnresolvedSite>,
                             siteless_notices: &mut Vec<PartialRow>,
                             seen_siteless: &mut Set<(PartialBarrierKind, String)>,
                             kind: PartialBarrierKind,
                             text_reason: String,
                             display: String| {
            unresolved_sites.push(UnresolvedSite {
                va: None,
                kind,
                reason: text_reason.clone(),
            });
            if seen_siteless.insert((kind, text_reason)) {
                siteless_notices.push(PartialRow {
                    indent: 0,
                    text: display,
                    origins: vec![],
                    kind: PartialRowKind::Notice,
                    scope: PartialRowScope::Notice,
                });
            }
        };

        let clean_primary = sanitize_text(reason);
        if !entry_present {
            unresolved_sites.push(UnresolvedSite {
                va: None,
                kind: PartialBarrierKind::AnalysisStop,
                reason: clean_primary.clone(),
            });
            leading_rows.push(PartialRow {
                indent: 0,
                text: format!(
                    "/* notice: selected entry {entry:#x} absent from decoded graph: {clean_primary} */"
                ),
                origins: vec![],
                kind: PartialRowKind::Notice,
                scope: PartialRowScope::Notice,
            });
        }

        let all_stops: Vec<&StopDiagnostic> = [
            diagnostics.first.as_ref(),
            diagnostics.summary.as_ref(),
            diagnostics.abi.as_ref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let all_cancelled =
            !all_stops.is_empty() && all_stops.iter().all(|s| is_cancelled_reason(&s.reason));
        let all_budget =
            !all_stops.is_empty() && all_stops.iter().all(|s| is_budget_reason(&s.reason));
        let had_body_or_gap_unresolved = !unresolved_sites.is_empty();

        // Inspect `first`, `summary`, and `abi` diagnostics independently.
        // Only classify `Cancelled`/`RegionBudget` for the primary stop (or when
        // all stops agree) so secondary fallback diagnostics never pollute the
        // primary stop's `PartialBarrierKind`.
        let mut known_stop_candidates: Vec<(&'static str, u64, PartialBarrierKind, String, Span)> =
            Vec::new();
        let mut seen_gap_notice: Set<(u64, String)> = Set::new();
        let mut saw_cancelled_with_site = false;
        let mut saw_budget_with_site = false;

        for (tag, opt) in [
            ("first", diagnostics.first.as_ref()),
            ("summary", diagnostics.summary.as_ref()),
            ("abi", diagnostics.abi.as_ref()),
        ] {
            let Some(stop) = opt else {
                continue;
            };
            let clean = sanitize_text(&stop.reason);
            let is_primary = tag == "first";
            let kind = if is_primary {
                let k = classify_stop_kind(&stop.reason);
                if (k == PartialBarrierKind::Cancelled
                    && !is_cancelled_reason(reason)
                    && !all_cancelled)
                    || (k == PartialBarrierKind::RegionBudget
                        && !is_budget_reason(reason)
                        && !(!had_body_or_gap_unresolved && all_budget))
                {
                    PartialBarrierKind::AnalysisStop
                } else {
                    k
                }
            } else if all_cancelled {
                PartialBarrierKind::Cancelled
            } else if !had_body_or_gap_unresolved && all_budget {
                PartialBarrierKind::RegionBudget
            } else {
                PartialBarrierKind::AnalysisStop
            };
            if let Some(va) = stop.site {
                if let Some(span) = valid_span(graph, va) {
                    if kind == PartialBarrierKind::Cancelled {
                        saw_cancelled_with_site = true;
                    } else if kind == PartialBarrierKind::RegionBudget {
                        saw_budget_with_site = true;
                    }
                    unresolved_sites.push(UnresolvedSite {
                        va: Some(va),
                        kind,
                        reason: clean.clone(),
                    });
                    known_stop_candidates.push((tag, va, kind, clean, span));
                } else if graph.gaps.contains_key(&va) {
                    unresolved_sites.push(UnresolvedSite {
                        va: Some(va),
                        kind,
                        reason: clean.clone(),
                    });
                    if seen_gap_notice.insert((va, clean.clone())) {
                        siteless_notices.push(PartialRow {
                            indent: 0,
                            text: format!(
                                "/* notice ({tag}, {} at gap {va:#x}): {clean} */",
                                kind.as_str()
                            ),
                            origins: vec![],
                            kind: PartialRowKind::Notice,
                            scope: PartialRowScope::Notice,
                        });
                    }
                } else {
                    push_siteless(
                        &mut unresolved_sites,
                        &mut siteless_notices,
                        &mut seen_siteless,
                        kind,
                        clean.clone(),
                        format!("/* notice ({tag}, {}): {clean} */", kind.as_str()),
                    );
                }
            } else {
                push_siteless(
                    &mut unresolved_sites,
                    &mut siteless_notices,
                    &mut seen_siteless,
                    kind,
                    clean.clone(),
                    format!("/* notice ({tag}, {}): {clean} */", kind.as_str()),
                );
            }
        }

        // Preserve top-level Flow::Partial reason when it denotes a site-less
        // cancellation or budget stop not already captured with a valid site.
        if is_cancelled_reason(reason) && !saw_cancelled_with_site {
            push_siteless(
                &mut unresolved_sites,
                &mut siteless_notices,
                &mut seen_siteless,
                PartialBarrierKind::Cancelled,
                clean_primary.clone(),
                format!("/* notice (cancelled): {clean_primary} */"),
            );
        } else if is_budget_reason(reason) && !saw_budget_with_site {
            push_siteless(
                &mut unresolved_sites,
                &mut siteless_notices,
                &mut seen_siteless,
                PartialBarrierKind::RegionBudget,
                clean_primary.clone(),
                format!("/* notice (region_budget): {clean_primary} */"),
            );
        }

        if unresolved_sites.is_empty() {
            push_siteless(
                &mut unresolved_sites,
                &mut siteless_notices,
                &mut seen_siteless,
                PartialBarrierKind::AnalysisStop,
                clean_primary.clone(),
                format!("/* notice (analysis_stop): {clean_primary} */"),
            );
        }

        // Fixed-point reservation: pin site-less notices, any known-VA stop
        // diagnostic not already cited in the kept body slice, and the
        // truncation notice whenever `kept_body_len < total_body_rows`.
        let mut kept_body_len = body_rows.len();
        let mut pinned_stops: Vec<PartialRow> = Vec::new();
        let mut truncated;

        for _ in 0..(known_stop_candidates.len() + 5) {
            pinned_stops.clear();
            pinned_stops.extend(siteless_notices.iter().cloned());
            let mut pinned_known: Set<(u64, String)> = Set::new();
            for &(tag, va, kind, ref clean, span) in &known_stop_candidates {
                let cited = body_rows[..kept_body_len].iter().any(|r| {
                    r.kind != PartialRowKind::Notice && r.origins.iter().any(|s| s.va == va)
                });
                if !cited && pinned_known.insert((va, clean.clone())) {
                    let scope = if entry_present {
                        graph
                            .lines
                            .get(&va)
                            .map(|l| scope_for_owners(&l.owners, entry))
                            .unwrap_or(PartialRowScope::Callee)
                    } else {
                        PartialRowScope::Callee
                    };
                    pinned_stops.push(PartialRow {
                        indent: 0,
                        text: format!("/* {} ({tag}): {clean} */", kind.as_str()),
                        origins: vec![span],
                        kind: PartialRowKind::Barrier,
                        scope,
                    });
                }
            }
            truncated = kept_body_len < total_body_rows;
            let reserved = leading_rows.len() + pinned_stops.len() + usize::from(truncated);
            let new_kept = body_rows
                .len()
                .min(MAX_PARTIAL_ROWS.saturating_sub(reserved));
            if new_kept == kept_body_len {
                break;
            }
            kept_body_len = new_kept;
        }

        // Defensive cap guarantees rows.len() <= MAX_PARTIAL_ROWS even in extreme cases.
        truncated = kept_body_len < total_body_rows;
        let max_pinned = MAX_PARTIAL_ROWS
            .saturating_sub(leading_rows.len() + kept_body_len + usize::from(truncated));
        if pinned_stops.len() > max_pinned {
            pinned_stops.truncate(max_pinned);
        }

        let mut rows = Vec::with_capacity(
            (leading_rows.len() + kept_body_len + pinned_stops.len() + usize::from(truncated))
                .min(MAX_PARTIAL_ROWS),
        );
        rows.extend(leading_rows);
        rows.extend(body_rows.into_iter().take(kept_body_len));
        rows.extend(pinned_stops);
        if truncated && rows.len() < MAX_PARTIAL_ROWS {
            rows.push(PartialRow {
                indent: 0,
                text: "/* truncated: additional partial rows omitted */".to_owned(),
                origins: vec![],
                kind: PartialRowKind::Notice,
                scope: PartialRowScope::Notice,
            });
        }
        if rows.is_empty() {
            rows.push(PartialRow {
                indent: 0,
                text: format!("/* notice (analysis_stop): {clean_primary} */"),
                origins: vec![],
                kind: PartialRowKind::Notice,
                scope: PartialRowScope::Notice,
            });
        }

        // Deduplicate unresolved sites deterministically by (va, kind, reason)
        // so distinct `first`/`summary`/`abi` stop reasons at the same VA stay visible.
        unresolved_sites.sort_by(|a, b| (a.va, a.kind, &a.reason).cmp(&(b.va, b.kind, &b.reason)));
        unresolved_sites.dedup_by(|a, b| a.va == b.va && a.kind == b.kind && a.reason == b.reason);

        Some(Self {
            entry,
            total_blocks,
            modeled_blocks: modeled_blocks.min(total_blocks),
            total_instructions,
            modeled_instructions: modeled_instructions.min(total_instructions),
            truncated,
            unresolved_sites,
            rows,
        })
    }
}
