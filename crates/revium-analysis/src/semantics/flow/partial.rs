//! Source-linked partial pseudocode emitted when whole-function SSA cannot
//! prove a closed region.
use super::{Flow, FlowDiagnostics, StopDiagnostic};
use crate::semantics::{Op, Span, Trace};
use crate::structure::{Block, BoundaryKind, Kind, Structure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap as Map;

/// Cap emitted partial rows so large (>512-block) functions remain bounded
/// for CLI output, JSON reports, and MCP projections.
const MAX_PARTIAL_ROWS: usize = 256;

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
}

/// Exact address and reason for an unresolved site in a partial region.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedSite {
    pub va: u64,
    pub kind: PartialBarrierKind,
    pub reason: String,
}

/// Single display row linked to immutable source instruction spans.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialRow {
    pub indent: usize,
    pub text: String,
    pub origins: Vec<Span>,
    pub kind: PartialRowKind,
}

/// Source-linked partial pseudocode produced strictly for `Flow::Partial(_)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialPseudocode {
    pub entry: u64,
    pub total_blocks: usize,
    pub modeled_blocks: usize,
    pub total_instructions: usize,
    pub modeled_instructions: usize,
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

fn valid_span(graph: &Structure, va: u64) -> Option<Span> {
    let line = graph.lines.get(&va)?;
    let len = u8::try_from(line.bytes.len()).ok()?;
    (len > 0).then_some(Span {
        va,
        file: line.file,
        len,
    })
}

fn first_stop_va(
    graph: &Structure,
    entries: &[(Option<u64>, &str)],
    pred: impl Fn(&str) -> bool,
) -> Option<(u64, String)> {
    entries.iter().find_map(|&(site, text)| {
        if pred(text) {
            let va = site
                .filter(|v| graph.lines.contains_key(v))
                .or_else(|| graph.lines.contains_key(&graph.root).then_some(graph.root))
                .or_else(|| graph.lines.first_key_value().map(|(&v, _)| v))?;
            Some((va, sanitize_text(text)))
        } else {
            None
        }
    })
}

impl PartialPseudocode {
    /// Derive source-linked partial pseudocode strictly for `Flow::Partial(_)`.
    ///
    /// Returns `None` for `Flow::Ready(_)` or when `graph.lines` is empty.
    pub fn derive(
        graph: &Structure,
        traces: &Map<u64, Trace>,
        flow: &Flow,
        diagnostics: &FlowDiagnostics,
    ) -> Option<Self> {
        let Flow::Partial(reason) = flow else {
            return None;
        };
        let fallback_span = valid_span(graph, graph.root).or_else(|| {
            let (&va, line) = graph.lines.first_key_value()?;
            let len = u8::try_from(line.bytes.len()).ok()?;
            (len > 0).then_some(Span {
                va,
                file: line.file,
                len,
            })
        })?;
        let entry = graph.root;
        let total_blocks = graph.blocks.len();
        let total_instructions = graph.lines.len();

        let mut blocks: Vec<&Block> = graph.blocks.iter().collect();
        blocks.sort_by_key(|b| b.start);

        let mut unresolved_sites: Vec<UnresolvedSite> = Vec::new();
        let mut rows: Vec<PartialRow> = Vec::new();
        let mut modeled_blocks = 0usize;
        let mut modeled_instructions = 0usize;
        let mut truncated = false;

        // Reserve slots for trailing barrier/truncation notices so rows never exceed MAX_PARTIAL_ROWS.
        let body_row_cap = MAX_PARTIAL_ROWS.saturating_sub(3);
        let mut push_body_row = |row: PartialRow| {
            if rows.len() < body_row_cap {
                rows.push(row);
            } else {
                truncated = true;
            }
        };

        for block in blocks {
            let Some(first_span) = valid_span(graph, block.start) else {
                continue;
            };
            push_body_row(PartialRow {
                indent: 0,
                text: format!("block_{:x}:", block.start),
                origins: vec![first_span],
                kind: PartialRowKind::BlockHeader,
            });

            let trace = traces.get(&block.start);
            let mut step_idx = 0usize;
            let mut block_has_barrier = false;
            let mut block_all_modeled = true;
            let mut block_insn_count = 0usize;
            let mut last_span = first_span;

            for (&va, line) in graph.lines.range(block.start..=block.last) {
                let Some(span) = valid_span(graph, va) else {
                    continue;
                };
                last_span = span;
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
                            va,
                            kind,
                            reason: clean.clone(),
                        });
                        push_body_row(PartialRow {
                            indent: 1,
                            text: format!("/* {}: {clean} */", kind.as_str()),
                            origins: vec![span],
                            kind: PartialRowKind::Barrier,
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
                            .any(|s| s.va == block.last && s.kind == kind)
                        {
                            unresolved_sites.push(UnresolvedSite {
                                va: block.last,
                                kind,
                                reason: clean.clone(),
                            });
                            if !block_has_barrier {
                                push_body_row(PartialRow {
                                    indent: 1,
                                    text: format!("/* {}: {clean} */", kind.as_str()),
                                    origins: vec![last_span],
                                    kind: PartialRowKind::Barrier,
                                });
                            }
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
                va: gap_va,
                kind: PartialBarrierKind::DecodeGap,
                reason: sanitize_text(gap_reason),
            });
        }

        let primary_entries = [(
            diagnostics.first.as_ref().and_then(|d| d.site),
            reason.as_str(),
        )];
        let all_stops: Vec<(Option<u64>, &str)> = [
            diagnostics.first.as_ref(),
            diagnostics.summary.as_ref(),
            diagnostics.abi.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|s| (s.site, s.reason.as_str()))
        .collect();
        let all_cancelled = !all_stops.is_empty()
            && all_stops
                .iter()
                .all(|&(_, t)| t.to_ascii_lowercase().contains("cancelled"));
        let all_budget =
            !all_stops.is_empty() && all_stops.iter().all(|&(_, t)| is_budget_reason(t));
        let mut has_explicit_stop_row = false;

        if let Some((va, why)) = first_stop_va(graph, &primary_entries, |t| {
            t.to_ascii_lowercase().contains("cancelled")
        })
        .or_else(|| {
            all_cancelled
                .then(|| first_stop_va(graph, &all_stops, |_| true))
                .flatten()
        }) {
            unresolved_sites.push(UnresolvedSite {
                va,
                kind: PartialBarrierKind::Cancelled,
                reason: why.clone(),
            });
            rows.push(PartialRow {
                indent: 0,
                text: format!("/* cancelled: {why} */"),
                origins: vec![valid_span(graph, va).unwrap_or(fallback_span)],
                kind: PartialRowKind::Barrier,
            });
            has_explicit_stop_row = true;
        }

        if let Some((va, why)) =
            first_stop_va(graph, &primary_entries, is_budget_reason).or_else(|| {
                (unresolved_sites.is_empty() && all_budget)
                    .then(|| first_stop_va(graph, &all_stops, is_budget_reason))
                    .flatten()
            })
        {
            unresolved_sites.push(UnresolvedSite {
                va,
                kind: PartialBarrierKind::RegionBudget,
                reason: why.clone(),
            });
            rows.push(PartialRow {
                indent: 0,
                text: format!("/* region_budget: {why} */"),
                origins: vec![valid_span(graph, va).unwrap_or(fallback_span)],
                kind: PartialRowKind::Barrier,
            });
            has_explicit_stop_row = true;
        }

        if truncated && rows.len() < MAX_PARTIAL_ROWS {
            rows.push(PartialRow {
                indent: 0,
                text: "/* truncated: additional partial rows omitted */".to_owned(),
                origins: vec![fallback_span],
                kind: PartialRowKind::Barrier,
            });
        }

        if unresolved_sites.is_empty() {
            let stop_va = first_stop_va(graph, &primary_entries, |_| true)
                .map(|(v, _)| v)
                .unwrap_or(fallback_span.va);
            let why = sanitize_text(
                diagnostics
                    .first
                    .as_ref()
                    .map(|d: &StopDiagnostic| d.reason.as_str())
                    .unwrap_or(reason),
            );
            unresolved_sites.push(UnresolvedSite {
                va: stop_va,
                kind: PartialBarrierKind::AnalysisStop,
                reason: why.clone(),
            });
            if !has_explicit_stop_row && rows.len() < MAX_PARTIAL_ROWS {
                rows.push(PartialRow {
                    indent: 0,
                    text: format!("/* analysis_stop: {why} */"),
                    origins: vec![valid_span(graph, stop_va).unwrap_or(fallback_span)],
                    kind: PartialRowKind::Barrier,
                });
            }
        }

        if rows.is_empty() {
            let first = &unresolved_sites[0];
            rows.push(PartialRow {
                indent: 0,
                text: format!("/* {}: {} */", first.kind.as_str(), first.reason),
                origins: vec![valid_span(graph, first.va).unwrap_or(fallback_span)],
                kind: PartialRowKind::Barrier,
            });
        }

        // Deduplicate unresolved sites deterministically by (va, kind).
        unresolved_sites.sort_by_key(|s| (s.va, s.kind));
        unresolved_sites.dedup_by_key(|s| (s.va, s.kind));

        Some(Self {
            entry,
            total_blocks,
            modeled_blocks: modeled_blocks.min(total_blocks),
            total_instructions,
            modeled_instructions: modeled_instructions.min(total_instructions),
            unresolved_sites,
            rows,
        })
    }
}
