//! Per-block coverage breakdown for partial regions.
//! Keeps modeled instruction counts in sync with `Report::covered`.
use revium_analysis::{
    semantics::{Op, Slot, Stop, Trace},
    structure::{Kind, Structure},
};
use std::collections::BTreeMap;

fn deferred_reason(op: Op<Slot>) -> Option<&'static str> {
    match op {
        Op::DirectCall(_) => Some("direct call needs closed flow"),
        Op::StackInput { .. } => Some("stack input needs closed flow"),
        Op::WriteField32 { .. } | Op::WriteField64 { .. } => Some("field write needs closed flow"),
        Op::Field32 { .. }
        | Op::Field64 { .. }
        | Op::SignedField { .. }
        | Op::NarrowField { .. } => Some("field read needs closed flow"),
        Op::Quotient32(..) | Op::ScaleRemainder(..) => Some("division needs closed flow"),
        _ => None,
    }
}

pub(super) fn stop_reason(stop: Stop) -> &'static str {
    match stop {
        Stop::Unsupported => "unsupported instruction",
        Stop::Prefix => "unsupported instruction prefix",
        Stop::MissingBytes => "missing file bytes for read",
        Stop::UnknownFlags => "unknown zero flag on branch",
        Stop::AmbiguousCode => "overlapping instruction decode",
        Stop::UnknownStack => "stack read without local write",
        Stop::MemoryConflict => "conflicting stack memory access",
        Stop::UnknownRemainder => "untracked division remainder",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OpaqueStop {
    pub va: u64,
    pub stop: Stop,
    pub jumpable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockIssue {
    Opaque(OpaqueStop),
    NeedsClosedFlow {
        va: u64,
        count: usize,
        reason: &'static str,
        jumpable: bool,
    },
    UnresolvedExit {
        va: u64,
        jumpable: bool,
    },
    MissingTrace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BlockCoverage {
    pub start: u64,
    pub last: u64,
    pub modeled: usize,
    pub total: usize,
    pub skipped: usize,
    pub root_owned: bool,
    pub shared: bool,
    pub issue: Option<BlockIssue>,
}

impl BlockCoverage {
    pub(super) fn is_incomplete(&self) -> bool {
        self.modeled < self.total || self.issue.is_some()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RegionCoverage {
    pub modeled: usize,
    pub total: usize,
    pub skipped: usize,
    pub opaque_blocks: usize,
    pub opaque_steps: usize,
    pub deferred_steps: usize,
    pub fully_modeled_blocks: usize,
    pub incomplete_blocks: usize,
    pub gaps: usize,
    pub rows: Vec<BlockCoverage>,
}

impl RegionCoverage {
    pub(super) fn percent(&self) -> usize {
        self.modeled
            .saturating_mul(100)
            .checked_div(self.total)
            .unwrap_or_default()
    }

    pub(super) fn ratio(&self) -> f32 {
        if self.total == 0 {
            0.
        } else {
            (self.modeled as f32 / self.total as f32).clamp(0., 1.)
        }
    }
}

pub(super) fn summarize(graph: &Structure, traces: &BTreeMap<u64, Trace>) -> RegionCoverage {
    let mut rows = Vec::with_capacity(graph.blocks.len());
    let mut modeled = 0;
    let mut total = 0;
    let mut skipped = 0;
    let mut opaque_blocks = 0;
    let mut opaque_steps = 0;
    let mut deferred_steps = 0;
    let mut fully_modeled_blocks = 0;
    let mut incomplete_blocks = 0;

    for block in &graph.blocks {
        let (root_owned, shared) = graph
            .lines
            .get(&block.start)
            .map_or((false, false), |line| {
                (line.owners.contains(&graph.root), line.owners.len() > 1)
            });
        let unresolved_exit = graph
            .outgoing(block.last)
            .any(|edge| edge.kind != Kind::Data && graph.unresolved(edge))
            .then(|| BlockIssue::UnresolvedExit {
                va: block.last,
                jumpable: graph.lines.contains_key(&block.last),
            });

        let row = if let Some(trace) = traces.get(&block.start) {
            let mut block_modeled = 0;
            let mut opaque = None;
            let mut first_deferred = None;
            let mut deferred_in_block = 0;

            for step in &trace.steps {
                if step.raw.modeled(true) {
                    block_modeled += 1;
                } else if let Op::Opaque(stop) = step.raw {
                    opaque_steps += 1;
                    if opaque.is_none() {
                        opaque = Some(OpaqueStop {
                            va: step.source.va,
                            stop,
                            jumpable: graph.lines.contains_key(&step.source.va),
                        });
                    }
                } else if let Some(reason) = deferred_reason(step.raw) {
                    deferred_steps += 1;
                    deferred_in_block += 1;
                    if first_deferred.is_none() {
                        first_deferred = Some((
                            step.source.va,
                            reason,
                            graph.lines.contains_key(&step.source.va),
                        ));
                    }
                }
            }

            if opaque.is_some() {
                opaque_blocks += 1;
            }
            let issue = opaque
                .map(BlockIssue::Opaque)
                .or_else(|| {
                    first_deferred.map(|(va, reason, jumpable)| BlockIssue::NeedsClosedFlow {
                        va,
                        count: deferred_in_block,
                        reason,
                        jumpable,
                    })
                })
                .or(unresolved_exit);

            BlockCoverage {
                start: block.start,
                last: block.last,
                modeled: block_modeled,
                total: trace.steps.len() + trace.skipped,
                skipped: trace.skipped,
                root_owned,
                shared,
                issue,
            }
        } else {
            BlockCoverage {
                start: block.start,
                last: block.last,
                modeled: 0,
                total: graph.lines.range(block.start..=block.last).count(),
                skipped: 0,
                root_owned,
                shared,
                issue: Some(BlockIssue::MissingTrace),
            }
        };

        modeled += row.modeled;
        total += row.total;
        skipped += row.skipped;
        if row.is_incomplete() {
            incomplete_blocks += 1;
        } else {
            fully_modeled_blocks += 1;
        }
        rows.push(row);
    }

    let entry_present = graph.lines.contains_key(&graph.root);
    rows.sort_by_key(|row| {
        let tier = if !entry_present || !row.root_owned {
            2u8
        } else if row.start == graph.root {
            0u8
        } else {
            1u8
        };
        (tier, row.start)
    });

    RegionCoverage {
        modeled,
        total,
        skipped,
        opaque_blocks,
        opaque_steps,
        deferred_steps,
        fully_modeled_blocks,
        incomplete_blocks,
        gaps: graph.gaps.len(),
        rows,
    }
}

pub(super) fn unresolved_exit_reason(graph: &Structure, va: u64) -> Option<String> {
    graph
        .outgoing(va)
        .filter(|edge| edge.kind != Kind::Data && graph.unresolved(edge))
        .find_map(|edge| {
            let target = edge.to?;
            let gap = graph.gaps.get(&target)?;
            Some(format!("missing target {target:#x}: {gap}"))
        })
}

#[cfg(test)]
mod tests {
    use super::super::super::support::preview;
    use super::*;
    use anyhow::Result;
    use revium_analysis::{
        Image,
        semantics::{Flow, Width},
    };

    #[test]
    fn coverage_matches_report_covered_on_elf_and_pe_specimens() -> Result<()> {
        for bytes in [preview::elf_specimen(), preview::pe_specimen()] {
            let report = Image::parse(&bytes)?.explain(None)?;
            assert!(matches!(report.flow, Flow::Partial(_)));
            let root = report.graph.root;
            let summary = summarize(&report.graph, &report.traces);

            assert_eq!(summary.modeled, report.covered());
            assert_eq!(summary.modeled, 4);
            assert_eq!(summary.total, report.graph.lines.len());
            assert_eq!(summary.total, 7);
            assert_eq!(summary.percent(), 57);
            assert_eq!(summary.skipped, 0);
            assert_eq!(summary.opaque_blocks, 2);
            assert_eq!(summary.opaque_steps, 2);
            assert_eq!(summary.deferred_steps, 1);
            assert_eq!(summary.fully_modeled_blocks, 2);
            assert_eq!(summary.incomplete_blocks, 3);
            assert_eq!(summary.gaps, 0);
            assert_eq!(summary.rows.len(), 5);

            assert_eq!(
                summary.rows[0],
                BlockCoverage {
                    start: root,
                    last: root,
                    modeled: 0,
                    total: 1,
                    skipped: 0,
                    root_owned: true,
                    shared: false,
                    issue: Some(BlockIssue::NeedsClosedFlow {
                        va: root,
                        count: 1,
                        reason: "direct call needs closed flow",
                        jumpable: true,
                    }),
                }
            );
            assert_eq!(
                summary.rows[1],
                BlockCoverage {
                    start: root + 5,
                    last: root + 5,
                    modeled: 0,
                    total: 1,
                    skipped: 0,
                    root_owned: true,
                    shared: false,
                    issue: Some(BlockIssue::Opaque(OpaqueStop {
                        va: root + 5,
                        stop: Stop::UnknownFlags,
                        jumpable: true,
                    })),
                }
            );
            assert_eq!(
                summary.rows[2],
                BlockCoverage {
                    start: root + 7,
                    last: root + 7,
                    modeled: 1,
                    total: 1,
                    skipped: 0,
                    root_owned: true,
                    shared: false,
                    issue: None,
                }
            );
            assert_eq!(
                summary.rows[3],
                BlockCoverage {
                    start: root + 32,
                    last: root + 32,
                    modeled: 0,
                    total: 1,
                    skipped: 0,
                    root_owned: true,
                    shared: true,
                    issue: Some(BlockIssue::Opaque(OpaqueStop {
                        va: root + 32,
                        stop: Stop::Unsupported,
                        jumpable: true,
                    })),
                }
            );
            assert_eq!(
                summary.rows[4],
                BlockCoverage {
                    start: root + 16,
                    last: root + 29,
                    modeled: 3,
                    total: 3,
                    skipped: 0,
                    root_owned: false,
                    shared: false,
                    issue: None,
                }
            );
        }
        Ok(())
    }

    #[test]
    fn skipped_instructions_and_stop_reason_are_tracked_per_block() -> Result<()> {
        // add eax, esi; clc; add eax, esi; ret
        let bytes = preview::arithmetic(false, &[0x01, 0xf0, 0xf8, 0x01, 0xf0, 0xc3]);
        let report = Image::parse(&bytes)?.explain(None)?;
        assert!(matches!(report.flow, Flow::Partial(_)));
        let root = report.graph.root;
        let summary = summarize(&report.graph, &report.traces);

        assert_eq!(summary.modeled, report.covered());
        assert_eq!(summary.modeled, 1);
        assert_eq!(summary.total, 4);
        assert_eq!(summary.skipped, 2);
        assert_eq!(summary.opaque_blocks, 1);
        assert_eq!(summary.rows.len(), 1);
        assert_eq!(
            summary.rows[0],
            BlockCoverage {
                start: root,
                last: root + 5,
                modeled: 1,
                total: 4,
                skipped: 2,
                root_owned: true,
                shared: false,
                issue: Some(BlockIssue::Opaque(OpaqueStop {
                    va: root + 2,
                    stop: Stop::Unsupported,
                    jumpable: true,
                })),
            }
        );
        Ok(())
    }

    #[test]
    fn partial_without_opaque_tracks_gaps_deferred_steps_and_region_stops() -> Result<()> {
        // Unmapped jump target -> Flow::Partial("missing target") with no Op::Opaque.
        let missing = preview::arithmetic(false, &[0x01, 0xf0, 0xeb, 0x10]);
        let report = Image::parse(&missing)?.explain(None)?;
        assert!(matches!(report.flow, Flow::Partial(_)));
        let root = report.graph.root;
        let summary = summarize(&report.graph, &report.traces);
        assert_eq!(summary.modeled, report.covered());
        assert_eq!((summary.modeled, summary.total), (2, 2));
        assert_eq!(summary.opaque_blocks, 0);
        assert_eq!(summary.gaps, 1);
        assert_eq!(
            summary.rows[0].issue,
            Some(BlockIssue::UnresolvedExit {
                va: root + 2,
                jumpable: true,
            })
        );
        assert!(unresolved_exit_reason(&report.graph, root + 2).is_some());

        // Self-recursive direct call -> Flow::Partial without Op::Opaque, DirectCall excluded.
        let recursive = preview::arithmetic(false, &[0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3]);
        let report = Image::parse(&recursive)?.explain(None)?;
        assert!(matches!(report.flow, Flow::Partial(_)));
        let root = report.graph.root;
        let summary = summarize(&report.graph, &report.traces);
        assert_eq!(summary.modeled, report.covered());
        assert_eq!((summary.modeled, summary.total), (1, 2));
        assert_eq!(summary.opaque_blocks, 0);
        assert_eq!(summary.deferred_steps, 1);
        assert_eq!(
            summary.rows[0].issue,
            Some(BlockIssue::NeedsClosedFlow {
                va: root,
                count: 1,
                reason: "direct call needs closed flow",
                jumpable: true,
            })
        );
        assert_eq!(summary.rows[1].issue, None);

        // Cycle at entry -> Flow::Partial without Op::Opaque, all instructions modeled locally.
        let cycle = preview::arithmetic(false, &[0x01, 0xf0, 0xeb, 0xfc]);
        let report = Image::parse(&cycle)?.explain(None)?;
        assert!(matches!(report.flow, Flow::Partial(_)));
        let summary = summarize(&report.graph, &report.traces);
        assert_eq!(summary.modeled, report.covered());
        assert_eq!((summary.modeled, summary.total), (2, 2));
        assert_eq!(summary.opaque_blocks, 0);
        assert_eq!(summary.deferred_steps, 0);
        assert_eq!(summary.fully_modeled_blocks, 1);
        assert_eq!(summary.incomplete_blocks, 0);
        assert_eq!(summary.rows[0].issue, None);
        Ok(())
    }

    #[test]
    fn large_single_block_and_wide_region_stay_in_sync_with_report_covered() -> Result<()> {
        let mut code = Vec::with_capacity(1200);
        for _ in 0..40 {
            code.extend_from_slice(&[0x01, 0xf0]);
        }
        code.push(0xf8);
        for _ in 0..558 {
            code.extend_from_slice(&[0x01, 0xf0]);
        }
        code.push(0xc3);

        let bytes = preview::arithmetic(false, &code);
        let report = Image::parse(&bytes)?.explain(None)?;
        assert!(matches!(report.flow, Flow::Partial(_)));
        let root = report.graph.root;
        let summary = summarize(&report.graph, &report.traces);
        assert_eq!(summary.modeled, report.covered());
        assert_eq!(summary.modeled, 40);
        assert_eq!(summary.total, 600);
        assert_eq!(summary.skipped, 559);
        assert_eq!(summary.rows.len(), 1);
        assert_eq!(
            summary.rows[0].issue,
            Some(BlockIssue::Opaque(OpaqueStop {
                va: root + 80,
                stop: Stop::Unsupported,
                jumpable: true,
            }))
        );

        let wide = preview::wide_specimen(200);
        let report = Image::parse(&wide)?.explain(None)?;
        assert!(matches!(report.flow, Flow::Partial(_)));
        let summary = summarize(&report.graph, &report.traces);
        assert_eq!(summary.modeled, report.covered());
        assert_eq!(summary.total, report.graph.lines.len());
        assert_eq!(summary.rows.len(), report.graph.blocks.len());
        Ok(())
    }

    #[test]
    fn step_predicate_and_stop_reasons_cover_all_partial_cases() {
        for stop in [
            Stop::Unsupported,
            Stop::Prefix,
            Stop::MissingBytes,
            Stop::UnknownFlags,
            Stop::AmbiguousCode,
            Stop::UnknownStack,
            Stop::MemoryConflict,
            Stop::UnknownRemainder,
        ] {
            let reason = stop_reason(stop);
            assert!(!reason.is_empty());
            assert!(reason.len() <= 36, "{stop:?} reason too wide: {reason}");
            assert!(!Op::<Slot>::Opaque(stop).modeled(false));
            assert!(!Op::<Slot>::Opaque(stop).modeled(true));
        }

        let partial_only = [
            Op::DirectCall(0x2000),
            Op::StackInput {
                offset: -4,
                width: Width::Word,
            },
            Op::NarrowField {
                base: Slot(7),
                offset: 10,
                width: revium_analysis::semantics::Narrow::Byte,
            },
            Op::Field32 {
                base: Slot(7),
                offset: 4,
            },
            Op::Quotient32(Slot(0), Slot(2), Slot(1)),
        ];
        for op in partial_only {
            assert!(op.modeled(false));
            assert!(!op.modeled(true));
            assert!(deferred_reason(op).is_some());
        }

        for op in [Op::Add32(Slot(0), Slot(6)), Op::Jump(0x2010), Op::Return] {
            assert!(op.modeled(false));
            assert!(op.modeled(true));
            assert!(deferred_reason(op).is_none());
        }
    }

    #[test]
    fn summarize_orders_root_first_ahead_of_lower_va_callee() {
        use revium_analysis::structure::Line;
        use std::collections::BTreeSet;

        let callee = 0x1000u64;
        let root = 0x2000u64;
        let root_tail = 0x2010u64;
        let mut lines = BTreeMap::new();
        for (va, owners) in [
            (callee, BTreeSet::from([callee])),
            (root, BTreeSet::from([root])),
            (root_tail, BTreeSet::from([root, callee])),
        ] {
            lines.insert(
                va,
                Line {
                    va,
                    file: va,
                    bytes: vec![0xc3],
                    text: "ret".into(),
                    owners,
                },
            );
        }
        let graph: Structure = serde_json::from_value(serde_json::json!({
            "root": root,
            "functions": {},
            "lines": lines,
            "blocks": [
                { "start": callee, "last": callee, "owners": [callee] },
                { "start": root, "last": root, "owners": [root] },
                { "start": root_tail, "last": root_tail, "owners": [root, callee] }
            ],
            "data": {},
            "edges": [],
            "gaps": {},
            "symbols": "synthetic",
            "boundaries": {}
        }))
        .unwrap();

        let summary = summarize(&graph, &BTreeMap::new());
        let order: Vec<u64> = summary.rows.iter().map(|r| r.start).collect();
        assert_eq!(order, vec![root, root_tail, callee]);
        assert!(summary.rows[0].root_owned && !summary.rows[0].shared);
        assert!(summary.rows[1].root_owned && summary.rows[1].shared);
        assert!(!summary.rows[2].root_owned && !summary.rows[2].shared);
    }
}
