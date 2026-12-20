//! Pure filtering, cursor selection and Recent ordering for the Functions browser.
use revium_analysis::functions::{Candidate, Catalog};
use std::collections::BTreeMap;

const PREFERRED_EVIDENCE_ORDER: &[&str] = &[
    "entry",
    "selected",
    "direct calls",
    "ELF function",
    "ELF unwind start",
    "PE export",
    "PE range",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Move {
    Up,
    Down,
    PageUp(usize),
    PageDown(usize),
    First,
    Last,
}

#[derive(Debug, Clone)]
pub(super) struct Row<'a> {
    pub va: u64,
    pub candidate: &'a Candidate,
    pub name: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EvidenceCount {
    pub kind: String,
    pub count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Summary {
    pub visible: usize,
    pub total: usize,
    pub rejected: usize,
    pub truncated: bool,
}

impl Summary {
    pub(super) fn counts_label(self) -> String {
        format!("Showing {} / {} candidates", self.visible, self.total)
    }
}

fn evidence_kinds(c: &Candidate) -> impl Iterator<Item = &'static str> {
    let present = [
        c.entry,
        c.selected,
        !c.calls.is_empty(),
        c.elf,
        c.elf_unwind,
        c.export,
        c.runtime_end.is_some(),
    ];
    PREFERRED_EVIDENCE_ORDER
        .iter()
        .copied()
        .zip(present)
        .filter_map(|(kind, has)| has.then_some(kind))
}

pub(super) fn evidence_counts(catalog: &Catalog) -> Vec<EvidenceCount> {
    let mut counts = BTreeMap::<String, usize>::new();
    for candidate in catalog.rows.values() {
        for kind in evidence_kinds(candidate) {
            *counts.entry(kind.to_string()).or_default() += 1;
        }
    }
    let mut result = Vec::with_capacity(counts.len());
    for &preferred in PREFERRED_EVIDENCE_ORDER {
        if let Some(count) = counts.remove(preferred) {
            result.push(EvidenceCount {
                kind: preferred.to_string(),
                count,
            });
        }
    }
    for (kind, count) in counts {
        result.push(EvidenceCount { kind, count });
    }
    result
}

fn parse_hex_va(token: &str) -> Option<u64> {
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

fn matches_token(va: u64, haystack_lower: &str, token: &str) -> bool {
    if haystack_lower.contains(token) {
        return true;
    }
    if let Some(parsed) = parse_hex_va(token) {
        if parsed == va {
            return true;
        }
        let stripped = token.trim_start_matches("0x").trim_start_matches('0');
        if !stripped.is_empty() && format!("{va:x}").contains(stripped) {
            return true;
        }
    }
    false
}

pub(super) fn filter_rows<'a>(
    catalog: &'a Catalog,
    query: &str,
    evidence_filter: Option<&str>,
) -> Vec<Row<'a>> {
    let lowered = query.to_lowercase();
    let tokens: Vec<&str> = lowered.split_whitespace().collect();
    catalog
        .rows
        .iter()
        .filter_map(|(&va, candidate)| {
            let evidence = candidate.evidence();
            if let Some(kind) = evidence_filter
                && !evidence_kinds(candidate).any(|k| k == kind)
            {
                return None;
            }
            let name = candidate.label(va);
            if !tokens.is_empty() {
                let haystack = format!(
                    "{va:#x} {va:010x} {name} {} {evidence}",
                    candidate.names.join(" ")
                )
                .to_lowercase();
                if !tokens
                    .iter()
                    .all(|token| matches_token(va, &haystack, token))
                {
                    return None;
                }
            }
            Some(Row {
                va,
                candidate,
                name,
                evidence,
            })
        })
        .collect()
}

pub(super) fn summarize(catalog: &Catalog, visible: usize) -> Summary {
    Summary {
        visible,
        total: catalog.rows.len(),
        rejected: catalog.rejected,
        truncated: catalog.truncated,
    }
}

pub(super) fn resolve_cursor(
    rows: &[Row<'_>],
    cursor: Option<u64>,
    current_root: u64,
) -> Option<usize> {
    if rows.is_empty() {
        return None;
    }
    let preferred = cursor.or(Some(current_root));
    Some(
        rows.iter()
            .position(|row| Some(row.va) == preferred)
            .or_else(|| rows.iter().position(|row| row.va == current_root))
            .unwrap_or(0),
    )
}

pub(super) fn step_cursor(index: usize, len: usize, action: Move) -> usize {
    if len == 0 {
        return 0;
    }
    let last = len - 1;
    match action {
        Move::Up => index.saturating_sub(1),
        Move::Down => (index + 1).min(last),
        Move::PageUp(step) => index.saturating_sub(step.max(1)),
        Move::PageDown(step) => index.saturating_add(step.max(1)).min(last),
        Move::First => 0,
        Move::Last => last,
    }
}

/// Builds the Recent strip order: the initial function first when known,
/// followed by the remaining cached and active roots in ascending VA order.
pub(super) fn recent_roots(
    cached: &[u64],
    current_root: u64,
    initial_root: Option<u64>,
) -> Vec<u64> {
    let mut others: Vec<u64> = cached
        .iter()
        .copied()
        .chain(std::iter::once(current_root))
        .filter(|&va| Some(va) != initial_root)
        .collect();
    others.sort_unstable();
    others.dedup();
    let mut roots = Vec::with_capacity(others.len() + usize::from(initial_root.is_some()));
    if let Some(initial) = initial_root {
        roots.push(initial);
    }
    roots.extend(others);
    roots
}

pub(super) fn compact_label(label: &str, max_chars: usize) -> String {
    let mut chars = label.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_catalog() -> Catalog {
        let mut catalog = Catalog::default();
        catalog.rows.insert(
            0x401000,
            Candidate {
                entry: true,
                selected: true,
                names: vec!["main".into(), "start_alias".into()],
                elf: true,
                ..Default::default()
            },
        );
        catalog.rows.insert(
            0x401050,
            Candidate {
                calls: vec![0x401000, 0x401080],
                ..Default::default()
            },
        );
        catalog.rows.insert(
            0x401080,
            Candidate {
                calls: vec![0x401000],
                names: vec!["helper_parse".into()],
                elf: true,
                ..Default::default()
            },
        );
        catalog.rows.insert(
            0x140001020,
            Candidate {
                names: vec!["ExportedCalc".into()],
                export: true,
                runtime_end: Some(0x140001090),
                ..Default::default()
            },
        );
        catalog.rejected = 2;
        catalog.truncated = true;
        catalog
    }

    #[test]
    fn quick_filter_matches_name_aliases_addresses_and_evidence() {
        let catalog = synthetic_catalog();

        let all = filter_rows(&catalog, "   ", None);
        assert_eq!(all.len(), 4);
        assert_eq!(
            all.iter().map(|r| r.va).collect::<Vec<_>>(),
            vec![0x401000, 0x401050, 0x401080, 0x140001020]
        );

        // Name, alias, and default sub_ label matches (case-insensitive).
        assert_eq!(
            filter_rows(&catalog, "EXPORTED", None)
                .iter()
                .map(|r| r.va)
                .collect::<Vec<_>>(),
            vec![0x140001020]
        );
        assert_eq!(
            filter_rows(&catalog, "start_alias", None)
                .iter()
                .map(|r| r.va)
                .collect::<Vec<_>>(),
            vec![0x401000]
        );
        assert_eq!(
            filter_rows(&catalog, "sub_401050", None)
                .iter()
                .map(|r| r.va)
                .collect::<Vec<_>>(),
            vec![0x401050]
        );

        // Address matches with 0x, raw hex, and 10-digit listing padding.
        for addr in ["0x401080", "401080", "0000401080", "0x00401080"] {
            assert_eq!(
                filter_rows(&catalog, addr, None)
                    .iter()
                    .map(|r| r.va)
                    .collect::<Vec<_>>(),
                vec![0x401080],
                "address query {addr}"
            );
        }

        // Evidence and multi-token name + evidence matches.
        assert_eq!(
            filter_rows(&catalog, "direct calls", None)
                .iter()
                .map(|r| r.va)
                .collect::<Vec<_>>(),
            vec![0x401050, 0x401080]
        );
        assert_eq!(
            filter_rows(&catalog, "elf helper", None)
                .iter()
                .map(|r| r.va)
                .collect::<Vec<_>>(),
            vec![0x401080]
        );
        assert_eq!(
            filter_rows(&catalog, "pe calc", None)
                .iter()
                .map(|r| r.va)
                .collect::<Vec<_>>(),
            vec![0x140001020]
        );
        assert!(filter_rows(&catalog, "missing_symbol", None).is_empty());
    }

    #[test]
    fn evidence_filter_counts_and_truncation_summary() {
        let catalog = synthetic_catalog();
        let counts = evidence_counts(&catalog);
        assert_eq!(
            counts,
            vec![
                EvidenceCount {
                    kind: "entry".into(),
                    count: 1,
                },
                EvidenceCount {
                    kind: "selected".into(),
                    count: 1,
                },
                EvidenceCount {
                    kind: "direct calls".into(),
                    count: 2,
                },
                EvidenceCount {
                    kind: "ELF function".into(),
                    count: 2,
                },
                EvidenceCount {
                    kind: "PE export".into(),
                    count: 1,
                },
                EvidenceCount {
                    kind: "PE range".into(),
                    count: 1,
                },
            ]
        );

        let calls = filter_rows(&catalog, "", Some("direct calls"));
        assert_eq!(
            calls.iter().map(|r| r.va).collect::<Vec<_>>(),
            vec![0x401050, 0x401080]
        );

        let narrowed = filter_rows(&catalog, "helper", Some("direct calls"));
        assert_eq!(
            narrowed.iter().map(|r| r.va).collect::<Vec<_>>(),
            vec![0x401080]
        );

        let pe_ranges = filter_rows(&catalog, "", Some("PE range"));
        assert_eq!(
            pe_ranges.iter().map(|r| r.va).collect::<Vec<_>>(),
            vec![0x140001020]
        );

        let summary = summarize(&catalog, narrowed.len());
        assert_eq!(
            summary,
            Summary {
                visible: 1,
                total: 4,
                rejected: 2,
                truncated: true,
            }
        );
        assert_eq!(summary.counts_label(), "Showing 1 / 4 candidates");

        let mut more = catalog;
        more.rows.get_mut(&0x401000).unwrap().elf_unwind = true;
        let rows = filter_rows(&more, "unwind", Some("ELF unwind start"));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].va, 0x401000);
    }

    #[test]
    fn cursor_resolution_and_keyboard_stepping() {
        let catalog = synthetic_catalog();
        let rows = filter_rows(&catalog, "", None);
        assert_eq!(resolve_cursor(&[], Some(0x401000), 0x401000), None);
        assert_eq!(resolve_cursor(&rows, None, 0x401080), Some(2));
        assert_eq!(resolve_cursor(&rows, Some(0x401050), 0x401000), Some(1));
        assert_eq!(resolve_cursor(&rows, Some(0xdeadbeef), 0x401080), Some(2));
        assert_eq!(resolve_cursor(&rows, Some(0xdeadbeef), 0xfeedface), Some(0));

        assert_eq!(step_cursor(0, rows.len(), Move::Up), 0);
        assert_eq!(step_cursor(0, rows.len(), Move::Down), 1);
        assert_eq!(step_cursor(3, rows.len(), Move::Down), 3);
        assert_eq!(step_cursor(0, rows.len(), Move::PageDown(10)), 3);
        assert_eq!(step_cursor(3, rows.len(), Move::PageUp(10)), 0);
        assert_eq!(step_cursor(2, rows.len(), Move::First), 0);
        assert_eq!(step_cursor(1, rows.len(), Move::Last), 3);
    }

    #[test]
    fn recent_roots_keeps_initial_first_even_when_evicted_from_cache() {
        assert_eq!(recent_roots(&[0x1000], 0x1000, Some(0x1000)), vec![0x1000]);
        assert_eq!(
            recent_roots(&[0x1000, 0x1200], 0x1200, Some(0x1000)),
            vec![0x1000, 0x1200]
        );
        // Initial function remains pinned first even after cache eviction.
        assert_eq!(
            recent_roots(&[0x1500, 0x1300, 0x1400], 0x1400, Some(0x1000)),
            vec![0x1000, 0x1300, 0x1400, 0x1500]
        );
        assert_eq!(
            recent_roots(&[0x1500, 0x1300], 0x1400, None),
            vec![0x1300, 0x1400, 0x1500]
        );
    }

    #[test]
    fn compact_label_handles_short_long_and_utf8_names() {
        assert_eq!(compact_label("main", 8), "main");
        assert_eq!(compact_label("abcdef", 4), "abcd…");
        assert_eq!(compact_label("αβγδε", 3), "αβγ…");
    }
}
