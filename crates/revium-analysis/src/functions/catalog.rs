//! Stable, paged function candidate catalog with explicit discovery budgets.
use super::intervals::RangeIndex;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Bound};

pub const MAX_CANDIDATES: usize = 16_384;
pub const MAX_EXPORTS: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryBudget {
    pub max_candidates: usize,
    pub include_calls: bool,
}

impl Default for DiscoveryBudget {
    fn default() -> Self {
        Self {
            max_candidates: MAX_CANDIDATES,
            include_calls: true,
        }
    }
}

impl DiscoveryBudget {
    pub fn validate(self) -> Result<()> {
        ensure!(
            (1..=MAX_CANDIDATES).contains(&self.max_candidates),
            "max_candidates must be between 1 and {MAX_CANDIDATES}"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageQuery {
    pub after: Option<u64>,
    pub limit: Option<usize>,
    pub evidence: Option<String>,
}

impl PageQuery {
    pub fn validate(&self) -> Result<()> {
        if let Some(limit) = self.limit {
            ensure!(
                (1..=MAX_CANDIDATES).contains(&limit),
                "page limit must be between 1 and {MAX_CANDIDATES}"
            );
        }
        if let Some(ref kind) = self.evidence {
            ensure!(
                !kind.trim().is_empty() && kind.len() <= 64,
                "invalid evidence filter"
            );
        }
        Ok(())
    }
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    pub rows: BTreeMap<u64, Candidate>,
    pub rejected: usize,
    pub truncated: bool,
    pub diagnostics: Vec<String>,
    /// Total matching candidates in the full catalog before cursor/limit paging.
    #[serde(default)]
    pub total: usize,
    /// Exclusive VA cursor for fetching the next page (`--after <va>`), or `None` on the final page.
    #[serde(default)]
    pub next_after: Option<u64>,
    /// Count of duplicate start VAs observed across or within discovery sources and merged.
    #[serde(default)]
    pub duplicate_starts: usize,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub entry: bool,
    pub selected: bool,
    pub calls: Vec<u64>,
    pub names: Vec<String>,
    pub elf: bool,
    #[serde(default)]
    pub elf_unwind: bool,
    /// Exclusive end VA reported by an ELF `.eh_frame` FDE, if validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unwind_end: Option<u64>,
    #[serde(default)]
    pub export: bool,
    pub runtime_end: Option<u64>,
}

impl Candidate {
    pub fn label(&self, va: u64) -> String {
        self.names
            .first()
            .cloned()
            .unwrap_or_else(|| format!("sub_{va:x}"))
    }

    pub fn evidence(&self) -> String {
        let mut v = vec![];
        if self.entry {
            v.push("entry".into())
        }
        if self.selected {
            v.push("selected".into())
        }
        if !self.calls.is_empty() {
            v.push(format!("direct calls {}", self.calls.len()))
        }
        if self.elf {
            v.push("ELF function".into())
        }
        if self.elf_unwind {
            v.push("ELF unwind start".into())
        }
        if self.export {
            v.push("PE export".into())
        }
        if let Some(end) = self.runtime_end {
            v.push(format!("PE range to {end:#x}"))
        }
        v.join("  /  ")
    }

    pub fn matches_evidence(&self, filter: &str) -> bool {
        let lower = filter.trim().to_ascii_lowercase();
        match lower.as_str() {
            "entry" => self.entry,
            "selected" => self.selected,
            "direct calls" | "direct_calls" | "calls" | "call" => !self.calls.is_empty(),
            "elf function" | "elf_function" | "elf" | "symbol" => self.elf,
            "elf unwind start" | "elf_unwind" | "unwind" => self.elf_unwind,
            "pe export" | "pe_export" | "export" => self.export,
            "pe range" | "pe_range" | "runtime" | "pdata" => self.runtime_end.is_some(),
            _ if lower.starts_with("direct calls ") => !self.calls.is_empty(),
            _ if lower.starts_with("pe range ") => self.runtime_end.is_some(),
            _ => false,
        }
    }
}

impl Catalog {
    /// Exact-start lookup in O(log N) over the deterministic VA map.
    pub fn exact_start(&self, va: u64) -> Option<&Candidate> {
        self.rows.get(&va)
    }

    /// Build an interval-containment index over all candidates carrying explicit
    /// PE runtime or ELF unwind extents.
    pub fn range_index(&self) -> RangeIndex {
        RangeIndex::from_catalog(self)
    }

    /// Return a deterministic ascending-VA page of this catalog without mutating it.
    pub fn paginate(&self, query: &PageQuery) -> Result<Catalog> {
        query.validate()?;
        let evidence = query.evidence.as_deref();
        let total = match evidence {
            Some(kind) => self
                .rows
                .values()
                .filter(|c| c.matches_evidence(kind))
                .count(),
            None => self.rows.len(),
        };

        let range = match query.after {
            Some(after) => self.rows.range((Bound::Excluded(after), Bound::Unbounded)),
            None => self.rows.range(..),
        };
        let mut iter = range.filter(|(_, c)| evidence.is_none_or(|kind| c.matches_evidence(kind)));

        let mut rows = BTreeMap::new();
        let limit = query.limit.unwrap_or(usize::MAX);
        for (&va, candidate) in iter.by_ref().take(limit) {
            rows.insert(va, candidate.clone());
        }
        let next_after = if iter.next().is_some() {
            rows.keys().next_back().copied()
        } else {
            None
        };

        Ok(Catalog {
            rows,
            rejected: self.rejected,
            truncated: self.truncated,
            diagnostics: self.diagnostics.clone(),
            total,
            next_after,
            duplicate_starts: self.duplicate_starts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_catalog(count: usize) -> Catalog {
        let mut catalog = Catalog::default();
        for i in 0..count {
            let va = 0x401000 + (i as u64) * 16;
            catalog.rows.insert(
                va,
                Candidate {
                    entry: i == 0,
                    elf_unwind: true,
                    unwind_end: Some(va + 12),
                    elf: i % 2 == 0,
                    ..Default::default()
                },
            );
        }
        catalog.total = catalog.rows.len();
        catalog
    }

    #[test]
    fn paging_concatenates_cleanly_beyond_512_with_stable_cursor() -> Result<()> {
        let full = sample_catalog(620);
        for limit in [50, 128, 512, 620, 1000] {
            let mut seen = Vec::new();
            let mut after = None;
            let mut pages = 0;
            loop {
                let page = full.paginate(&PageQuery {
                    after,
                    limit: Some(limit),
                    evidence: None,
                })?;
                assert_eq!(page.total, 620);
                assert!(!page.truncated);
                pages += 1;
                if let Some(cursor) = after {
                    assert!(page.rows.keys().all(|&va| va > cursor));
                }
                seen.extend(page.rows.keys().copied());
                match page.next_after {
                    Some(next) => {
                        assert_eq!(Some(&next), page.rows.keys().next_back());
                        after = Some(next);
                    }
                    None => break,
                }
            }
            let expected: Vec<u64> = full.rows.keys().copied().collect();
            assert_eq!(seen, expected, "limit={limit} pages={pages}");
        }
        // Midpoint cursor between rows and cursor past end.
        let mid = full.paginate(&PageQuery {
            after: Some(0x401000 + 8),
            limit: Some(2),
            evidence: None,
        })?;
        assert_eq!(
            mid.rows.keys().copied().collect::<Vec<_>>(),
            vec![0x401010, 0x401020]
        );
        let past_end = full.paginate(&PageQuery {
            after: Some(0x900000),
            limit: Some(10),
            evidence: None,
        })?;
        assert!(past_end.rows.is_empty());
        assert_eq!(past_end.next_after, None);
        assert_eq!(past_end.total, 620);
        Ok(())
    }

    #[test]
    fn evidence_filter_paginates_with_filtered_total() -> Result<()> {
        let full = sample_catalog(10);
        let page = full.paginate(&PageQuery {
            after: None,
            limit: Some(2),
            evidence: Some("ELF function".into()),
        })?;
        assert_eq!(page.total, 5);
        assert_eq!(page.rows.len(), 2);
        assert!(page.rows.values().all(|c| c.elf));
        assert!(page.next_after.is_some());
        Ok(())
    }
}
