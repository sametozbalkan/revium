//! Exact-start and interval-containment lookup for discovered functions and blocks.
//!
//! Separates exact-start queries (`exact_start`) from half-open interval
//! containment queries (`containing`, `start <= va < end`), preserving
//! overlapping ranges and multiple owners deterministically.
use super::Catalog;
use crate::structure::Structure;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RangeEntry {
    pub start: u64,
    pub end: u64,
    pub owner: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeIndex {
    entries: Vec<RangeEntry>,
    prefix_max_end: Vec<u64>,
}

impl RangeIndex {
    /// Build a deterministic index from half-open `[start, end)` entries.
    /// Empty or inverted ranges (`end <= start`) are discarded.
    pub fn new(entries: impl IntoIterator<Item = RangeEntry>) -> Self {
        let mut sorted: Vec<RangeEntry> = entries.into_iter().filter(|e| e.end > e.start).collect();
        sorted.sort_unstable();
        sorted.dedup();
        let mut prefix_max_end = Vec::with_capacity(sorted.len());
        let mut max_end = 0u64;
        for entry in &sorted {
            max_end = max_end.max(entry.end);
            prefix_max_end.push(max_end);
        }
        Self {
            entries: sorted,
            prefix_max_end,
        }
    }

    /// Build a range index from catalog entries carrying explicit PE runtime
    /// or ELF unwind extents.
    pub fn from_catalog(catalog: &Catalog) -> Self {
        let mut items = Vec::new();
        for (&va, candidate) in &catalog.rows {
            if let Some(end) = candidate.runtime_end
                && end > va
            {
                items.push(RangeEntry {
                    start: va,
                    end,
                    owner: va,
                });
            }
            if let Some(end) = candidate.unwind_end
                && end > va
            {
                items.push(RangeEntry {
                    start: va,
                    end,
                    owner: va,
                });
            }
        }
        Self::new(items)
    }

    /// Build a range index from basic blocks in a decoded [`Structure`],
    /// computing each block's true exclusive byte end from its final
    /// instruction's decoded byte length and preserving all overlapping owners.
    pub fn from_structure(graph: &Structure) -> Self {
        let mut items = Vec::new();
        for block in &graph.blocks {
            let last_len = graph
                .lines
                .get(&block.last)
                .map_or(1u64, |line| line.bytes.len().max(1) as u64);
            let Some(end) = block.last.checked_add(last_len) else {
                continue;
            };
            if end <= block.start {
                continue;
            }
            for &owner in &block.owners {
                items.push(RangeEntry {
                    start: block.start,
                    end,
                    owner,
                });
            }
        }
        Self::new(items)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> &[RangeEntry] {
        &self.entries
    }

    /// Exact-start lookup: returns all entries whose `start == va` in canonical order.
    pub fn exact_start(&self, va: u64) -> Vec<RangeEntry> {
        let lo = self.entries.partition_point(|e| e.start < va);
        let mut out = Vec::new();
        for entry in &self.entries[lo..] {
            if entry.start != va {
                break;
            }
            out.push(*entry);
        }
        out
    }

    /// Interval-containment lookup: returns all entries satisfying
    /// `entry.start <= va < entry.end` in canonical `(start, end, owner)` order.
    pub fn containing(&self, va: u64) -> Vec<RangeEntry> {
        let hi = self.entries.partition_point(|e| e.start <= va);
        let mut out = Vec::new();
        let mut idx = hi;
        while idx > 0 {
            if self.prefix_max_end[idx - 1] <= va {
                break;
            }
            idx -= 1;
            let entry = self.entries[idx];
            if entry.end > va {
                out.push(entry);
            }
        }
        out.reverse();
        out
    }

    /// Returns all unique owner VAs whose interval contains `va`, sorted ascending.
    pub fn containing_owners(&self, va: u64) -> Vec<u64> {
        let mut owners: Vec<u64> = self.containing(va).into_iter().map(|e| e.owner).collect();
        owners.sort_unstable();
        owners.dedup();
        owners
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structure::{Block, Edges, Line};
    use std::collections::{BTreeMap, BTreeSet};

    fn naive_containing(entries: &[RangeEntry], va: u64) -> Vec<RangeEntry> {
        let mut out: Vec<_> = entries
            .iter()
            .copied()
            .filter(|e| e.end > e.start && e.start <= va && va < e.end)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn naive_exact(entries: &[RangeEntry], va: u64) -> Vec<RangeEntry> {
        let mut out: Vec<_> = entries
            .iter()
            .copied()
            .filter(|e| e.end > e.start && e.start == va)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    #[test]
    fn exact_start_and_containing_match_naive_scan_across_overlaps_and_boundaries() {
        let raw = vec![
            // Adjacent ranges [0x1000, 0x1010) and [0x1010, 0x1020)
            RangeEntry {
                start: 0x1000,
                end: 0x1010,
                owner: 0x1000,
            },
            RangeEntry {
                start: 0x1010,
                end: 0x1020,
                owner: 0x1010,
            },
            // Nested and overlapping ranges
            RangeEntry {
                start: 0x1004,
                end: 0x1030,
                owner: 0x1004,
            },
            RangeEntry {
                start: 0x1004,
                end: 0x100c,
                owner: 0x1004,
            },
            RangeEntry {
                start: 0x1004,
                end: 0x100c,
                owner: 0x9999,
            },
            // Duplicate exact entry + invalid empty/inverted ranges
            RangeEntry {
                start: 0x1000,
                end: 0x1010,
                owner: 0x1000,
            },
            RangeEntry {
                start: 0x1008,
                end: 0x1008,
                owner: 0x1008,
            },
            RangeEntry {
                start: 0x1020,
                end: 0x1010,
                owner: 0x1020,
            },
            // High boundary near u64::MAX
            RangeEntry {
                start: u64::MAX - 4,
                end: u64::MAX,
                owner: u64::MAX - 4,
            },
        ];
        let index = RangeIndex::new(raw.clone());
        let mut probes: Vec<u64> = (0x0ffc..=0x1034).collect();
        probes.extend([0, 1, u64::MAX - 5, u64::MAX - 4, u64::MAX - 1, u64::MAX]);
        for va in probes {
            assert_eq!(
                index.containing(va),
                naive_containing(&raw, va),
                "containing at {va:#x}"
            );
            assert_eq!(
                index.exact_start(va),
                naive_exact(&raw, va),
                "exact_start at {va:#x}"
            );
        }
        assert_eq!(
            index.containing_owners(0x1008),
            vec![0x1000, 0x1004, 0x9999]
        );
        assert_eq!(index.containing_owners(0x1010), vec![0x1004, 0x1010]);
        assert!(index.exact_start(0x1008).is_empty());
        assert_eq!(index.exact_start(0x1004).len(), 3);
    }

    #[test]
    fn structure_interval_index_includes_final_instruction_interior_and_shared_owners() {
        let mut lines = BTreeMap::new();
        let owners = BTreeSet::from([0x401000, 0x401020]);
        lines.insert(
            0x401000,
            Line {
                va: 0x401000,
                file: 0x1000,
                bytes: vec![0x48, 0x89, 0xf8], // 3 bytes
                text: "mov rax, rdi".into(),
                owners: owners.clone(),
            },
        );
        lines.insert(
            0x401003,
            Line {
                va: 0x401003,
                file: 0x1003,
                bytes: vec![0x48, 0x83, 0xc0, 0x01], // 4 bytes: [0x401003, 0x401007)
                text: "add rax, 1".into(),
                owners: owners.clone(),
            },
        );
        let graph = Structure {
            root: 0x401000,
            functions: BTreeMap::new(),
            lines,
            blocks: vec![Block {
                start: 0x401000,
                last: 0x401003,
                owners,
            }],
            data: BTreeMap::new(),
            edges: Edges::default(),
            gaps: BTreeMap::new(),
            symbols: String::new(),
            local_only: false,
            boundaries: BTreeMap::new(),
            jump_tables: Vec::new(),
        };
        let index = RangeIndex::from_structure(&graph);
        assert!(index.containing(0x400fff).is_empty());
        assert_eq!(index.exact_start(0x401000).len(), 2);
        // Interior bytes of the final 4-byte instruction at 0x401003..0x401007 must match.
        assert_eq!(index.containing_owners(0x401006), vec![0x401000, 0x401020]);
        assert!(index.containing(0x401007).is_empty());
    }
}
