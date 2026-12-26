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
    /// Per-node maximum `end` in the implicit balanced binary interval tree over `entries`.
    subtree_max_end: Vec<u64>,
}

fn fill_subtree_max_end(entries: &[RangeEntry], max_ends: &mut [u64]) -> u64 {
    if entries.is_empty() {
        return 0;
    }
    let mid = entries.len() / 2;
    let (left_e, right_e) = entries.split_at(mid);
    let (mid_entry, right_e) = right_e.split_first().expect("non-empty right partition");
    let (left_m, right_m) = max_ends.split_at_mut(mid);
    let (mid_m, right_m) = right_m
        .split_first_mut()
        .expect("non-empty right max slice");
    let left_max = fill_subtree_max_end(left_e, left_m);
    let right_max = fill_subtree_max_end(right_e, right_m);
    let max_end = mid_entry.end.max(left_max).max(right_max);
    *mid_m = max_end;
    max_end
}

impl RangeIndex {
    /// Build a deterministic index from half-open `[start, end)` entries.
    /// Empty or inverted ranges (`end <= start`) are discarded.
    pub fn new(entries: impl IntoIterator<Item = RangeEntry>) -> Self {
        let mut sorted: Vec<RangeEntry> = entries.into_iter().filter(|e| e.end > e.start).collect();
        sorted.sort_unstable();
        sorted.dedup();
        let mut subtree_max_end = vec![0u64; sorted.len()];
        fill_subtree_max_end(&sorted, &mut subtree_max_end);
        Self {
            entries: sorted,
            subtree_max_end,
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
    /// Uses an implicit balanced binary interval tree so queries stay `O(log N + K)`
    /// even when an early wide range overlaps many subsequent short ranges.
    pub fn containing(&self, va: u64) -> Vec<RangeEntry> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        let mut stack = Vec::with_capacity(64);
        stack.push((0usize, self.entries.len()));
        let mut out = Vec::new();
        while let Some((l, r)) = stack.pop() {
            if l >= r {
                continue;
            }
            let mid = l + (r - l) / 2;
            if self.subtree_max_end[mid] <= va {
                continue;
            }
            let entry = self.entries[mid];
            if entry.start <= va && va < entry.end {
                out.push(entry);
            }
            if mid > l {
                let l_mid = l + (mid - l) / 2;
                if self.subtree_max_end[l_mid] > va {
                    stack.push((l, mid));
                }
            }
            if entry.start <= va && mid + 1 < r {
                let r_mid = (mid + 1) + (r - (mid + 1)) / 2;
                if self.subtree_max_end[r_mid] > va {
                    stack.push((mid + 1, r));
                }
            }
        }
        out.sort_unstable();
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

    #[test]
    fn wide_outer_range_and_many_short_ranges_match_naive_scan() {
        let mut raw = Vec::with_capacity(5010);
        // Single wide outer range at the very start that previously degraded prefix_max_end to O(N).
        raw.push(RangeEntry {
            start: 0x1000,
            end: 0x1000_0000,
            owner: 0x1000,
        });
        // 5,000 tiny disjoint ranges + a few overlapping/duplicate-owner ranges.
        for i in 0..5000u64 {
            let start = 0x2000 + i * 16;
            raw.push(RangeEntry {
                start,
                end: start + 8,
                owner: start,
            });
        }
        raw.push(RangeEntry {
            start: 0x2000 + 2500 * 16,
            end: 0x2000 + 2500 * 16 + 8,
            owner: 0xdead_beef,
        });
        raw.push(RangeEntry {
            start: 0x2000 + 2500 * 16,
            end: 0x2000 + 2500 * 16 + 24,
            owner: 0xcafe_babe,
        });
        let index = RangeIndex::new(raw.clone());
        let probes = [
            0x0fff,
            0x1000,
            0x1fff,
            0x2000,
            0x2007,
            0x2008,
            0x2000 + 2500 * 16,
            0x2000 + 2500 * 16 + 7,
            0x2000 + 2500 * 16 + 8,
            0x2000 + 2500 * 16 + 23,
            0x2000 + 2500 * 16 + 24,
            0x0fff_ffff,
            0x1000_0000,
        ];
        for va in probes {
            assert_eq!(
                index.containing(va),
                naive_containing(&raw, va),
                "wide outer containing at {va:#x}"
            );
            assert_eq!(
                index.exact_start(va),
                naive_exact(&raw, va),
                "wide outer exact_start at {va:#x}"
            );
        }
    }
}
