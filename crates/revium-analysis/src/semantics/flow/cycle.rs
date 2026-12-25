//! Natural loops in one reducible region. Back edges are identified by
//! dominance on the original graph, then removed from `parents`.
use super::*;

#[derive(Debug)]
pub(crate) struct Cycle {
    pub header: u64,
    pub latches: Set<u64>,
    pub members: Set<u64>,
}

/// Dynamic fixed-size bitset supporting arbitrary region sizes (e.g. 512+ blocks)
/// without fixed-width integer overflow.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BitSet {
    words: Vec<u64>,
}

impl BitSet {
    fn empty(len: usize) -> Self {
        Self {
            words: vec![0u64; len.div_ceil(64)],
        }
    }

    fn all(len: usize) -> Self {
        let mut words = vec![!0u64; len.div_ceil(64)];
        let rem = len % 64;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
        Self { words }
    }

    fn singleton(len: usize, idx: usize) -> Self {
        let mut bs = Self::empty(len);
        bs.set(idx);
        bs
    }

    fn set(&mut self, idx: usize) {
        self.words[idx / 64] |= 1u64 << (idx % 64);
    }

    fn contains(&self, idx: usize) -> bool {
        (self.words[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    fn intersect_from(&mut self, other: &Self) {
        for (a, b) in self.words.iter_mut().zip(other.words.iter()) {
            *a &= *b;
        }
    }

    fn copy_from(&mut self, other: &Self) {
        self.words.copy_from_slice(&other.words);
    }
}

#[allow(dead_code)]
pub(super) fn schedule(parents: &mut Map<u64, Set<u64>>, root: u64) -> Result<Vec<Cycle>> {
    schedule_cancellable(parents, root, 128, &|| false)
}

pub(crate) fn schedule_cancellable(
    parents: &mut Map<u64, Set<u64>>,
    root: u64,
    max_blocks: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<Cycle>> {
    if cancelled() {
        return Err(diagnostics::stop_no_site("analysis cancelled"));
    }
    if parents.len() > max_blocks {
        bail!("region exceeds {} blocks", max_blocks);
    }
    ensure!(
        parents.get(&root).is_some_and(Set::is_empty),
        "invalid region entry or size"
    );

    let mut children: Map<u64, Vec<u64>> = parents.keys().map(|&n| (n, vec![])).collect();
    for (&n, preds) in parents.iter() {
        for p in preds {
            children
                .get_mut(p)
                .ok_or_else(|| diagnostics::stop_at(n, "unknown predecessor"))?
                .push(n);
        }
    }

    // Every region node must be reachable. Iterative DFS: no recursion.
    let mut reached = Set::new();
    let mut todo = vec![root];
    while let Some(n) = todo.pop() {
        if reached.insert(n) {
            todo.extend(children[&n].iter().copied());
        }
    }
    if reached.len() != parents.len() {
        let missing = parents.keys().find(|n| !reached.contains(*n)).copied();
        return Err(match missing {
            Some(va) => diagnostics::stop_at(va, "disconnected region"),
            None => diagnostics::stop_no_site("disconnected region"),
        });
    }

    // Dense deterministic ordering matching BTreeMap key order.
    let nodes: Vec<u64> = parents.keys().copied().collect();
    let n_count = nodes.len();
    let node_index: Map<u64, usize> = nodes.iter().enumerate().map(|(i, &va)| (va, i)).collect();
    let root_idx = node_index[&root];
    let pred_indices: Vec<Vec<usize>> = nodes
        .iter()
        .map(|va| parents[va].iter().map(|p| node_index[p]).collect())
        .collect();

    // Dominators on the original graph, by monotone intersection using dynamic
    // bitsets. Sets only shrink from the initial universe, and pass count is bounded.
    let all = BitSet::all(n_count);
    let mut dom: Vec<BitSet> = vec![all.clone(); n_count];
    dom[root_idx] = BitSet::singleton(n_count, root_idx);
    let mut scratch = BitSet::empty(n_count);

    // After k passes every path of length <= k has contributed.
    let limit = n_count + 1;
    let mut converged = false;
    let mut dom_iters = 0usize;
    for _ in 0..limit {
        let mut changed = false;
        for (i, &va) in nodes.iter().enumerate() {
            dom_iters += 1;
            if dom_iters.is_multiple_of(64) && cancelled() {
                return Err(diagnostics::stop_no_site("analysis cancelled"));
            }
            if i == root_idx {
                continue;
            }
            let preds = &pred_indices[i];
            if preds.is_empty() {
                return Err(diagnostics::stop_at(va, "disconnected region"));
            }
            scratch.copy_from(&dom[preds[0]]);
            for &p in &preds[1..] {
                scratch.intersect_from(&dom[p]);
            }
            scratch.set(i);
            if dom[i] != scratch {
                dom[i].copy_from(&scratch);
                changed = true;
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    ensure!(converged, "dominators did not converge");

    // An edge from -> to is a back edge iff `to` dominates `from`.
    let mut by_header: Map<u64, Set<u64>> = Map::new();
    for (&from, outs) in children.iter() {
        let from_idx = node_index[&from];
        for &to in outs {
            let to_idx = node_index[&to];
            if dom[from_idx].contains(to_idx) {
                if to == root {
                    return Err(diagnostics::stop_at(from, "cycle at region root"));
                }
                by_header.entry(to).or_default().insert(from);
            }
        }
    }
    let is_back = |from: u64, to: u64| {
        by_header
            .get(&to)
            .is_some_and(|latches| latches.contains(&from))
    };

    // Removing every back edge must leave a DAG (Kahn, iterative). A cycle
    // that survives has no single dominating header: irreducible.
    let mut indegree: Map<u64, usize> = parents
        .iter()
        .map(|(&n, preds)| (n, preds.iter().filter(|p| !is_back(**p, n)).count()))
        .collect();
    let mut queue: Vec<u64> = indegree
        .iter()
        .filter_map(|(&n, &degree)| (degree == 0).then_some(n))
        .collect();
    let mut processed = 0;
    while let Some(from) = queue.pop() {
        processed += 1;
        for &to in &children[&from] {
            if !is_back(from, to) {
                let degree = indegree.get_mut(&to).unwrap();
                *degree -= 1;
                if *degree == 0 {
                    queue.push(to);
                }
            }
        }
    }
    if processed != parents.len() {
        let site = indegree
            .iter()
            .find_map(|(&n, &degree)| (degree > 0).then_some(n));
        return Err(match site {
            Some(va) => diagnostics::stop_at(va, "irreducible cycle"),
            None => diagnostics::stop_no_site("irreducible cycle"),
        });
    }

    // One natural loop per header: union of the reverse closures of its
    // latches, stopping at (and including) the header.
    let mut cycles = Vec::new();
    let mut bfs_iters = 0usize;
    for (&header, latches) in &by_header {
        let header_idx = node_index[&header];
        let mut members = Set::from([header]);
        for &latch in latches {
            let mut todo = vec![latch];
            while let Some(n) = todo.pop() {
                bfs_iters += 1;
                if bfs_iters.is_multiple_of(64) && cancelled() {
                    return Err(diagnostics::stop_no_site("analysis cancelled"));
                }
                if n == header || !members.insert(n) {
                    continue;
                }
                if !dom[node_index[&n]].contains(header_idx) {
                    return Err(diagnostics::stop_at(n, "loop has another entry"));
                }
                todo.extend(parents[&n].iter().copied());
            }
        }
        for &member in &members {
            if member != header && !parents[&member].iter().all(|p| members.contains(p)) {
                return Err(diagnostics::stop_at(member, "loop has another entry"));
            }
        }
        if !members
            .iter()
            .any(|n| children[n].iter().any(|c| !members.contains(c)))
        {
            return Err(diagnostics::stop_at(header, "loop has no exit"));
        }
        cycles.push(Cycle {
            header,
            latches: latches.clone(),
            members,
        });
    }

    // Loops must be disjoint or properly nested.
    for i in 0..cycles.len() {
        for j in i + 1..cycles.len() {
            let (a, b) = (&cycles[i], &cycles[j]);
            if a.members.is_disjoint(&b.members) {
                continue;
            }
            let a_subset = a.members.is_subset(&b.members);
            let b_subset = b.members.is_subset(&a.members);
            if a_subset == b_subset {
                return Err(diagnostics::stop_at(a.header, "loops partially overlap"));
            }
            if a_subset {
                if a.members.contains(&b.header) {
                    return Err(diagnostics::stop_at(b.header, "loops partially overlap"));
                }
            } else if b.members.contains(&a.header) {
                return Err(diagnostics::stop_at(a.header, "loops partially overlap"));
            }
        }
    }

    for (header, latches) in &by_header {
        parents
            .get_mut(header)
            .unwrap()
            .retain(|p| !latches.contains(p));
    }
    Ok(cycles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn graph(rows: Vec<Vec<u64>>) -> Map<u64, Set<u64>> {
        rows.into_iter()
            .enumerate()
            .map(|(i, preds)| (i as u64, preds.into_iter().collect()))
            .collect()
    }

    fn summarized(cycles: &[Cycle]) -> Vec<(u64, Set<u64>, Set<u64>)> {
        cycles
            .iter()
            .map(|cycle| (cycle.header, cycle.latches.clone(), cycle.members.clone()))
            .collect()
    }

    #[test]
    fn acyclic_region_has_no_cycles() {
        let mut parents = graph(vec![vec![], vec![0], vec![0], vec![1, 2]]);
        let cycles = schedule(&mut parents, 0).unwrap();
        assert!(cycles.is_empty());
        assert_eq!(parents[&3], Set::from([1, 2]));
    }

    #[test]
    fn single_latch_and_multiple_latches_are_grouped_by_header() {
        let mut parents = graph(vec![vec![], vec![0, 2], vec![1], vec![2]]);
        let cycles = schedule(&mut parents, 0).unwrap();
        assert_eq!(
            summarized(&cycles),
            vec![(1, Set::from([2]), Set::from([1, 2]))]
        );
        assert_eq!(parents[&1], Set::from([0]));

        let mut parents = graph(vec![vec![], vec![0, 2, 3], vec![1], vec![1], vec![2, 3]]);
        let cycles = schedule(&mut parents, 0).unwrap();
        assert_eq!(
            summarized(&cycles),
            vec![(1, Set::from([2, 3]), Set::from([1, 2, 3]))]
        );
        assert_eq!(parents[&1], Set::from([0]));
    }

    #[test]
    fn nested_and_sequential_loops_are_accepted() {
        let mut parents = graph(vec![
            vec![],
            vec![0, 4],
            vec![1, 3],
            vec![2],
            vec![3],
            vec![4],
        ]);
        let cycles = schedule(&mut parents, 0).unwrap();
        assert_eq!(
            summarized(&cycles),
            vec![
                (1, Set::from([4]), Set::from([1, 2, 3, 4])),
                (2, Set::from([3]), Set::from([2, 3])),
            ]
        );
        assert_eq!(parents[&1], Set::from([0]));
        assert_eq!(parents[&2], Set::from([1]));

        let mut parents = graph(vec![
            vec![],
            vec![0, 2],
            vec![1],
            vec![2, 4],
            vec![3],
            vec![4],
        ]);
        let cycles = schedule(&mut parents, 0).unwrap();
        assert_eq!(
            summarized(&cycles),
            vec![
                (1, Set::from([2]), Set::from([1, 2])),
                (3, Set::from([4]), Set::from([3, 4])),
            ]
        );
    }

    #[test]
    fn self_loop_is_a_cycle_with_an_exit() {
        let mut parents = graph(vec![vec![], vec![0, 1], vec![1]]);
        let cycles = schedule(&mut parents, 0).unwrap();
        assert_eq!(
            summarized(&cycles),
            vec![(1, Set::from([1]), Set::from([1]))]
        );
        assert_eq!(parents[&1], Set::from([0]));
    }

    #[test]
    fn irreducible_entries_and_no_exit_are_rejected() {
        // Two-entry cycle: neither node dominates the other.
        let mut parents = graph(vec![vec![], vec![0, 2], vec![0, 1], vec![1, 2]]);
        assert!(schedule(&mut parents, 0).is_err());

        // Side entry into the body bypasses the would-be header.
        let mut parents = graph(vec![vec![], vec![0, 3], vec![0, 1], vec![2], vec![3]]);
        assert!(schedule(&mut parents, 0).is_err());

        // Crossing inner cycle survives back-edge removal.
        let mut parents = graph(vec![vec![], vec![0, 2], vec![1, 3], vec![1, 2], vec![3]]);
        assert!(schedule(&mut parents, 0).is_err());

        // Loop with no edge to outside itself.
        let mut parents = graph(vec![vec![], vec![0, 2], vec![1]]);
        assert!(schedule(&mut parents, 0).is_err());
    }

    #[test]
    fn malformed_regions_are_rejected() {
        // Cycle at the root.
        let mut parents = graph(vec![vec![1], vec![0]]);
        assert!(schedule(&mut parents, 0).is_err());

        // Disconnected node.
        let mut parents = graph(vec![vec![], vec![0], vec![]]);
        assert!(schedule(&mut parents, 0).is_err());

        // Unknown predecessor.
        let mut parents = graph(vec![vec![], vec![0, 9]]);
        assert!(schedule(&mut parents, 0).is_err());

        // Missing root.
        let mut parents: Map<u64, Set<u64>> = Map::new();
        assert!(schedule(&mut parents, 0).is_err());

        // Over the 128-node default cap.
        let mut parents: Map<u64, Set<u64>> = (0..129)
            .map(|n| {
                (
                    n,
                    if n == 0 {
                        Set::new()
                    } else {
                        Set::from([n - 1])
                    },
                )
            })
            .collect();
        let err = schedule(&mut parents, 0).unwrap_err();
        assert!(err.to_string().contains("region exceeds 128 blocks"));
    }

    #[test]
    fn dynamic_bitset_handles_512_blocks_and_nested_loops() {
        // Chain of 512 blocks with a loop at (100..=300) and nested loop at (150..=200).
        let mut parents: Map<u64, Set<u64>> = (0..512)
            .map(|n| {
                let preds = if n == 0 {
                    Set::new()
                } else {
                    Set::from([n - 1])
                };
                (n, preds)
            })
            .collect();
        parents.get_mut(&100).unwrap().insert(300);
        parents.get_mut(&150).unwrap().insert(200);

        let cycles = schedule_cancellable(&mut parents, 0, 512, &|| false).unwrap();
        assert_eq!(cycles.len(), 2);
        assert_eq!(cycles[0].header, 100);
        assert_eq!(cycles[0].latches, Set::from([300]));
        assert_eq!(cycles[0].members.len(), 201);
        assert_eq!(cycles[1].header, 150);
        assert_eq!(cycles[1].latches, Set::from([200]));
        assert_eq!(cycles[1].members.len(), 51);
        assert_eq!(parents[&100], Set::from([99]));
        assert_eq!(parents[&150], Set::from([149]));

        // Over max_blocks = 512 is rejected.
        let mut too_big: Map<u64, Set<u64>> = (0..513)
            .map(|n| {
                (
                    n,
                    if n == 0 {
                        Set::new()
                    } else {
                        Set::from([n - 1])
                    },
                )
            })
            .collect();
        let err = schedule_cancellable(&mut too_big, 0, 512, &|| false).unwrap_err();
        assert!(err.to_string().contains("region exceeds 512 blocks"));
    }

    #[test]
    fn cancellation_polls_inside_dominator_loop() {
        let mut parents: Map<u64, Set<u64>> = (0..256)
            .map(|n| {
                (
                    n,
                    if n == 0 {
                        Set::new()
                    } else {
                        Set::from([n - 1])
                    },
                )
            })
            .collect();
        let calls = AtomicUsize::new(0);
        let err = schedule_cancellable(&mut parents, 0, 512, &|| {
            calls.fetch_add(1, Ordering::Relaxed) >= 3
        })
        .unwrap_err();
        assert!(err.to_string().contains("analysis cancelled"));
    }

    #[test]
    fn dynamic_bitset_word_boundaries_64_128_512() {
        for size in [64usize, 128, 512] {
            let mut bs = BitSet::empty(size);
            assert!(!bs.contains(0));
            assert!(!bs.contains(size - 1));
            bs.set(0);
            bs.set(size - 1);
            assert!(bs.contains(0));
            assert!(bs.contains(size - 1));
            assert_eq!(bs.words.len(), size.div_ceil(64));

            let all = BitSet::all(size);
            for i in 0..size {
                assert!(all.contains(i));
            }
            let mut inter = all.clone();
            inter.intersect_from(&bs);
            assert_eq!(inter, bs);

            // Schedule a graph of exact boundary size with a loop touching the last block.
            let mut parents: Map<u64, Set<u64>> = (0..size as u64)
                .map(|n| {
                    (
                        n,
                        if n == 0 {
                            Set::new()
                        } else {
                            Set::from([n - 1])
                        },
                    )
                })
                .collect();
            let header = (size / 2) as u64;
            let latch = (size - 2) as u64;
            parents.get_mut(&header).unwrap().insert(latch);
            let cycles = schedule_cancellable(&mut parents, 0, size, &|| false).unwrap();
            assert_eq!(cycles.len(), 1);
            assert_eq!(cycles[0].header, header);
            assert_eq!(cycles[0].latches, Set::from([latch]));
            assert_eq!(cycles[0].members.len(), (latch - header + 1) as usize);
        }
    }
}
