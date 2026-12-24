//! Natural loops in one reducible region. Back edges are identified by
//! dominance on the original graph, then removed from `parents`.
use super::*;

pub(super) struct Cycle {
    pub header: u64,
    pub latches: Set<u64>,
    pub members: Set<u64>,
}

pub(super) fn schedule(parents: &mut Map<u64, Set<u64>>, root: u64) -> Result<Vec<Cycle>> {
    ensure!(
        parents.len() <= 128 && parents.get(&root).is_some_and(Set::is_empty),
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

    // Dominators on the original graph, by monotone intersection. Sets only
    // shrink from the initial universe, and the pass count is bounded.
    let bits: Map<_, _> = parents
        .keys()
        .enumerate()
        .map(|(i, &n)| (n, 1u128 << i))
        .collect();
    let all = bits.values().fold(0, |a, b| a | b);
    let mut dom: Map<_, _> = parents.keys().map(|&n| (n, all)).collect();
    dom.insert(root, bits[&root]);
    // After k passes every path of length <= k has contributed.
    let limit = parents.len() + 1;
    let mut converged = false;
    for _ in 0..limit {
        let mut changed = false;
        for &n in parents.keys() {
            if n == root {
                continue;
            }
            let preds = &parents[&n];
            if preds.is_empty() {
                return Err(diagnostics::stop_at(n, "disconnected region"));
            }
            let next = preds.iter().fold(all, |mask, p| mask & dom[p]) | bits[&n];
            if dom[&n] != next {
                dom.insert(n, next);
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
        for &to in outs {
            if dom[&from] & bits[&to] != 0 {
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
    for (&header, latches) in &by_header {
        let mut members = Set::from([header]);
        for &latch in latches {
            let mut todo = vec![latch];
            while let Some(n) = todo.pop() {
                if n == header || !members.insert(n) {
                    continue;
                }
                if dom[&n] & bits[&header] == 0 {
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

        // Over the 128-node cap.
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
        assert!(schedule(&mut parents, 0).is_err());
    }
}
