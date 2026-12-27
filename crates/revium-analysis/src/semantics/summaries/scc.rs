//! Deterministic, bounded Tarjan SCC condensation for direct call graphs.
//!
//! Cyclic components (`self-loop` or `size > 1`) are detected cleanly within
//! `max_scc_size` / `max_scc_iters` bounds so interprocedural summarization
//! never hangs, panics, or leaks optimistic preservation across cycles.

use std::collections::{BTreeMap, BTreeSet};

/// Result of classifying a call subgraph around a root function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SccComponent {
    pub(crate) members: Vec<u64>,
    pub(crate) is_cyclic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SccResult {
    /// Strongly connected components in deterministic reverse-topological order
    /// (callees before callers).
    pub(crate) components: Vec<SccComponent>,
    /// True if traversal hit `max_nodes` before finishing condensation.
    pub(crate) budget_exhausted: bool,
    /// True if any cyclic component exceeded `max_scc_size`.
    pub(crate) scc_size_exceeded: bool,
}

/// Compute strongly connected components of `adj` deterministically using
/// iterative Tarjan's algorithm (no unbounded recursion stack).
pub(crate) fn tarjan_sccs(
    roots: &[u64],
    adj: &BTreeMap<u64, Vec<u64>>,
    max_nodes: usize,
    max_scc_size: usize,
) -> SccResult {
    let mut index_counter: usize = 0;
    let mut indices: BTreeMap<u64, usize> = BTreeMap::new();
    let mut lowlink: BTreeMap<u64, usize> = BTreeMap::new();
    let mut on_stack: BTreeSet<u64> = BTreeSet::new();
    let mut tarjan_stack: Vec<u64> = Vec::new();
    let mut components: Vec<SccComponent> = Vec::new();
    let mut budget_exhausted = false;
    let mut scc_size_exceeded = false;

    let mut sorted_roots: Vec<u64> = roots.to_vec();
    sorted_roots.sort_unstable();
    sorted_roots.dedup();

    // Explicit call frames: (node, next_edge_idx)
    let mut call_stack: Vec<(u64, usize)> = Vec::new();

    for root in sorted_roots {
        if indices.contains_key(&root) {
            continue;
        }
        if indices.len() >= max_nodes {
            budget_exhausted = true;
            break;
        }
        indices.insert(root, index_counter);
        lowlink.insert(root, index_counter);
        index_counter += 1;
        tarjan_stack.push(root);
        on_stack.insert(root);
        call_stack.push((root, 0));

        while let Some((v, edge_idx)) = call_stack.last_mut() {
            let v_node = *v;
            let next_neighbor = adj
                .get(&v_node)
                .and_then(|list| list.get(*edge_idx))
                .copied();
            if let Some(w) = next_neighbor {
                *edge_idx += 1;
                if !indices.contains_key(&w) {
                    if indices.len() >= max_nodes {
                        budget_exhausted = true;
                        continue;
                    }
                    indices.insert(w, index_counter);
                    lowlink.insert(w, index_counter);
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack.insert(w);
                    call_stack.push((w, 0));
                } else if on_stack.contains(&w) {
                    let w_idx = indices[&w];
                    let v_low = lowlink.get_mut(&v_node).unwrap();
                    if w_idx < *v_low {
                        *v_low = w_idx;
                    }
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    let v_low = lowlink[&v_node];
                    let p_low = lowlink.get_mut(&parent).unwrap();
                    if v_low < *p_low {
                        *p_low = v_low;
                    }
                }
                if lowlink[&v_node] == indices[&v_node] {
                    let mut members = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack.remove(&w);
                        members.push(w);
                        if w == v_node {
                            break;
                        }
                    }
                    members.sort_unstable();
                    let self_loop = members.len() == 1
                        && adj.get(&v_node).is_some_and(|list| list.contains(&v_node));
                    let is_cyclic = members.len() > 1 || self_loop;
                    if is_cyclic && members.len() > max_scc_size {
                        scc_size_exceeded = true;
                    }
                    components.push(SccComponent { members, is_cyclic });
                }
            }
        }
    }

    SccResult {
        components,
        budget_exhausted,
        scc_size_exceeded,
    }
}

/// Return all nodes participating in any cyclic SCC (self-loop or mutual recursion).
pub(crate) fn cyclic_nodes(result: &SccResult) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for comp in &result.components {
        if comp.is_cyclic {
            out.extend(comp.members.iter().copied());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tarjan_detects_self_and_mutual_recursion_deterministically() {
        let mut adj = BTreeMap::new();
        adj.insert(1, vec![2]);
        adj.insert(2, vec![1, 3]);
        adj.insert(3, vec![3]);
        adj.insert(4, vec![5]);
        adj.insert(5, vec![]);

        let res = tarjan_sccs(&[1, 4], &adj, 32, 8);
        assert!(!res.budget_exhausted);
        assert!(!res.scc_size_exceeded);
        let cyc = cyclic_nodes(&res);
        assert_eq!(cyc, BTreeSet::from([1, 2, 3]));
    }

    #[test]
    fn tarjan_flags_scc_size_exceeded() {
        let mut adj = BTreeMap::new();
        adj.insert(10, vec![11]);
        adj.insert(11, vec![12]);
        adj.insert(12, vec![10]);
        let res = tarjan_sccs(&[10], &adj, 32, 2);
        assert!(res.scc_size_exceeded);
        assert_eq!(cyclic_nodes(&res), BTreeSet::from([10, 11, 12]));
    }
}
