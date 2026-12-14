//! One reducible loop. All other edges must admit a forward schedule.
use super::*;

pub(super) struct Cycle {
    pub header: u64,
    pub latch: u64,
    pub members: Set<u64>,
}

fn visit(
    v: u64,
    children: &Map<u64, Vec<u64>>,
    seen: &mut Set<u64>,
    path: &mut Set<u64>,
    edge: &mut Option<(u64, u64)>,
) -> Result<()> {
    seen.insert(v);
    path.insert(v);
    for &next in &children[&v] {
        if path.contains(&next) {
            ensure!(edge.replace((next, v)).is_none(), "multiple back edges");
        } else if !seen.contains(&next) {
            visit(next, children, seen, path, edge)?;
        }
    }
    path.remove(&v);
    Ok(())
}

pub(super) fn schedule(parents: &mut Map<u64, Set<u64>>, root: u64) -> Result<Option<Cycle>> {
    ensure!(
        parents.len() <= 128 && parents.get(&root).is_some_and(Set::is_empty),
        "invalid region entry or size"
    );
    let mut children: Map<_, _> = parents.keys().map(|&n| (n, vec![])).collect();
    for (&n, pred) in parents.iter() {
        for p in pred {
            children.get_mut(p).context("unknown predecessor")?.push(n);
        }
    }
    let mut seen = Set::new();
    let mut edge = None;
    visit(root, &children, &mut seen, &mut Set::new(), &mut edge)?;
    ensure!(seen.len() == parents.len(), "disconnected region");
    let Some((header, latch)) = edge else {
        return Ok(None);
    };
    parents.get_mut(&header).unwrap().remove(&latch);
    // Reverse closure must stop at the header. Reaching root means a second entry.
    let mut members = Set::from([header]);
    let mut todo = vec![latch];
    while let Some(n) = todo.pop() {
        ensure!(n != root, "loop has another entry");
        if members.insert(n) {
            todo.extend(&parents[&n]);
        }
    }
    ensure!(
        members
            .iter()
            .any(|n| children[n].iter().any(|c| !members.contains(c))),
        "loop has no exit"
    );
    Ok(Some(Cycle {
        header,
        latch,
        members,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn multiple_latches_side_entry_and_no_exit_are_rejected() {
        for incoming in [
            vec![vec![], vec![0, 2, 3], vec![1], vec![1], vec![1]],
            vec![vec![], vec![0, 2], vec![0, 1], vec![1]],
            vec![vec![], vec![0, 2], vec![1]],
        ] {
            let mut parents = incoming
                .into_iter()
                .enumerate()
                .map(|(i, p)| (i as u64, p.into_iter().collect()))
                .collect();
            assert!(schedule(&mut parents, 0).is_err());
        }
    }
}
