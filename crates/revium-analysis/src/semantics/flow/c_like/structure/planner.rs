//! Phase 1 of SESE structuring: validate a reducible CFG into a typed `Region` tree.
use super::*;

#[derive(Debug)]
struct LoopInfo {
    latch: u64,
    exit: u64,
}

pub(super) struct Planner<'a> {
    nodes: Map<u64, &'a Node>,
    loops: Map<u64, LoopInfo>,
    pub(super) visited: Set<u64>,
}

impl<'a> Planner<'a> {
    pub(super) fn new(p: &'a Program) -> Option<Self> {
        let nodes: Map<u64, &'a Node> = p.nodes.iter().map(|n| (n.start, n)).collect();
        let mut parents: Map<u64, Set<u64>> =
            p.nodes.iter().map(|n| (n.start, Set::new())).collect();
        for n in &p.nodes {
            for to in n.exit.successors() {
                parents.get_mut(&to)?.insert(n.start);
            }
        }
        let cycles =
            cycle::schedule_cancellable(&mut parents, p.nodes[0].start, MAX_FLOW_BLOCKS, &|| false)
                .ok()?;
        let mut loops = Map::new();
        for c in cycles {
            // Only structure single-latch, single-exit natural loops; leave
            // multi-latch or multi-exit loops explicit.
            if c.latches.len() != 1 {
                return None;
            }
            let latch = *c.latches.first()?;
            let mut exits = Set::new();
            for &m in &c.members {
                for to in nodes[&m].exit.successors() {
                    if !c.members.contains(&to) {
                        exits.insert(to);
                    }
                }
            }
            if exits.len() != 1 {
                return None;
            }
            let exit = *exits.first()?;
            // Exit target phis are supported when each phi is a clean binary
            // merge (e.g. a zero-trip bypass paired with the loop exit edge).
            if nodes[&exit].phis.iter().any(|phi| phi.incoming.len() != 2) {
                return None;
            }
            loops.insert(c.header, LoopInfo { latch, exit });
        }
        Some(Self {
            nodes,
            loops,
            visited: Set::new(),
        })
    }

    /// Compute the nearest common post-dominator of `a` and `b` in the acyclic
    /// subgraph bounded by `stop` and `active_loop`.
    fn find_merge(
        &self,
        a: u64,
        b: u64,
        stop: Option<u64>,
        active_loop: Option<(u64, u64)>,
    ) -> Option<u64> {
        let reach_a = self.reachable_ordered(a, stop, active_loop);
        let reach_b = self.reachable_set(b, stop, active_loop);
        reach_a.into_iter().find(|va| reach_b.contains(va))
    }

    fn reachable_ordered(
        &self,
        start: u64,
        stop: Option<u64>,
        active_loop: Option<(u64, u64)>,
    ) -> Vec<u64> {
        let mut seen = Set::new();
        let mut order = Vec::new();
        let mut queue = std::collections::VecDeque::from([start]);
        while let Some(va) = queue.pop_front() {
            if !seen.insert(va) {
                continue;
            }
            order.push(va);
            if Some(va) == stop {
                continue;
            }
            if active_loop.is_some_and(|(hdr, ex)| va == hdr || va == ex) {
                continue;
            }
            if let Some(n) = self.nodes.get(&va) {
                for to in n.exit.successors() {
                    if active_loop.is_some_and(|(hdr, _)| to == hdr) {
                        continue;
                    }
                    if !seen.contains(&to) {
                        queue.push_back(to);
                    }
                }
            }
        }
        order
    }

    fn reachable_set(
        &self,
        start: u64,
        stop: Option<u64>,
        active_loop: Option<(u64, u64)>,
    ) -> Set<u64> {
        self.reachable_ordered(start, stop, active_loop)
            .into_iter()
            .collect()
    }

    fn plan_switch(
        &mut self,
        bound_head: Option<u64>,
        bound_condition: Option<Use>,
        dispatch_va: u64,
    ) -> Option<(Region, Option<u64>)> {
        let dispatch = self.nodes.get(&dispatch_va).copied()?;
        let Exit::Switch {
            selector,
            default,
            cases,
            source,
            ..
        } = &dispatch.exit
        else {
            return None;
        };
        if !dispatch.phis.is_empty() {
            return None;
        }
        if !self.visited.insert(dispatch_va) {
            return None;
        }

        // Group case values by unique target, preserving ascending key order.
        let mut target_order: Vec<u64> = Vec::new();
        let mut labels_by_target: Map<u64, Vec<u32>> = Map::new();
        for &(val, target) in cases {
            if !labels_by_target.contains_key(&target) {
                target_order.push(target);
            }
            labels_by_target.entry(target).or_default().push(val);
        }
        let default_in_cases = labels_by_target.contains_key(default);

        // Determine single common join block across non-terminating case arms.
        // Allow `default == join` (compiler bounds check jumping directly past the switch).
        let mut join: Option<u64> = None;
        for &target in &target_order {
            let arm = self.nodes.get(&target).copied()?;
            if !arm.phis.is_empty() || self.visited.contains(&target) {
                return None;
            }
            match arm.exit {
                Exit::Return(_) | Exit::NoReturn | Exit::Trap => {}
                Exit::Next(to) => match join {
                    None => join = Some(to),
                    Some(j) if j == to => {}
                    Some(_) => return None,
                },
                _ => return None,
            }
        }
        let default_is_join = !default_in_cases && join == Some(*default);
        if !default_in_cases && !default_is_join {
            let def_arm = self.nodes.get(default).copied()?;
            if !def_arm.phis.is_empty() || self.visited.contains(default) {
                return None;
            }
            match def_arm.exit {
                Exit::Return(_) | Exit::NoReturn | Exit::Trap => {}
                Exit::Next(to) => match join {
                    None => join = Some(to),
                    Some(j) if j == to => {}
                    Some(_) => return None,
                },
                _ => return None,
            }
            target_order.push(*default);
        }
        if let Some(j) = join {
            let jn = self.nodes.get(&j)?;
            if target_order.contains(&j) {
                return None;
            }
            // If `join` has phis, every incoming arm (and default bypass) must provide a value.
            if !jn.phis.is_empty() {
                for &target in &target_order {
                    if matches!(self.nodes[&target].exit, Exit::Next(to) if to == j)
                        && jn
                            .phis
                            .iter()
                            .any(|phi| !phi.incoming.contains_key(&target))
                    {
                        return None;
                    }
                }
                if default_is_join {
                    let bypass_pred = bound_head.unwrap_or(dispatch_va);
                    if jn
                        .phis
                        .iter()
                        .any(|phi| !phi.incoming.contains_key(&bypass_pred))
                    {
                        return None;
                    }
                }
            }
        }

        let mut arms = Vec::with_capacity(target_order.len());
        for &target in &target_order {
            self.visited.insert(target);
            let vals = labels_by_target.remove(&target).unwrap_or_default();
            let is_default = target == *default;
            arms.push((vals, is_default, target));
        }

        Some((
            Region::Switch {
                bound_head,
                bound_condition,
                node: dispatch_va,
                selector: *selector,
                source: *source,
                arms,
                join,
                default_is_join,
            },
            join,
        ))
    }

    fn match_bounded_switch(&self, head_va: u64, condition: Use, yes: u64, no: u64) -> Option<u64> {
        let head = self.nodes.get(&head_va).copied()?;
        let Use::Def(cond_id) = condition else {
            return None;
        };
        let cond_assign = head.body.iter().find(|a| a.output.id == cond_id)?;
        let check = |dispatch_va: u64, default_va: u64| -> bool {
            let Some(dn) = self.nodes.get(&dispatch_va).copied() else {
                return false;
            };
            if !dn.phis.is_empty() || self.visited.contains(&dispatch_va) {
                return false;
            }
            if dn.body.iter().any(|a| !optimize::is_pure_op(a.expr)) {
                return false;
            }
            let Exit::Switch {
                selector,
                default,
                cases,
                ..
            } = &dn.exit
            else {
                return false;
            };
            if *default != default_va || cases.is_empty() {
                return false;
            }
            let n = cases.len() as u64;
            let base_key = cases[0].0;
            // Verify keys are contiguous ascending `base_key..base_key + n`.
            if !cases
                .iter()
                .enumerate()
                .all(|(idx, &(k, _))| base_key.checked_add(idx as u32) == Some(k))
            {
                return false;
            }
            let sel_matches = |sel: Use| -> bool {
                if base_key == 0 && sel == *selector {
                    return true;
                }
                // Match biased index check (`sub idx, base_key` / `add idx, -base_key`)
                // when the switch selector remains pre-bias.
                if base_key != 0
                    && let Use::Def(sid) = sel
                    && let Some(assign) = head
                        .body
                        .iter()
                        .chain(dn.body.iter())
                        .find(|a| a.output.id == sid)
                {
                    return matches!(
                        assign.expr,
                        Op::SubImmediate(orig, b) if orig == *selector && b == base_key
                    ) || matches!(
                        assign.expr,
                        Op::SubImm64(orig, b) if orig == *selector && b == u64::from(base_key)
                    ) || matches!(
                        assign.expr,
                        Op::AddImmediate(orig, k)
                            if orig == *selector && k.wrapping_neg() == base_key
                    ) || matches!(
                        assign.expr,
                        Op::AddImm64(orig, k)
                            if orig == *selector && k.wrapping_neg() == u64::from(base_key)
                    );
                }
                false
            };
            match cond_assign.expr {
                Op::UnsignedLeImmediate(sel, k) => sel_matches(sel) && u64::from(k) + 1 == n,
                Op::UnsignedLeImm64(sel, k) => sel_matches(sel) && k.saturating_add(1) == n,
                Op::UnsignedLtImmediate(sel, k) => sel_matches(sel) && u64::from(k) == n,
                Op::UnsignedLtImm64(sel, k) => sel_matches(sel) && k == n,
                _ => false,
            }
        };
        // Exact unsigned in-bounds polarity: `sel <= max` / `sel < count` must
        // branch `yes` -> `dispatch` and `no` -> `default`.
        if check(yes, no) { Some(yes) } else { None }
    }

    pub(super) fn plan_seq(
        &mut self,
        mut cur: u64,
        mut prev: Option<u64>,
        stop: Option<u64>,
        active_loop: Option<(u64, u64)>,
        depth: usize,
    ) -> Option<Region> {
        if depth > 24 {
            return None;
        }
        let mut items = Vec::new();
        loop {
            if Some(cur) == stop {
                if let Some(from) = prev {
                    items.push(Region::MergeEdge { from, target: cur });
                }
                break;
            }
            if let Some((hdr, ex)) = active_loop {
                if cur == hdr && prev.is_some() {
                    items.push(Region::BackEdge {
                        from: prev?,
                        header: hdr,
                    });
                    break;
                }
                if cur == ex {
                    items.push(Region::Break {
                        from: prev?,
                        exit: ex,
                    });
                    break;
                }
            }

            // Enter a clean single-exit natural loop if `cur` is its header and
            // we are not already structuring it.
            if self.loops.contains_key(&cur) && active_loop.is_none_or(|(h, _)| h != cur) {
                let entry_pred = prev?;
                let (latch, exit) = {
                    let info = &self.loops[&cur];
                    // Ensure every header phi has exactly (entry_pred, latch).
                    let hdr_node = self.nodes[&cur];
                    for phi in &hdr_node.phis {
                        if phi.incoming.len() != 2
                            || !phi.incoming.contains_key(&entry_pred)
                            || !phi.incoming.contains_key(&info.latch)
                        {
                            return None;
                        }
                    }
                    (info.latch, info.exit)
                };
                let body = self.plan_seq(cur, None, Some(exit), Some((cur, exit)), depth + 1)?;
                items.push(Region::Loop {
                    entry_pred,
                    header: cur,
                    latch,
                    body: Box::new(body),
                });
                // `Region::Break` emits any loop-exit phi assignments directly.
                prev = None;
                cur = exit;
                continue;
            }

            if !self.visited.insert(cur) {
                return None;
            }
            let node = self.nodes.get(&cur).copied()?;
            match &node.exit {
                Exit::Return(_) => {
                    items.push(Region::Return(cur));
                    break;
                }
                Exit::NoReturn => {
                    items.push(Region::NoReturn(cur));
                    break;
                }
                Exit::Trap => {
                    items.push(Region::Trap(cur));
                    break;
                }
                Exit::Switch { .. } => {
                    // Undo the speculative visit so `plan_switch` claims it cleanly.
                    self.visited.remove(&cur);
                    let (sw, join) = self.plan_switch(None, None, cur)?;
                    items.push(sw);
                    if let Some(j) = join {
                        prev = None;
                        cur = j;
                        continue;
                    }
                    break;
                }
                Exit::Next(to) => {
                    let to = *to;
                    items.push(Region::Block(cur));
                    prev = Some(cur);
                    cur = to;
                }
                Exit::If { condition, yes, no } => {
                    let (condition, yes, no) = (*condition, *yes, *no);
                    // Recognize the 2-block bounded jump-table switch pattern:
                    // `if (sel > max) goto default; dispatch: switch (sel) { ... }`
                    if active_loop.is_none_or(|(hdr, _)| no != hdr && yes != hdr)
                        && let Some(dispatch_va) =
                            self.match_bounded_switch(cur, condition, yes, no)
                    {
                        let (sw, join) =
                            self.plan_switch(Some(cur), Some(condition), dispatch_va)?;
                        if active_loop.is_some_and(|(hdr, _)| join == Some(hdr)) {
                            return None;
                        }
                        items.push(sw);
                        if let Some(j) = join {
                            prev = None;
                            cur = j;
                            continue;
                        }
                        break;
                    }
                    // Check for a direct loop-exit guard inside an active loop.
                    if let Some((hdr, ex)) = active_loop {
                        if yes == ex && no != ex {
                            items.push(Region::LoopExitGuard {
                                node: cur,
                                exit: ex,
                                condition,
                                exit_on_true: true,
                            });
                            prev = Some(cur);
                            cur = no;
                            if cur == hdr {
                                items.push(Region::BackEdge {
                                    from: node.start,
                                    header: hdr,
                                });
                                break;
                            }
                            continue;
                        }
                        if no == ex && yes != ex {
                            items.push(Region::LoopExitGuard {
                                node: cur,
                                exit: ex,
                                condition,
                                exit_on_true: false,
                            });
                            prev = Some(cur);
                            cur = yes;
                            if cur == hdr {
                                items.push(Region::BackEdge {
                                    from: node.start,
                                    header: hdr,
                                });
                                break;
                            }
                            continue;
                        }
                    }

                    let merge = self
                        .find_merge(yes, no, stop, active_loop)
                        .or_else(|| (Some(yes) == stop || Some(no) == stop).then_some(stop?));
                    // Only accept merges that match binary phis (2 predecessors)
                    // for `IfSingle` joins; allow >= 2 on multi-arm `IfElse` merges.
                    let is_single_arm = merge == Some(yes) || merge == Some(no);
                    if let Some(j) = merge
                        && let Some(jn) = self.nodes.get(&j)
                        && if is_single_arm {
                            jn.phis.iter().any(|phi| phi.incoming.len() != 2)
                        } else {
                            jn.phis.iter().any(|phi| phi.incoming.len() < 2)
                        }
                    {
                        return None;
                    }
                    if merge == Some(yes) {
                        // Single-arm if (!condition) { no ... }
                        let body =
                            self.plan_seq(no, Some(cur), Some(yes), active_loop, depth + 1)?;
                        items.push(Region::IfSingle {
                            head: cur,
                            condition,
                            negate: true,
                            body: Box::new(body),
                            join: yes,
                        });
                        prev = Some(cur);
                        cur = yes;
                    } else if merge == Some(no) {
                        // Single-arm if (condition) { yes ... }
                        let body =
                            self.plan_seq(yes, Some(cur), Some(no), active_loop, depth + 1)?;
                        items.push(Region::IfSingle {
                            head: cur,
                            condition,
                            negate: false,
                            body: Box::new(body),
                            join: no,
                        });
                        prev = Some(cur);
                        cur = no;
                    } else {
                        // Two-arm if / else diamond (or both arms return/break).
                        // Inherit `stop` when there is no closer inner merge so an
                        // outer shared target is not prematurely consumed.
                        let inner_stop = merge.or(stop);
                        let yes_reg =
                            self.plan_seq(yes, Some(cur), inner_stop, active_loop, depth + 1)?;
                        let no_reg =
                            self.plan_seq(no, Some(cur), inner_stop, active_loop, depth + 1)?;
                        items.push(Region::IfElse {
                            head: cur,
                            condition,
                            yes: Box::new(yes_reg),
                            no: Box::new(no_reg),
                            join: merge,
                        });
                        if let Some(j) = merge {
                            prev = Some(cur);
                            cur = j;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        Some(Region::Seq(items))
    }
}
