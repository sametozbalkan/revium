//! Composable two-phase SESE (single-entry, single-exit) control-flow
//! structuring for reducible multi-branch and branch-inside-loop regions.
//!
//! Phase 1 validates the entire CFG into a typed `Region` tree and proves that
//! every block in `Program::nodes` is covered exactly once. Any irreducible,
//! multi-latch, multi-exit, or ambiguous merge returns `None` so `View::control`
//! falls back cleanly to explicit `block_...` / `phi(...)` / `goto`.
use super::*;

#[derive(Debug)]
struct LoopInfo {
    latch: u64,
    exit: u64,
}

#[derive(Debug)]
enum Region {
    Seq(Vec<Region>),
    Block(u64),
    Return(u64),
    NoReturn(u64),
    Trap(u64),
    MergeEdge {
        from: u64,
        target: u64,
    },
    BackEdge {
        from: u64,
        header: u64,
    },
    Break {
        from: u64,
        exit: u64,
    },
    LoopExitGuard {
        node: u64,
        exit: u64,
        condition: Use,
        exit_on_true: bool,
    },
    Switch {
        bound_head: Option<u64>,
        bound_condition: Option<Use>,
        node: u64,
        selector: Use,
        source: Span,
        /// `(case_values_for_this_arm, includes_default, target_va)`
        arms: Vec<(Vec<u32>, bool, u64)>,
        /// Common join block when continuing arms terminate with `Next(join)`.
        join: Option<u64>,
        /// True when `default` bypasses directly to `join` without its own arm block.
        default_is_join: bool,
    },
    IfSingle {
        head: u64,
        condition: Use,
        negate: bool,
        body: Box<Region>,
        join: u64,
    },
    IfElse {
        head: u64,
        condition: Use,
        yes: Box<Region>,
        no: Box<Region>,
        join: Option<u64>,
    },
    Loop {
        entry_pred: u64,
        header: u64,
        latch: u64,
        body: Box<Region>,
    },
}

struct Planner<'a> {
    nodes: Map<u64, &'a Node>,
    loops: Map<u64, LoopInfo>,
    visited: Set<u64>,
}

impl<'a> Planner<'a> {
    fn new(p: &'a Program) -> Option<Self> {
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

    fn plan_seq(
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

impl View {
    /// Try composable SESE structuring for reducible multi-branch / branch-in-loop
    /// graphs. Returns `true` only if every block in `p.nodes` is covered once.
    pub(super) fn structured_sese(&mut self, p: &Program) -> bool {
        if p.nodes.len() <= 1 || p.call.is_some() {
            return false;
        }
        let Some(mut planner) = Planner::new(p) else {
            return false;
        };
        let Some(root) = planner.plan_seq(p.nodes[0].start, None, None, None, 0) else {
            return false;
        };
        if planner.visited.len() != p.nodes.len() {
            return false;
        }
        let nodes: Map<u64, &Node> = p.nodes.iter().map(|n| (n.start, n)).collect();
        self.emit_region(&nodes, &root, 1);
        true
    }

    fn live_phis<'a>(&self, n: &'a Node) -> Vec<&'a Phi> {
        n.phis
            .iter()
            .filter(|phi| self.bindings.contains_key(&phi.output.id))
            .collect()
    }

    fn emit_seq(&mut self, nodes: &Map<u64, &Node>, items: &[Region], depth: usize) {
        let mut idx = 0usize;
        while idx < items.len() {
            // Pattern 1: fold nested `IfSingle` chains into `if (a && b && ...) { ... }`.
            // When all atoms are negated and the body returns directly before a shared
            // trailing return, flip to idiomatic `if (a || b) { return join; } return arm;`.
            if let Region::IfSingle {
                head,
                condition,
                negate,
                body,
                join,
            } = &items[idx]
            {
                let mut combined = cond::Cond::atom(*head, nodes[head].end, *condition, *negate);
                let mut cur_body: &Region = body;
                let mut cur_head = *head;
                let mut folded_any = false;
                let join_phis = self.live_phis(nodes[join]);

                while combined.term_count() < cond::MAX_COND_TERMS {
                    let Some((next_if, tail_merge_from)) = unwrap_nested_if_single(cur_body) else {
                        break;
                    };
                    let Region::IfSingle {
                        head: h2,
                        condition: c2,
                        negate: n2,
                        body: b2,
                        join: j2,
                    } = next_if
                    else {
                        break;
                    };
                    if j2 != join {
                        break;
                    }
                    if let Some(mf) = tail_merge_from
                        && mf != *h2
                    {
                        break;
                    }
                    // Every live phi at `join` must receive the identical value from both guards.
                    if join_phis
                        .iter()
                        .any(|phi| phi.incoming.get(&cur_head) != phi.incoming.get(h2))
                    {
                        break;
                    }
                    let Some((extra_sites, inserted)) =
                        self.prepare_pure_cond_block(nodes[h2], *c2, false)
                    else {
                        break;
                    };
                    let rhs =
                        cond::Cond::atom(*h2, nodes[h2].end, *c2, *n2).with_origins(&extra_sites);
                    let candidate = cond::Cond::and(combined.clone(), rhs);
                    if candidate.render(self, true).len() > cond::MAX_COND_LEN {
                        self.rollback_inline(&inserted);
                        break;
                    }
                    combined = candidate;
                    cur_body = b2;
                    cur_head = *h2;
                    folded_any = true;
                }

                if folded_any {
                    // Check De Morgan flip: `if (!a && !b) { return r; } return j;`
                    // -> `if (a || b) { return j; } return r;`.
                    if combined.is_all_negated()
                        && combined.all_equality_like(self)
                        && join_phis.is_empty()
                        && let Some(arm_ret_va) = single_return_va(cur_body)
                        && idx + 1 == items.len() - 1
                        && let Region::Return(join_ret_va) = items[idx + 1]
                        && join_ret_va == *join
                    {
                        self.body(nodes[head], depth);
                        let flipped = combined.negated();
                        self.emit_cond(depth, &flipped, true);
                        let jn = nodes[&join_ret_va];
                        self.body(jn, depth + 1);
                        self.ret(jn, depth + 1);
                        self.push(depth, nodes[head].end, "}");
                        let an = nodes[&arm_ret_va];
                        self.body(an, depth);
                        self.ret(an, depth);
                        idx += 2;
                        continue;
                    }

                    let head_node = nodes[head];
                    self.body(head_node, depth);
                    for phi in join_phis {
                        if let Some(&bypass) = phi.incoming.get(head) {
                            self.emit_phi_decl_or_assign(depth, head_node.end, phi, bypass);
                        }
                    }
                    self.emit_cond(depth, &combined, true);
                    self.emit_region(nodes, cur_body, depth + 1);
                    self.push(depth, head_node.end, "}");
                    idx += 1;
                    continue;
                }

                // Pattern 2: fold consecutive `IfSingle`s returning the identical constant
                // or pure value into `if (a || b) { return v; }`.
                if let Some(r1_va) = single_return_va(body)
                    && let Exit::Return(Some(r1_val)) = nodes[&r1_va].exit
                    && nodes[&r1_va].body.is_empty()
                    && nodes[&r1_va].phis.is_empty()
                    && nodes[&r1_va].frame.is_empty()
                    && nodes[&r1_va].marker.is_none()
                    && nodes[&r1_va].padding.is_empty()
                {
                    let mut or_cond = cond::Cond::atom(*head, nodes[head].end, *condition, *negate);
                    let mut end_idx = idx + 1;
                    let mut extra_ret_spans = vec![nodes[&r1_va].end];
                    while end_idx < items.len() && or_cond.term_count() < cond::MAX_COND_TERMS {
                        let Region::IfSingle {
                            head: h2,
                            condition: c2,
                            negate: n2,
                            body: b2,
                            ..
                        } = &items[end_idx]
                        else {
                            break;
                        };
                        let Some(r2_va) = single_return_va(b2) else {
                            break;
                        };
                        let r2_node = nodes[&r2_va];
                        if !r2_node.body.is_empty()
                            || !r2_node.phis.is_empty()
                            || !r2_node.frame.is_empty()
                            || r2_node.marker.is_some()
                            || !r2_node.padding.is_empty()
                        {
                            break;
                        }
                        let Exit::Return(Some(r2_val)) = r2_node.exit else {
                            break;
                        };
                        if r2_val != r1_val {
                            break;
                        }
                        let Some((extra_sites, inserted)) =
                            self.prepare_pure_cond_block(nodes[h2], *c2, false)
                        else {
                            break;
                        };
                        let rhs = cond::Cond::atom(*h2, nodes[h2].end, *c2, *n2)
                            .with_origins(&extra_sites);
                        let candidate = cond::Cond::or(or_cond.clone(), rhs);
                        if candidate.render(self, true).len() > cond::MAX_COND_LEN {
                            self.rollback_inline(&inserted);
                            break;
                        }
                        or_cond = candidate;
                        extra_ret_spans.push(r2_node.end);
                        end_idx += 1;
                    }
                    if end_idx > idx + 1 {
                        self.body(nodes[head], depth);
                        self.emit_cond(depth, &or_cond, true);
                        extra_ret_spans.sort_unstable_by_key(|s| s.va);
                        extra_ret_spans.dedup();
                        self.rows.push(SourceRow {
                            depth: depth + 1,
                            origins: extra_ret_spans,
                            text: format!("return {};", self.raw(r1_val)),
                        });
                        self.push(depth, nodes[head].end, "}");
                        idx = end_idx;
                        continue;
                    }
                }
            }

            // Pattern 3: fold consecutive `LoopExitGuard`s targeting the same exit
            // with identical exit-phi values into `if (a || b) { ... break; }`.
            if let Region::LoopExitGuard {
                node,
                exit,
                condition,
                exit_on_true,
            } = &items[idx]
            {
                let exit_phis = self.live_phis(nodes[exit]);
                let mut or_cond =
                    cond::Cond::atom(*node, nodes[node].end, *condition, !*exit_on_true);
                let mut end_idx = idx + 1;
                while end_idx < items.len() && or_cond.term_count() < cond::MAX_COND_TERMS {
                    let Region::LoopExitGuard {
                        node: n2,
                        exit: e2,
                        condition: c2,
                        exit_on_true: t2,
                    } = &items[end_idx]
                    else {
                        break;
                    };
                    if e2 != exit
                        || exit_phis
                            .iter()
                            .any(|phi| phi.incoming.get(node) != phi.incoming.get(n2))
                    {
                        break;
                    }
                    let Some((extra_sites, inserted)) =
                        self.prepare_pure_cond_block(nodes[n2], *c2, false)
                    else {
                        break;
                    };
                    let rhs =
                        cond::Cond::atom(*n2, nodes[n2].end, *c2, !*t2).with_origins(&extra_sites);
                    let candidate = cond::Cond::or(or_cond.clone(), rhs);
                    if candidate.render(self, true).len() > cond::MAX_COND_LEN {
                        self.rollback_inline(&inserted);
                        break;
                    }
                    or_cond = candidate;
                    end_idx += 1;
                }
                if end_idx > idx + 1 {
                    let n = nodes[node];
                    self.body(n, depth);
                    self.emit_cond(depth, &or_cond, true);
                    for phi in exit_phis {
                        if let Some(&val) = phi.incoming.get(node) {
                            self.push(
                                depth + 1,
                                n.end,
                                format!(
                                    "{} = {};",
                                    self.var_name(phi.output),
                                    self.phi_value(phi.output, val)
                                ),
                            );
                        }
                    }
                    self.push(depth + 1, n.end, "break;");
                    self.push(depth, n.end, "}");
                    idx = end_idx;
                    continue;
                }
            }

            self.emit_region(nodes, &items[idx], depth);
            idx += 1;
        }
    }

    fn emit_region(&mut self, nodes: &Map<u64, &Node>, reg: &Region, depth: usize) {
        match reg {
            Region::Seq(items) => {
                self.emit_seq(nodes, items, depth);
            }
            Region::Block(va) => {
                self.body(nodes[va], depth);
            }
            Region::Return(va) => {
                let n = nodes[va];
                self.body(n, depth);
                self.ret(n, depth);
            }
            Region::NoReturn(va) => {
                let n = nodes[va];
                self.body(n, depth);
                self.push(depth, n.end, "/* noreturn */");
            }
            Region::Trap(va) => {
                let n = nodes[va];
                self.body(n, depth);
                self.push(depth, n.end, "trap();");
            }
            Region::MergeEdge { from, target } => {
                let from_node = nodes[from];
                let join = nodes[target];
                for phi in self.live_phis(join) {
                    if let Some(&val) = phi.incoming.get(from) {
                        self.push(
                            depth,
                            from_node.end,
                            format!(
                                "{} = {};",
                                self.var_name(phi.output),
                                self.phi_value(phi.output, val)
                            ),
                        );
                    }
                }
            }
            Region::BackEdge { from, header } => {
                let latch = nodes[from];
                let hdr = nodes[header];
                let phis = self.live_phis(hdr);
                let stage = phis.iter().any(|p| {
                    let next = p.incoming[from];
                    phis.iter().any(|other| next == Use::Def(other.output.id))
                });
                for phi in &phis {
                    let val = phi.incoming[from];
                    let lhs = if stage {
                        format!("{} next{}", ty(phi.output.ty), phi.output.id)
                    } else {
                        self.var_name(phi.output)
                    };
                    self.push(
                        depth,
                        latch.end,
                        format!("{lhs} = {};", self.phi_value(phi.output, val)),
                    );
                }
                if stage {
                    for phi in &phis {
                        self.push(
                            depth,
                            latch.end,
                            format!("{} = next{};", self.var_name(phi.output), phi.output.id),
                        );
                    }
                }
            }
            Region::Break { from, exit } => {
                let from_node = nodes[from];
                let exit_node = nodes[exit];
                for phi in self.live_phis(exit_node) {
                    if let Some(&val) = phi.incoming.get(from) {
                        self.push(
                            depth,
                            from_node.end,
                            format!(
                                "{} = {};",
                                self.var_name(phi.output),
                                self.phi_value(phi.output, val)
                            ),
                        );
                    }
                }
                self.push(depth, from_node.end, "break;");
            }
            Region::Switch {
                bound_head,
                bound_condition,
                node,
                selector,
                source,
                arms,
                join,
                default_is_join,
            } => {
                if let Some(bh) = bound_head {
                    self.body(nodes[bh], depth);
                }
                let dispatch = nodes[node];
                self.body(dispatch, depth);
                let join_phis = join.map(|j| self.live_phis(nodes[&j])).unwrap_or_default();
                if !join_phis.is_empty() {
                    let decl_site = bound_head.map_or(dispatch.end, |bh| nodes[&bh].end);
                    for phi in &join_phis {
                        self.emit_phi_decl_once(depth, decl_site, phi);
                    }
                }
                let sel = self.word(*selector);
                let mut hdr_origins = vec![*source];
                if let Some(bh) = bound_head {
                    let bh_node = nodes[bh];
                    if let Some(cond) = bound_condition {
                        for s in self.sites(bh_node.end, *cond) {
                            if !hdr_origins.contains(&s) {
                                hdr_origins.push(s);
                            }
                        }
                    } else if !hdr_origins.contains(&bh_node.end) {
                        hdr_origins.push(bh_node.end);
                    }
                }
                self.rows.push(SourceRow {
                    depth,
                    origins: hdr_origins,
                    text: format!("switch ({sel}) {{"),
                });
                for (vals, is_default, target) in arms {
                    for &v in vals {
                        self.push(depth + 1, *source, format!("case {v}:"));
                    }
                    if *is_default {
                        let mut def_origins = vec![*source];
                        if let Some(bh) = bound_head {
                            def_origins.push(nodes[bh].end);
                        }
                        self.rows.push(SourceRow {
                            depth: depth + 1,
                            origins: def_origins,
                            text: "default:".to_owned(),
                        });
                    }
                    let arm = nodes[target];
                    self.body(arm, depth + 2);
                    match arm.exit {
                        Exit::Return(_) => self.ret(arm, depth + 2),
                        Exit::NoReturn => self.push(depth + 2, arm.end, "/* noreturn */"),
                        Exit::Trap => self.push(depth + 2, arm.end, "trap();"),
                        Exit::Next(_) if join.is_some() => {
                            for phi in &join_phis {
                                if let Some(&val) = phi.incoming.get(target) {
                                    self.push(
                                        depth + 2,
                                        arm.end,
                                        format!(
                                            "{} = {};",
                                            self.var_name(phi.output),
                                            self.phi_value(phi.output, val)
                                        ),
                                    );
                                }
                            }
                            self.push(depth + 2, arm.end, "break;");
                        }
                        _ => {}
                    }
                }
                if *default_is_join {
                    let bypass_pred = bound_head.unwrap_or(*node);
                    let mut def_origins = vec![*source];
                    if let Some(bh) = bound_head {
                        def_origins.push(nodes[bh].end);
                    }
                    self.rows.push(SourceRow {
                        depth: depth + 1,
                        origins: def_origins,
                        text: "default:".to_owned(),
                    });
                    for phi in &join_phis {
                        if let Some(&val) = phi.incoming.get(&bypass_pred) {
                            self.push(
                                depth + 2,
                                nodes[&bypass_pred].end,
                                format!(
                                    "{} = {};",
                                    self.var_name(phi.output),
                                    self.phi_value(phi.output, val)
                                ),
                            );
                        }
                    }
                    self.push(depth + 2, nodes[&bypass_pred].end, "break;");
                }
                self.push(depth, *source, "}");
            }
            Region::LoopExitGuard {
                node,
                exit,
                condition,
                exit_on_true,
            } => {
                let n = nodes[node];
                let exit_node = nodes[exit];
                self.body(n, depth);
                self.guard_sese(n, depth, *condition, !*exit_on_true);
                for phi in self.live_phis(exit_node) {
                    if let Some(&val) = phi.incoming.get(node) {
                        self.push(
                            depth + 1,
                            n.end,
                            format!(
                                "{} = {};",
                                self.var_name(phi.output),
                                self.phi_value(phi.output, val)
                            ),
                        );
                    }
                }
                self.push(depth + 1, n.end, "break;");
                self.push(depth, n.end, "}");
            }
            Region::IfSingle {
                head,
                condition,
                negate,
                body,
                join,
            } => {
                let head_node = nodes[head];
                let join_node = nodes[join];
                self.body(head_node, depth);
                for phi in self.live_phis(join_node) {
                    if let Some(&bypass) = phi.incoming.get(head) {
                        self.emit_phi_decl_or_assign(depth, head_node.end, phi, bypass);
                    }
                }
                self.guard_sese(head_node, depth, *condition, *negate);
                self.emit_region(nodes, body, depth + 1);
                self.push(depth, head_node.end, "}");
            }
            Region::IfElse {
                head,
                condition,
                yes,
                no,
                join,
            } => {
                let head_node = nodes[head];
                self.body(head_node, depth);
                if let Some(j) = join {
                    let join_node = nodes[j];
                    for phi in self.live_phis(join_node) {
                        self.emit_phi_decl_once(depth, head_node.end, phi);
                    }
                }
                self.guard_sese(head_node, depth, *condition, false);
                self.emit_region(nodes, yes, depth + 1);
                // Flatten `} else { if (pure_cond) { ... } else { ... } }` into `} else if (...) {`.
                let mut cur_no: &Region = no;
                while let Some(Region::IfElse {
                    head: h2,
                    condition: c2,
                    yes: y2,
                    no: n2,
                    join: j2,
                }) = unwrap_nested_if_else(cur_no)
                    && *j2 == *join
                    && let Some((extra_sites, _)) =
                        self.prepare_pure_cond_block(nodes[h2], *c2, false)
                {
                    let else_cond =
                        cond::Cond::atom(*h2, nodes[h2].end, *c2, false).with_origins(&extra_sites);
                    let mut origins = Vec::new();
                    else_cond.collect_origins(self, &mut origins);
                    origins.sort_unstable_by_key(|s| s.va);
                    origins.dedup();
                    self.rows.push(SourceRow {
                        depth,
                        origins,
                        text: format!("}} else if ({}) {{", else_cond.render(self, true)),
                    });
                    self.emit_region(nodes, y2, depth + 1);
                    cur_no = n2;
                }
                self.push(depth, head_node.end, "} else {");
                self.emit_region(nodes, cur_no, depth + 1);
                self.push(depth, head_node.end, "}");
            }
            Region::Loop {
                entry_pred,
                header,
                latch,
                body,
            } => {
                let pred_node = nodes[entry_pred];
                let hdr_node = nodes[header];
                let latch_node = nodes[latch];
                let hdr_phis = self.live_phis(hdr_node);
                let stage = hdr_phis.iter().any(|p| {
                    let next = p.incoming[latch];
                    hdr_phis
                        .iter()
                        .any(|other| next == Use::Def(other.output.id))
                });

                // Try canonical pre-test `while (cond)` or counted `for (init; cond; step)`.
                if let Region::Seq(items) = body.as_ref()
                    && items.len() >= 2
                    && let Region::LoopExitGuard {
                        node: guard_va,
                        exit: exit_va,
                        condition,
                        exit_on_true,
                    } = &items[0]
                    && *guard_va == *header
                    && let Some(Region::BackEdge {
                        from: bk_from,
                        header: bk_hdr,
                    }) = items.last()
                    && *bk_from == *latch
                    && *bk_hdr == *header
                {
                    let inner = &items[1..items.len() - 1];
                    let exit_phis = self.live_phis(nodes[exit_va]);
                    let inner_has_break = inner.iter().any(region_has_exit_or_break);
                    let exit_phis_ok = exit_phis.is_empty() || !inner_has_break;
                    if exit_phis_ok
                        && let Some((cond_sites, _)) =
                            self.prepare_pure_cond_block(hdr_node, *condition, true)
                    {
                        let loop_cond =
                            cond::Cond::atom(*header, hdr_node.end, *condition, *exit_on_true)
                                .with_origins(&cond_sites);

                        // Try upgrading pure pre-test `while` to canonical counted `for`.
                        let for_cand = if !stage
                            && !inner_has_break
                            && let Some(Region::Block(last_va)) = inner.last()
                            && *last_va == *latch
                            && latch_node.marker.is_none()
                            && latch_node.frame.is_empty()
                            && latch_node.padding.is_empty()
                        {
                            self.match_canonical_for(
                                nodes,
                                inner,
                                &hdr_phis,
                                *entry_pred,
                                *latch,
                                latch_node,
                                *condition,
                            )
                        } else {
                            None
                        };

                        if let Some((ind, init_val, assign_op, rhs, step_id, step_origins)) =
                            for_cand
                        {
                            let mut loop_vas = Set::new();
                            loop_vas.insert(*header);
                            for item in inner {
                                collect_region_vas(item, &mut loop_vas);
                            }
                            let used_in_tail = exit_phis
                                .iter()
                                .any(|phi| phi.incoming.get(guard_va) == Some(&Use::Def(ind.id)))
                                || nodes.iter().any(|(&va, n)| {
                                    !loop_vas.contains(&va)
                                        && node_refs_def(n, &self.plan.exprs, ind.id)
                                });
                            for phi in &hdr_phis {
                                if phi.output.id == ind.id && !used_in_tail {
                                    continue;
                                }
                                let init = phi.incoming[entry_pred];
                                self.emit_phi_decl_or_assign(depth, pred_node.end, phi, init);
                            }
                            let mut hdr_origins = vec![pred_node.end, latch_node.end];
                            loop_cond.collect_origins(self, &mut hdr_origins);
                            hdr_origins.extend(step_origins);
                            hdr_origins.sort_unstable_by_key(|s| s.va);
                            hdr_origins.dedup();
                            let ind_name = self.var_name(ind);
                            let init_part = if used_in_tail {
                                format!("{ind_name} = {}", self.phi_value(ind, init_val))
                            } else {
                                format!(
                                    "{} {ind_name} = {}",
                                    ty(ind.ty),
                                    self.phi_value(ind, init_val)
                                )
                            };
                            self.rows.push(SourceRow {
                                depth,
                                origins: hdr_origins,
                                text: format!(
                                    "for ({init_part}; {}; {ind_name} {assign_op} {rhs}) {{",
                                    loop_cond.render(self, true),
                                ),
                            });
                            for item in &inner[..inner.len() - 1] {
                                self.emit_region(nodes, item, depth + 1);
                            }
                            self.body_skipping(latch_node, depth + 1, Some(step_id));
                            for phi in &hdr_phis {
                                if phi.output.id == ind.id {
                                    continue;
                                }
                                let val = phi.incoming[latch];
                                self.push(
                                    depth + 1,
                                    latch_node.end,
                                    format!(
                                        "{} = {};",
                                        self.var_name(phi.output),
                                        self.phi_value(phi.output, val)
                                    ),
                                );
                            }
                            self.push(depth, latch_node.end, "}");
                            for phi in exit_phis {
                                if let Some(&val) = phi.incoming.get(guard_va) {
                                    self.emit_phi_decl_or_assign(depth, hdr_node.end, phi, val);
                                }
                            }
                            return;
                        }

                        // Emit clean pre-test `while (cond) { ... }`.
                        for phi in &hdr_phis {
                            let init = phi.incoming[entry_pred];
                            self.emit_phi_decl_or_assign(depth, pred_node.end, phi, init);
                        }
                        let mut hdr_origins = vec![pred_node.end];
                        loop_cond.collect_origins(self, &mut hdr_origins);
                        hdr_origins.sort_unstable_by_key(|s| s.va);
                        hdr_origins.dedup();
                        self.rows.push(SourceRow {
                            depth,
                            origins: hdr_origins,
                            text: format!("while ({}) {{", loop_cond.render(self, true)),
                        });
                        self.emit_seq(nodes, inner, depth + 1);
                        self.emit_region(nodes, items.last().unwrap(), depth + 1);
                        self.push(depth, latch_node.end, "}");
                        for phi in exit_phis {
                            if let Some(&val) = phi.incoming.get(guard_va) {
                                self.emit_phi_decl_or_assign(depth, hdr_node.end, phi, val);
                            }
                        }
                        return;
                    }
                }

                // Try canonical post-test `do { ... } while (cond);`.
                if !stage
                    && let Region::Seq(items) = body.as_ref()
                    && items.len() >= 2
                    && let Region::LoopExitGuard {
                        node: guard_va,
                        exit: exit_va,
                        condition,
                        exit_on_true,
                    } = &items[items.len() - 2]
                    && *guard_va == *latch
                    && let Region::BackEdge {
                        from: bk_from,
                        header: bk_hdr,
                    } = &items[items.len() - 1]
                    && *bk_from == *latch
                    && *bk_hdr == *header
                {
                    let inner = &items[..items.len() - 2];
                    let exit_phis = self.live_phis(nodes[exit_va]);
                    let inner_has_break = inner.iter().any(region_has_exit_or_break);
                    if exit_phis.is_empty() || !inner_has_break {
                        for phi in &hdr_phis {
                            let init = phi.incoming[entry_pred];
                            self.emit_phi_decl_or_assign(depth, pred_node.end, phi, init);
                        }
                        let mut loop_vas = Set::new();
                        loop_vas.insert(*header);
                        for item in inner {
                            collect_region_vas(item, &mut loop_vas);
                        }
                        loop_vas.insert(*latch);
                        let mut body_defs = Set::new();
                        for va in &loop_vas {
                            if let Some(n) = nodes.get(va) {
                                for a in &n.body {
                                    body_defs.insert(a.output.id);
                                }
                            }
                        }
                        let phi_ids: Set<usize> = hdr_phis.iter().map(|p| p.output.id).collect();
                        let mut body_rows = Vec::new();
                        std::mem::swap(&mut self.rows, &mut body_rows);
                        self.emit_seq(nodes, inner, depth + 1);
                        self.body(latch_node, depth + 1);
                        std::mem::swap(&mut self.rows, &mut body_rows);
                        let cond_refs_phi = self.use_refs_any_def(*condition, &phi_ids);
                        let cond_refs_local = matches!(*condition, Use::Def(cid) if !self.inline.contains_key(&cid) && body_defs.contains(&cid));
                        let cond_text = self.render_cond_atom(*condition, *exit_on_true, true);
                        let needs_hoisted_cond = cond_refs_phi || cond_refs_local;
                        let cond_var = format!("loop_cond{}", latch_node.start);
                        if needs_hoisted_cond {
                            self.push(depth, pred_node.end, format!("bool {cond_var};"));
                        }
                        self.push(depth, pred_node.end, "do {");
                        self.rows.extend(body_rows);
                        if needs_hoisted_cond {
                            self.rows.push(SourceRow {
                                depth: depth + 1,
                                origins: self.sites(latch_node.end, *condition),
                                text: format!("{cond_var} = {cond_text};"),
                            });
                            self.emit_region(nodes, &items[items.len() - 1], depth + 1);
                            self.push(depth, latch_node.end, format!("}} while ({cond_var});"));
                        } else {
                            self.emit_region(nodes, &items[items.len() - 1], depth + 1);
                            let mut origins = self.sites(latch_node.end, *condition);
                            origins.sort_unstable_by_key(|s| s.va);
                            origins.dedup();
                            self.rows.push(SourceRow {
                                depth,
                                origins,
                                text: format!("}} while ({cond_text});"),
                            });
                        }
                        for phi in exit_phis {
                            if let Some(&val) = phi.incoming.get(guard_va) {
                                self.emit_phi_decl_or_assign(depth, latch_node.end, phi, val);
                            }
                        }
                        return;
                    }
                }

                // Fallback: explicit `for (;;) { ... }`.
                for phi in hdr_phis {
                    let init = phi.incoming[entry_pred];
                    self.emit_phi_decl_or_assign(depth, pred_node.end, phi, init);
                }
                self.push(depth, pred_node.end, "for (;;) {");
                self.emit_region(nodes, body, depth + 1);
                self.push(depth, latch_node.end, "}");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn match_canonical_for(
        &self,
        nodes: &Map<u64, &Node>,
        inner: &[Region],
        hdr_phis: &[&Phi],
        entry_pred: u64,
        latch_va: u64,
        latch_node: &Node,
        cond_use: Use,
    ) -> Option<(Binding, Use, String, String, usize, Vec<Span>)> {
        let Use::Def(cid) = cond_use else {
            return None;
        };
        let cond_op = *self.plan.exprs.get(&cid)?;
        if !is_ordering_pred(cond_op) {
            return None;
        }
        let mut loop_vas = Set::new();
        for item in inner {
            collect_region_vas(item, &mut loop_vas);
        }
        let mut loop_defs = Set::new();
        for va in &loop_vas {
            if let Some(n) = nodes.get(va) {
                for a in &n.body {
                    loop_defs.insert(a.output.id);
                }
            }
        }
        let hdr_phi_ids: Set<usize> = hdr_phis.iter().map(|p| p.output.id).collect();
        for phi in hdr_phis {
            let b = phi.output;
            let init_val = *phi.incoming.get(&entry_pred)?;
            let is_const_init = match init_val {
                Use::Def(id) => matches!(
                    self.plan.exprs.get(&id),
                    Some(Op::Constant32(_) | Op::Constant64(_))
                ),
                Use::Input(_) => false,
            };
            if !is_const_init {
                continue;
            }
            let mut refs_b = false;
            cond_op.map(|u| {
                if u == Use::Def(b.id) {
                    refs_b = true;
                }
            });
            if !refs_b {
                continue;
            }
            let &Use::Def(step_id) = phi.incoming.get(&latch_va)? else {
                continue;
            };
            if !latch_node.body.iter().any(|a| a.output.id == step_id) {
                continue;
            }
            let step_op = *self.plan.exprs.get(&step_id)?;
            if !optimize::is_pure_op(step_op) {
                continue;
            }
            if self.uses.get(&step_id).is_some_and(|u| u.len() > 1) {
                continue;
            }
            if !step_rhs_is_loop_invariant(step_op, b.id, &loop_defs, &hdr_phi_ids) {
                continue;
            }
            if let Some((assign_op, rhs)) =
                fmt_step_rhs(step_op, b.id, |u| self.word(u), |u| self.raw(u))
            {
                let step_origins = self.plan.evidence[&step_id].clone();
                return Some((b, init_val, assign_op, rhs, step_id, step_origins));
            }
        }
        None
    }

    pub(super) fn phi_value(&self, binding: Binding, value: Use) -> String {
        match binding.ty {
            Type::Word32 => self.word(value),
            _ => self.raw(value),
        }
    }
}

fn unwrap_nested_if_single(reg: &Region) -> Option<(&Region, Option<u64>)> {
    match reg {
        Region::IfSingle { .. } => Some((reg, None)),
        Region::Seq(items) if items.len() == 1 && matches!(items[0], Region::IfSingle { .. }) => {
            Some((&items[0], None))
        }
        Region::Seq(items)
            if items.len() == 2
                && matches!(items[0], Region::IfSingle { .. })
                && matches!(items[1], Region::MergeEdge { .. }) =>
        {
            let Region::MergeEdge { from, .. } = items[1] else {
                unreachable!()
            };
            Some((&items[0], Some(from)))
        }
        _ => None,
    }
}

fn unwrap_nested_if_else(reg: &Region) -> Option<&Region> {
    match reg {
        Region::IfElse { .. } => Some(reg),
        Region::Seq(items) if items.len() == 1 && matches!(items[0], Region::IfElse { .. }) => {
            Some(&items[0])
        }
        Region::Seq(items)
            if items.len() == 2
                && matches!(items[0], Region::IfElse { .. })
                && matches!(items[1], Region::MergeEdge { .. }) =>
        {
            Some(&items[0])
        }
        _ => None,
    }
}

fn collect_region_vas(reg: &Region, out: &mut Set<u64>) {
    match reg {
        Region::Seq(items) => {
            for item in items {
                collect_region_vas(item, out);
            }
        }
        Region::Block(va) | Region::Return(va) | Region::NoReturn(va) | Region::Trap(va) => {
            out.insert(*va);
        }
        Region::LoopExitGuard { node, .. } => {
            out.insert(*node);
        }
        Region::Switch {
            bound_head,
            node,
            arms,
            ..
        } => {
            if let Some(bh) = bound_head {
                out.insert(*bh);
            }
            out.insert(*node);
            for &(_, _, target) in arms {
                out.insert(target);
            }
        }
        Region::IfSingle { head, body, .. } => {
            out.insert(*head);
            collect_region_vas(body, out);
        }
        Region::IfElse { head, yes, no, .. } => {
            out.insert(*head);
            collect_region_vas(yes, out);
            collect_region_vas(no, out);
        }
        Region::Loop { header, body, .. } => {
            out.insert(*header);
            collect_region_vas(body, out);
        }
        Region::MergeEdge { .. } | Region::BackEdge { .. } | Region::Break { .. } => {}
    }
}

fn node_refs_def(n: &Node, exprs: &Map<usize, Op<Use>>, target: usize) -> bool {
    if n.phis
        .iter()
        .any(|p| p.incoming.values().any(|&v| v == Use::Def(target)))
    {
        return true;
    }
    for a in &n.body {
        let mut hit = false;
        if let Some(op) = exprs.get(&a.output.id) {
            op.map(|u| {
                if u == Use::Def(target) {
                    hit = true;
                }
            });
        }
        if hit {
            return true;
        }
    }
    matches!(
        n.exit,
        Exit::If { condition: u, .. } | Exit::Switch { selector: u, .. } | Exit::Return(Some(u))
            if u == Use::Def(target)
    )
}

fn single_return_va(reg: &Region) -> Option<u64> {
    match reg {
        Region::Return(va) => Some(*va),
        Region::Seq(items) if items.len() == 1 => {
            if let Region::Return(va) = items[0] {
                Some(va)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn region_has_exit_or_break(reg: &Region) -> bool {
    match reg {
        Region::Break { .. } | Region::LoopExitGuard { .. } => true,
        Region::Seq(items) => items.iter().any(region_has_exit_or_break),
        Region::IfSingle { body, .. } => region_has_exit_or_break(body),
        Region::IfElse { yes, no, .. } => {
            region_has_exit_or_break(yes) || region_has_exit_or_break(no)
        }
        // Breaks inside an inner loop exit the inner loop, not the outer loop.
        Region::Loop { .. } => false,
        _ => false,
    }
}
