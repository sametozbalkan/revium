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
        /// True when arms terminate with `Next(join)` rather than returning.
        breaks_to_join: bool,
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
        if !labels_by_target.contains_key(default) {
            target_order.push(*default);
        }

        // Only structure when every arm is a simple single block ending either
        // in Return/NoReturn/Trap OR all arms share one phi-free join block.
        let mut join: Option<u64> = None;
        let mut has_next = false;
        let mut has_term = false;
        for &target in &target_order {
            let arm = self.nodes.get(&target).copied()?;
            if !arm.phis.is_empty() || self.visited.contains(&target) {
                return None;
            }
            match arm.exit {
                Exit::Return(_) | Exit::NoReturn | Exit::Trap => {
                    has_term = true;
                }
                Exit::Next(to) => {
                    has_next = true;
                    match join {
                        None => join = Some(to),
                        Some(j) if j == to => {}
                        Some(_) => return None,
                    }
                }
                _ => return None,
            }
        }
        if has_next && has_term {
            // Mixed returning and continuing arms are valid when all continuing
            // arms jump to a single phi-free join block.
        }
        if let Some(j) = join {
            let jn = self.nodes.get(&j)?;
            if !jn.phis.is_empty() || target_order.contains(&j) {
                return None;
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
                breaks_to_join: join.is_some(),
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
            if !dn.phis.is_empty() || !dn.body.is_empty() || self.visited.contains(&dispatch_va) {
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
            match cond_assign.expr {
                Op::UnsignedLeImmediate(sel, k) => sel == *selector && u64::from(k) + 1 == n,
                Op::UnsignedLeImm64(sel, k) => sel == *selector && k.saturating_add(1) == n,
                Op::UnsignedLtImmediate(sel, k) => sel == *selector && u64::from(k) == n,
                Op::UnsignedLtImm64(sel, k) => sel == *selector && k == n,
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
                    if active_loop.is_none()
                        && let Some(dispatch_va) =
                            self.match_bounded_switch(cur, condition, yes, no)
                    {
                        let (sw, join) =
                            self.plan_switch(Some(cur), Some(condition), dispatch_va)?;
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

                    let merge = self.find_merge(yes, no, stop, active_loop);
                    // Only accept merges that match binary phis (2 predecessors).
                    if let Some(j) = merge
                        && let Some(jn) = self.nodes.get(&j)
                        && jn.phis.iter().any(|phi| phi.incoming.len() != 2)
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
                        let yes_reg =
                            self.plan_seq(yes, Some(cur), merge, active_loop, depth + 1)?;
                        let no_reg = self.plan_seq(no, Some(cur), merge, active_loop, depth + 1)?;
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

    fn emit_region(&mut self, nodes: &Map<u64, &Node>, reg: &Region, depth: usize) {
        match reg {
            Region::Seq(items) => {
                for item in items {
                    self.emit_region(nodes, item, depth);
                }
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
                breaks_to_join,
            } => {
                if let Some(bh) = bound_head {
                    self.body(nodes[bh], depth);
                }
                let dispatch = nodes[node];
                self.body(dispatch, depth);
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
                        Exit::Next(_) if *breaks_to_join => {
                            self.push(depth + 2, arm.end, "break;");
                        }
                        _ => {}
                    }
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
                        self.push(
                            depth,
                            head_node.end,
                            format!(
                                "{} {} = {};",
                                ty(phi.output.ty),
                                self.var_name(phi.output),
                                self.phi_value(phi.output, bypass)
                            ),
                        );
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
                        self.push(
                            depth,
                            head_node.end,
                            format!("{} {};", ty(phi.output.ty), self.var_name(phi.output)),
                        );
                    }
                }
                self.guard_sese(head_node, depth, *condition, false);
                self.emit_region(nodes, yes, depth + 1);
                self.push(depth, head_node.end, "} else {");
                self.emit_region(nodes, no, depth + 1);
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
                for phi in self.live_phis(hdr_node) {
                    let init = phi.incoming[entry_pred];
                    self.push(
                        depth,
                        pred_node.end,
                        format!(
                            "{} {} = {};",
                            ty(phi.output.ty),
                            self.var_name(phi.output),
                            self.phi_value(phi.output, init)
                        ),
                    );
                }
                self.push(depth, pred_node.end, "for (;;) {");
                self.emit_region(nodes, body, depth + 1);
                self.push(depth, latch_node.end, "}");
            }
        }
    }

    pub(super) fn phi_value(&self, binding: Binding, value: Use) -> String {
        match binding.ty {
            Type::Word32 => self.word(value),
            _ => self.raw(value),
        }
    }
}
