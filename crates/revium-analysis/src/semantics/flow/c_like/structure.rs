//! Composable two-phase SESE (single-entry, single-exit) control-flow
//! structuring for reducible multi-branch and branch-inside-loop regions.
//!
//! Phase 1 validates the entire CFG into a typed `Region` tree and proves that
//! every block in `Program::nodes` is covered exactly once. Any irreducible,
//! multi-latch, multi-exit, or ambiguous merge returns `None` so `View::control`
//! falls back cleanly to explicit `block_...` / `phi(...)` / `goto`.
use super::*;
mod emit;
mod planner;

use planner::Planner;

#[derive(Debug)]
pub(super) enum Region {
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
