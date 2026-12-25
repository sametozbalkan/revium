//! Structured short-circuit condition trees (`&&` / `||`) with strict
//! left-to-right evaluation order, IEEE-754 NaN safety, and complete `Span`
//! origin retention.
use super::*;

pub(super) const MAX_COND_TERMS: usize = 6;
pub(super) const MAX_COND_LEN: usize = 256;

#[derive(Debug, Clone)]
pub(super) enum Cond {
    Atom {
        node_va: u64,
        node_end: Span,
        value: Use,
        negate: bool,
        origins: Vec<Span>,
    },
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
}

impl Cond {
    pub(super) fn atom(node_va: u64, node_end: Span, value: Use, negate: bool) -> Self {
        Self::Atom {
            node_va,
            node_end,
            value,
            negate,
            origins: vec![node_end],
        }
    }

    pub(super) fn with_origins(mut self, extra: &[Span]) -> Self {
        if let Self::Atom { origins, .. } = &mut self {
            for &s in extra {
                if !origins.contains(&s) {
                    origins.push(s);
                }
            }
        }
        self
    }

    pub(super) fn and(lhs: Self, rhs: Self) -> Self {
        Self::And(Box::new(lhs), Box::new(rhs))
    }

    pub(super) fn or(lhs: Self, rhs: Self) -> Self {
        Self::Or(Box::new(lhs), Box::new(rhs))
    }

    /// Exact boolean De Morgan negation. Strictly preserves left-to-right
    /// evaluation order and leaves leaf negation to `expr::render_negated`
    /// (preserving IEEE-754 NaN/unordered semantics on `FloatCmp*`).
    pub(super) fn negated(self) -> Self {
        match self {
            Self::Atom {
                node_va,
                node_end,
                value,
                negate,
                origins,
            } => Self::Atom {
                node_va,
                node_end,
                value,
                negate: !negate,
                origins,
            },
            Self::And(a, b) => Self::Or(Box::new(a.negated()), Box::new(b.negated())),
            Self::Or(a, b) => Self::And(Box::new(a.negated()), Box::new(b.negated())),
        }
    }

    pub(super) fn term_count(&self) -> usize {
        match self {
            Self::Atom { .. } => 1,
            Self::And(a, b) | Self::Or(a, b) => a.term_count() + b.term_count(),
        }
    }

    pub(super) fn is_all_negated(&self) -> bool {
        match self {
            Self::Atom { negate, .. } => *negate,
            Self::And(a, b) | Self::Or(a, b) => a.is_all_negated() && b.is_all_negated(),
        }
    }

    /// True iff every leaf is a non-FP equality, zero, or bit-test predicate
    /// (making `if (a || b) return j; return r;` strictly clearer than
    /// `if (!a && !b) return r; return j;` without collapsing FP NaN guards).
    pub(super) fn all_equality_like(&self, view: &View) -> bool {
        match self {
            Self::Atom { value, .. } => {
                let Use::Def(id) = value else {
                    return false;
                };
                matches!(
                    view.plan.exprs.get(id),
                    Some(
                        Op::Equal32(..)
                            | Op::EqualImmediate(..)
                            | Op::Equal64(..)
                            | Op::EqualImm64(..)
                            | Op::CompareNarrow(..)
                            | Op::CompareNarrowImm(..)
                            | Op::IsZero(..)
                            | Op::NotZero32(..)
                            | Op::NotZero64(..)
                            | Op::Test32(..)
                            | Op::Test64(..)
                            | Op::TestImm32(..)
                            | Op::TestImm64(..)
                            | Op::MaskedZero(..)
                            | Op::TestNarrow(..)
                            | Op::TestNarrowImm(..)
                            | Op::BitTestImm32(..)
                            | Op::BitTestImm64(..)
                            | Op::BitTestReg32(..)
                            | Op::BitTestReg64(..)
                    )
                )
            }
            Self::And(a, b) | Self::Or(a, b) => {
                a.all_equality_like(view) && b.all_equality_like(view)
            }
        }
    }

    pub(super) fn collect_origins(&self, view: &View, out: &mut Vec<Span>) {
        match self {
            Self::Atom {
                node_end,
                value,
                origins,
                ..
            } => {
                for &s in origins {
                    out.push(s);
                }
                for s in view.sites(*node_end, *value) {
                    out.push(s);
                }
            }
            Self::And(a, b) | Self::Or(a, b) => {
                a.collect_origins(view, out);
                b.collect_origins(view, out);
            }
        }
    }

    pub(super) fn render(&self, view: &View, allow_equality: bool) -> String {
        self.render_inner(view, allow_equality, 0)
    }

    fn render_inner(&self, view: &View, allow_equality: bool, parent_prec: u8) -> String {
        match self {
            Self::Atom { value, negate, .. } => {
                view.render_cond_atom(*value, *negate, allow_equality)
            }
            Self::And(a, b) => {
                let lhs = a.render_inner(view, allow_equality, 2);
                let rhs = b.render_inner(view, allow_equality, 2);
                let s = format!("{lhs} && {rhs}");
                if parent_prec > 2 { format!("({s})") } else { s }
            }
            Self::Or(a, b) => {
                let lhs = a.render_inner(view, allow_equality, 1);
                let rhs = b.render_inner(view, allow_equality, 1);
                let s = format!("{lhs} || {rhs}");
                if parent_prec > 1 { format!("({s})") } else { s }
            }
        }
    }
}

/// Check whether `node` is a strictly pure condition-only block that can be
/// safely folded into a short-circuit `&&` / `||` expression without reordering
/// side effects, losing statements, or dropping live definitions.
pub(super) fn is_pure_cond_block(
    node: &Node,
    condition: Use,
    view: &View,
    allow_phis: bool,
) -> bool {
    if (!allow_phis && !node.phis.is_empty())
        || node.marker.is_some()
        || !node.frame.is_empty()
        || !node.padding.is_empty()
    {
        return false;
    }
    let cond_def = match condition {
        Use::Def(id) => Some(id),
        Use::Input(_) => None,
    };
    let mut local_defs = Set::new();
    for a in &node.body {
        local_defs.insert(a.output.id);
    }
    for a in &node.body {
        let id = a.output.id;
        if view.plan.dead_absorbed.contains(&id)
            || (view.plan.absorbed.contains(&id) && !view.uses.contains_key(&id))
        {
            continue;
        }
        let op = view.plan.exprs[&id];
        if !optimize::is_pure_op(op) {
            return false;
        }
        // Reject operations that require adjacent statement context or cannot
        // be safely rendered inline in a boolean condition.
        if matches!(
            op,
            Op::Borrow32(..)
                | Op::ScaledRemainder32(..)
                | Op::SelectBelow32(..)
                | Op::Select32(..)
                | Op::Select64(..)
                | Op::SelectCmp32 { .. }
                | Op::SelectCmp64 { .. }
                | Op::SelectPred32 { .. }
                | Op::SelectPredCmp32 { .. }
                | Op::SelectNonZero64(..)
                | Op::Address64(_)
        ) {
            return false;
        }
        // Every non-dead definition in `node` must be consumed strictly inside
        // `node` (by another assignment in `node`, or by `node`'s own exit).
        if let Some(uses) = view.uses.get(&id) {
            if uses.iter().any(|u| *u != Some(node.start)) {
                return false;
            }
            if uses.len() > 1 && Some(id) != cond_def {
                return false;
            }
        }
        if Some(id) != cond_def && !view.uses.contains_key(&id) {
            return false;
        }
    }
    // If `condition` is a `Use::Def`, it must be defined in this block (not a
    // pre-existing temp or phi whose evaluation might depend on prior blocks).
    if let Some(cid) = cond_def
        && !local_defs.contains(&cid)
    {
        return false;
    }
    true
}
