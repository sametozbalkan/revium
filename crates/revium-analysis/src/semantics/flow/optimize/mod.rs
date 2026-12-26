//! Read-only expression simplification over verified SSA.
//!
//! `Program` stays immutable; this module produces an optimization `Plan`
//! consumed only by display/projection layers while retaining every source
//! instruction `Span` and preserving evaluation order, high bits, and side
//! effects.
mod fold;
mod simplify;
#[cfg(test)]
mod verify;

use super::*;
pub(crate) use simplify::is_pure as is_pure_op;
use simplify::{is_pure, known_bits_of, rewrite_combine};

/// Pass-level optimization counters tracked separately from semantic grading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizeMetrics {
    pub folded_constants: usize,
    pub propagated_copies: usize,
    pub eliminated_zero_ext: usize,
    pub combined_bitmasks: usize,
    pub combined_shifts: usize,
    pub combined_immediates: usize,
    pub eliminated_double_unary: usize,
    pub dead_pure_temps: usize,
    pub preserved_side_effects: usize,
}

impl OptimizeMetrics {
    pub fn total_rewrites(self) -> usize {
        self.folded_constants
            + self.propagated_copies
            + self.eliminated_zero_ext
            + self.combined_bitmasks
            + self.combined_shifts
            + self.combined_immediates
            + self.eliminated_double_unary
    }
}

pub(crate) struct Plan {
    pub absorbed: Set<usize>,
    pub dead_absorbed: Set<usize>,
    pub exprs: Map<usize, Op<Use>>,
    pub evidence: Map<usize, Vec<Span>>,
    pub metrics: OptimizeMetrics,
    /// Maps a dominating copy definition ID to its canonical source operand
    /// (only when pure and within the verified SSA dominance tree, never across
    /// a phi merge).
    copy_of: Map<usize, Use>,
}

impl Plan {
    pub fn build(p: &Program) -> Self {
        let mut plan = Self {
            absorbed: Set::new(),
            dead_absorbed: Set::new(),
            exprs: Map::new(),
            evidence: Map::new(),
            metrics: OptimizeMetrics::default(),
            copy_of: Map::new(),
        };
        let mut known_bits = Map::<usize, crate::semantics::known_bits::KnownBits>::new();
        let mut types = Map::<usize, Type>::new();
        let wide_inputs = p.wide_inputs();
        for n in &p.nodes {
            for phi in &n.phis {
                types.insert(phi.output.id, phi.output.ty);
            }
            for a in &n.body {
                types.insert(a.output.id, a.output.ty);
            }
        }

        // Preserve any definition referenced directly by a phi merge so merge
        // arm variable identities remain explicit and never leak across edges.
        let mut phi_inputs = Set::new();
        for n in &p.nodes {
            for phi in &n.phis {
                for v in phi.incoming.values() {
                    if let Use::Def(id) = v {
                        phi_inputs.insert(*id);
                    }
                }
            }
        }

        for a in p.nodes.iter().flat_map(|n| &n.body) {
            let id = a.output.id;
            let mut origins = vec![a.source];

            if !is_pure(a.expr) {
                plan.metrics.preserved_side_effects += 1;
            }

            // 1. Copy propagation on pure operands (never through a phi or
            //    paired instruction that requires exact producer identity, and
            //    never dropping a `Copy32(Input)` truncation before a wide op).
            let is_wide_consumer = a.expr.wide_effect() || a.expr.wide_predicate();
            let propagated = if can_rewrite_operands(a.expr) {
                a.expr.map(|v| {
                    if let Use::Def(src_id) = v
                        && let Some(&canon) = plan.copy_of.get(&src_id)
                        && let Some(src_ty) = types.get(&src_id).copied()
                        && !(is_wide_consumer
                            && src_ty == Type::Word32
                            && matches!(canon, Use::Input(_)))
                        && input_or_def_compatible(canon, src_ty, &types, &wide_inputs)
                    {
                        origins.extend_from_slice(&plan.evidence[&src_id]);
                        plan.absorbed.insert(src_id);
                        plan.metrics.propagated_copies += 1;
                        return canon;
                    }
                    v
                })
            } else {
                a.expr
            };

            // 2. Constant folding (32-bit and 64-bit) on pure expressions.
            let folded = try_fold(propagated, &plan.exprs, &plan.evidence, &mut origins);
            let mut expr = if let Some((folded_op, consumed)) = folded {
                for src_id in consumed {
                    plan.absorbed.insert(src_id);
                }
                plan.metrics.folded_constants += 1;
                folded_op
            } else {
                // 3. Algebraic identities + high-bit-guarded / bitmask / shift
                //    / double-unary / immediate combining.
                let id_expr = fold::identity(propagated);
                let combined = rewrite_combine(
                    id_expr,
                    &plan.exprs,
                    &plan.evidence,
                    &known_bits,
                    &mut origins,
                    &mut plan.absorbed,
                    &mut plan.metrics,
                );
                // Re-try constant folding if a combine exposed a constant
                // (e.g. `and(and(x, 0xf0), 0x0f)` -> `and(x, 0)` -> `0`).
                fold::identity(combined)
            };

            // If simplification produced a copy of an already-canonical copy,
            // chase it once to keep copy chains flat.
            if let Op::Copy32(Use::Def(src_id))
            | Op::Move64(Use::Def(src_id))
            | Op::CopyWide(Use::Def(src_id)) = expr
                && let Some(&canon) = plan.copy_of.get(&src_id)
                && types.get(&src_id).copied() == Some(a.output.ty)
                && input_or_def_compatible(canon, a.output.ty, &types, &wide_inputs)
            {
                origins.extend_from_slice(&plan.evidence[&src_id]);
                plan.absorbed.insert(src_id);
                expr = match expr {
                    Op::Copy32(_) => Op::Copy32(canon),
                    Op::Move64(_) => Op::Move64(canon),
                    Op::CopyWide(_) => Op::CopyWide(canon),
                    _ => unreachable!(),
                };
            }

            origins.sort_unstable_by_key(|s| s.va);
            origins.dedup();

            // Record dominating pure copies eligible for downstream propagation.
            if !phi_inputs.contains(&id) {
                match expr {
                    Op::Copy32(src)
                        if a.output.ty == Type::Word32
                            && input_or_def_compatible(src, Type::Word32, &types, &wide_inputs) =>
                    {
                        plan.copy_of.insert(id, src);
                    }
                    Op::Move64(src) | Op::CopyWide(src)
                        if a.output.ty == Type::Wide64
                            && input_or_def_compatible(src, Type::Wide64, &types, &wide_inputs) =>
                    {
                        plan.copy_of.insert(id, src);
                    }
                    _ => {}
                }
            }

            if let Some(kb) = known_bits_of(expr, &known_bits) {
                known_bits.insert(id, kb);
            }
            plan.exprs.insert(id, expr);
            plan.evidence.insert(id, origins);
        }

        // Backward liveness from exits, phis, non-pure effects, and unabsorbed
        // definitions: any absorbed pure definition not reachable from a root
        // is truly dead (its spans are already merged into its consumer).
        let mut live = Set::new();
        let mut work = Vec::new();
        for n in &p.nodes {
            for phi in &n.phis {
                for v in phi.incoming.values() {
                    if let Use::Def(id) = v
                        && live.insert(*id)
                    {
                        work.push(*id);
                    }
                }
            }
            for a in &n.body {
                let id = a.output.id;
                if (!plan.absorbed.contains(&id) || !is_pure(a.expr)) && live.insert(id) {
                    work.push(id);
                }
            }
            if let Exit::If {
                condition: Use::Def(id),
                ..
            }
            | Exit::Switch {
                selector: Use::Def(id),
                ..
            }
            | Exit::Return(Some(Use::Def(id))) = n.exit
                && live.insert(id)
            {
                work.push(id);
            }
        }
        while let Some(id) = work.pop() {
            if let Some(op) = plan.exprs.get(&id) {
                op.map(|v| {
                    if let Use::Def(dep) = v
                        && live.insert(dep)
                    {
                        work.push(dep);
                    }
                });
            }
        }
        plan.dead_absorbed = plan
            .absorbed
            .iter()
            .copied()
            .filter(|id| !live.contains(id))
            .collect();
        plan.metrics.dead_pure_temps = plan.dead_absorbed.len();

        plan
    }
}

fn input_or_def_compatible(
    v: Use,
    expected: Type,
    types: &Map<usize, Type>,
    wide_inputs: &Set<u8>,
) -> bool {
    match v {
        Use::Input(s) => match expected {
            Type::Word32 => !wide_inputs.contains(&s.0),
            Type::Wide64 => wide_inputs.contains(&s.0),
            _ => false,
        },
        Use::Def(id) => types.get(&id).copied() == Some(expected),
    }
}

/// Paired operations depend on exact producer definitions (adjacent subtraction,
/// division, multiplication, comparison, or selection) and must not have their
/// operands rewritten away.
fn can_rewrite_operands(op: Op<Use>) -> bool {
    !matches!(
        op,
        Op::Borrow32(..)
            | Op::ScaledRemainder32(..)
            | Op::SelectBelow32(..)
            | Op::Reload { .. }
            | Op::IsZero(..)
            | Op::MulOverflow64(..)
            | Op::StackBinOp64 { .. }
            | Op::StackRmw32 { .. }
            | Op::StackRmwImm32 { .. }
            | Op::StackBinOp32 { .. }
            | Op::StackAddr { .. }
            | Op::StoreImm64 { .. }
            | Op::StackLoadBarrier { .. }
            | Op::SubStackCanary(..)
            | Op::XorStackCanary(..)
            | Op::SetByte { .. }
            | Op::SetByteCmp64 { .. }
            | Op::SelectCmp64 { .. }
            | Op::SelectPredCmp32 { .. }
            | Op::SelectCmp32 { .. }
            | Op::BorrowMask64(..)
    )
}

fn try_fold(
    op: Op<Use>,
    exprs: &Map<usize, Op<Use>>,
    evidence: &Map<usize, Vec<Span>>,
    origins: &mut Vec<Span>,
) -> Option<(Op<Use>, Vec<usize>)> {
    if !is_pure(op) {
        return None;
    }
    // Try 32-bit constant folding first.
    let mut complete32 = true;
    let mut used32 = Vec::new();
    let const32 = op.map(|v| {
        if let Use::Def(id) = v
            && let Some(Op::Constant32(n)) = exprs.get(&id)
        {
            used32.push(id);
            return *n;
        }
        complete32 = false;
        0
    });
    if complete32
        && !matches!(op, Op::Constant32(_))
        && let Some(n) = fold::fold32(const32)
    {
        for &id in &used32 {
            origins.extend_from_slice(&evidence[&id]);
        }
        return Some((Op::Constant32(n), used32));
    }

    // Try 64-bit constant folding.
    let mut complete64 = true;
    let mut used64 = Vec::new();
    let const64 = op.map(|v| {
        if let Use::Def(id) = v
            && let Some(Op::Constant64(n)) = exprs.get(&id)
        {
            used64.push(id);
            return *n;
        }
        complete64 = false;
        0
    });
    if complete64
        && !matches!(op, Op::Constant64(_))
        && let Some(n) = fold::fold64(const64)
    {
        for &id in &used64 {
            origins.extend_from_slice(&evidence[&id]);
        }
        return Some((Op::Constant64(n), used64));
    }

    None
}
