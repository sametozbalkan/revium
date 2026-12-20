//! Simplify word operations on the verified SSA graph. Definitions keep their
//! original identity. Constants flow through dominating definitions, never via
//! a phi or an assumed memory value. Only the display consumes this plan.
use super::*;

pub(super) struct Plan {
    pub absorbed: Set<usize>,
    pub exprs: Map<usize, Op<Use>>,
    pub evidence: Map<usize, Vec<Span>>,
}

impl Plan {
    pub fn build(p: &Program) -> Self {
        let mut plan = Self {
            absorbed: Set::new(),
            exprs: Map::new(),
            evidence: Map::new(),
        };
        for a in p.nodes.iter().flat_map(|n| &n.body) {
            let mut origins = vec![a.source];
            let mut complete = true;
            let constants = a.expr.map(|v| {
                if let Use::Def(id) = v
                    && let Some(Op::Constant32(n)) = plan.exprs.get(&id)
                {
                    origins.extend_from_slice(&plan.evidence[&id]);
                    return *n;
                }
                complete = false;
                0
            });
            let result = if complete { fold(constants) } else { None };
            let expr = if let Some(n) = result {
                a.expr.map(|v| {
                    if let Use::Def(id) = v {
                        plan.absorbed.insert(id);
                    }
                });
                origins.sort_unstable_by_key(|s| s.va);
                origins.dedup();
                Op::Constant32(n)
            } else {
                origins.truncate(1);
                identity(a.expr)
            };
            let id = a.output.id;
            plan.exprs.insert(id, expr);
            plan.evidence.insert(id, origins);
        }
        plan
    }
}

// The operands are already evaluated SSA values. Dropping an operand here
// cannot discard a load or store. Those assignments remain in their block.
fn identity(op: Op<Use>) -> Op<Use> {
    use Op::*;
    match op {
        Xor32(x, y) | Sub32(x, y) if x == y => Constant32(0),
        Or32(x, y) | And32(x, y) if x == y => Copy32(x),
        AddImmediate(x, 0)
        | SubImmediate(x, 0)
        | Multiply(x, 1)
        | ShiftLeft(x, 0)
        | ShiftRight(x, 0)
        | XorImmediate(x, 0)
        | OrImmediate(x, 0)
        | AndImmediate(x, u32::MAX) => Copy32(x),
        Multiply(_, 0) | AndImmediate(_, 0) => Constant32(0),
        OrImmediate(_, u32::MAX) => Constant32(u32::MAX),
        _ => op,
    }
}

fn fold(op: Op<u32>) -> Option<u32> {
    use Op::*;
    Some(match op {
        Copy32(n) | Constant32(n) => n,
        Add32(x, y) | AddImmediate(x, y) => x.wrapping_add(y),
        Sub32(x, y) | SubImmediate(x, y) => x.wrapping_sub(y),
        Multiply32(x, y) | Multiply(x, y) => x.wrapping_mul(y),
        Or32(x, y) | OrImmediate(x, y) => x | y,
        RotateImmediate(x, n) => x.rotate_left(n.into()),
        SignExtend(x, w) => ((x << (32 - w.bits())) as i32 >> (32 - w.bits())) as u32,
        InsertLow(x, y, w) => (x & !w.mask()) | (y & w.mask()),
        ZeroExtend(x, w) => x & w.mask(),
        RotateLeft32(x, n) => x.rotate_left(n),
        RotateRight32(x, n) => x.rotate_right(n),
        And32(x, y) | AndImmediate(x, y) => x & y,
        Xor32(x, y) | XorImmediate(x, y) => x ^ y,
        ShiftLeft(x, n) => x.checked_shl(n.into())?,
        ShiftRight(x, n) => x.checked_shr(n.into())?,
        Neg32(x) => x.wrapping_neg(),
        Not32(x) => !x,
        ScaledAdd(a, b, k, d) => a.wrapping_add(b.wrapping_mul(k)).wrapping_add(d),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn word_folding_matches_wide_arithmetic_and_refuses_effects() {
        use Op::*;
        let mask = u32::MAX as u64;
        for a in [0u32, 1, 31, 32, 255, 1 << 31, u32::MAX] {
            for b in [0u32, 1, 2, 31, 0x80000001, u32::MAX] {
                let x = u64::from(a);
                let y = u64::from(b);
                for (op, expected) in [
                    (Add32(a, b), x + y),
                    (Sub32(a, b), x + (1 << 32) - y),
                    (Multiply32(a, b), x * y),
                    (Neg32(a), (1 << 32) - x),
                    (Not32(a), mask - x),
                    (Or32(a, b), x | y),
                    (And32(a, b), x & y),
                    (Xor32(a, b), x ^ y),
                    (ScaledAdd(a, b, 8, 17), x + y * 8 + 17),
                    (ShiftLeft(a, 31), x << 31),
                    (ShiftRight(a, 31), x >> 31),
                ] {
                    assert_eq!(fold(op), Some((expected & mask) as u32));
                }
            }
        }
        assert_eq!(fold(ShiftLeft(1, 32)), None);
        assert_eq!(
            fold(Store32 {
                source: 1,
                offset: -4
            }),
            None
        );
        assert_eq!(fold(Field32 { base: 1, offset: 0 }), None);
        assert_eq!(fold(Test32(0, 0)), None);
    }
}
