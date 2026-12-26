//! Width-preserving bitmask, shift, immediate, and unary simplifications with
//! strict provenance retention and high-bit / side-effect guards.
//!
//! Design references (from `docs/32-open-source-reuse.md` & `evaluation/r418/README.md`):
//! - Ghidra `ruleaction.cc` (`f1a091f8`, lines 209–220): zero-extension elimination
//!   is guarded by proving every high bit above the narrow width is already zero.
//! - LLVM `InstCombineSelect.cpp` (`a71ad242`, lines 476–485): trapping division
//!   and memory effects are never hoisted, duplicated, or dropped.
use super::{OptimizeMetrics, *};

/// Pure operations whose evaluation cannot trap, read memory, or mutate state.
/// Non-pure operations are preserved in place and never dropped or hoisted.
pub(crate) fn is_pure(op: Op<Use>) -> bool {
    !matches!(
        op,
        Op::Field32 { .. }
            | Op::Field64 { .. }
            | Op::NarrowField { .. }
            | Op::SignedField { .. }
            | Op::WriteField32 { .. }
            | Op::WriteField64 { .. }
            | Op::Store32 { .. }
            | Op::Reload { .. }
            | Op::TableByte { .. }
            | Op::TableWord { .. }
            | Op::ReadLe32 { .. }
            | Op::FieldEqualImm32 { .. }
            | Op::FieldEqualImm64 { .. }
            | Op::FieldEqualImmNarrow { .. }
            | Op::FieldUnsignedLtImm32 { .. }
            | Op::FieldEqualReg { .. }
            | Op::FieldBinOpReg { .. }
            | Op::SignedField32To64 { .. }
            | Op::FieldLoadSignedOff { .. }
            | Op::FieldWriteNarrow { .. }
            | Op::FieldWriteImm { .. }
            | Op::FieldRmw { .. }
            | Op::IndexedLoad { .. }
            | Op::IndexedStore { .. }
            | Op::IndexedEqualImm { .. }
            | Op::IndexedEqualReg { .. }
            | Op::StaticTableWord { .. }
            | Op::ReadRip64 { .. }
            | Op::ReadRip32 { .. }
            | Op::WriteRip32 { .. }
            | Op::WriteRip64 { .. }
            | Op::WriteFieldSignedOff { .. }
            | Op::FieldEqualImmSignedOff { .. }
            | Op::Store64 { .. }
            | Op::StackRmw64 { .. }
            | Op::StackBinOp64 { .. }
            | Op::PushArg { .. }
            | Op::CallResult { .. }
            | Op::AbiCall { .. }
            | Op::Quotient32(..)
            | Op::Div64(..)
            | Op::ScaledRemainder32(..)
            | Op::Address64(_)
            | Op::FloatFieldLoad { .. }
            | Op::FloatFieldStore { .. }
            | Op::FloatStoreStack { .. }
            | Op::FloatReloadStack { .. }
            | Op::TestFieldImm { .. }
            | Op::TestFieldReg { .. }
            | Op::FieldLoadExt64 { .. }
            | Op::TableByte16 { .. }
            | Op::TableWord4 { .. }
            | Op::ReadStackCanary
            | Op::SubStackCanary(..)
            | Op::XorStackCanary(..)
            | Op::StoreImm32 { .. }
            | Op::StackRmw32 { .. }
            | Op::StackRmwImm32 { .. }
            | Op::StackBinOp32 { .. }
            | Op::ZeroFillField16 { .. }
            | Op::ZeroFillStack16 { .. }
            | Op::StackAddr { .. }
            | Op::StoreImm64 { .. }
            | Op::StackLoadBarrier { .. }
    )
}

/// Compute a conservative bitmask of bits in `0..32` **provably zero** in the
/// low 32 bits of `op`. A `1` bit in the returned mask means that bit is proven
/// to be `0` at runtime; a `0` bit means unknown or possibly `1`.
pub(super) fn known_zero_mask(op: Op<Use>, prior: &Map<usize, u32>) -> Option<u32> {
    let lookup = |v: Use| match v {
        Use::Def(id) => prior.get(&id).copied().unwrap_or(0),
        Use::Input(_) => 0,
    };
    use Op::*;
    Some(match op {
        Constant32(c) => !c,
        Copy32(x) => lookup(x),
        ZeroExtend(x, w) | ZeroExtend64(x, w) => lookup(x) | !w.mask(),
        AndImmediate(x, m) => lookup(x) | !m,
        AndImm64(x, m) => lookup(x) | !(m as u32),
        And32(x, y) | And64(x, y) => lookup(x) | lookup(y),
        OrImmediate(x, m) => lookup(x) & !m,
        Or32(x, y) => lookup(x) & lookup(y),
        XorImmediate(x, m) => lookup(x) & !m,
        Xor32(x, y) => lookup(x) & lookup(y),
        NarrowField { width, .. } => !width.mask(),
        TableByte { .. } => !0xff,
        ShiftRight(x, n) if n < 32 => {
            let shifted = lookup(x) >> n;
            let top = if n == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(n))
            };
            shifted | top
        }
        ShiftLeft(x, n) if n < 32 => {
            let shifted = lookup(x) << n;
            let low = if n == 0 { 0 } else { (1u32 << n) - 1 };
            shifted | low
        }
        ByteLogic32(x, m, n) => (lookup(x) | !m) & !n,
        _ => return None,
    })
}

/// Apply width-preserving combining rewrites on dominating single-producer chains.
/// Every absorbed producer has its `Span` evidence merged into `origins`.
#[allow(clippy::too_many_arguments)]
pub(super) fn rewrite_combine(
    op: Op<Use>,
    exprs: &Map<usize, Op<Use>>,
    evidence: &Map<usize, Vec<Span>>,
    zero_masks: &Map<usize, u32>,
    origins: &mut Vec<Span>,
    absorbed: &mut Set<usize>,
    metrics: &mut OptimizeMetrics,
) -> Op<Use> {
    use Op::*;
    match op {
        // High-bit-guarded ZeroExtend elimination (Ghidra ruleaction.cc pattern):
        // drop redundant mask only when every bit above `w` is proven zero.
        ZeroExtend(Use::Def(src_id), w) => {
            let high_bits = !w.mask();
            let proven_zero = zero_masks.get(&src_id).copied().unwrap_or(0);
            if (proven_zero & high_bits) == high_bits {
                metrics.eliminated_zero_ext += 1;
                Copy32(Use::Def(src_id))
            } else {
                op
            }
        }
        // Also fold `ZeroExtend` of a narrowing `AndImmediate` whose mask is
        // wider than `w` into a single narrowed `AndImmediate` (preserving both spans).
        AndImmediate(Use::Def(src_id), m2) => match exprs.get(&src_id).copied() {
            Some(AndImmediate(x, m1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                AndImmediate(x, m1 & m2)
            }
            Some(ZeroExtend(x, w)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                AndImmediate(x, w.mask() & m2)
            }
            _ => {
                // If every cleared bit in `m2` is already proven zero in `src_id`,
                // the mask is a pure no-op.
                let cleared = !m2;
                let proven_zero = zero_masks.get(&src_id).copied().unwrap_or(0);
                if cleared != 0 && (proven_zero & cleared) == cleared {
                    metrics.combined_bitmasks += 1;
                    Copy32(Use::Def(src_id))
                } else {
                    op
                }
            }
        },
        OrImmediate(Use::Def(src_id), m2) => {
            if let Some(OrImmediate(x, m1)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                OrImmediate(x, m1 | m2)
            } else {
                op
            }
        }
        XorImmediate(Use::Def(src_id), m2) => {
            if let Some(XorImmediate(x, m1)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                XorImmediate(x, m1 ^ m2)
            } else {
                op
            }
        }
        Not32(Use::Def(src_id)) => {
            if let Some(Not32(x)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.eliminated_double_unary += 1;
                Copy32(x)
            } else {
                op
            }
        }
        Neg32(Use::Def(src_id)) => {
            if let Some(Neg32(x)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.eliminated_double_unary += 1;
                Copy32(x)
            } else {
                op
            }
        }
        AddImmediate(Use::Def(src_id), c2) => match exprs.get(&src_id).copied() {
            Some(AddImmediate(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                AddImmediate(x, c1.wrapping_add(c2))
            }
            Some(SubImmediate(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                AddImmediate(x, c2.wrapping_sub(c1))
            }
            _ => op,
        },
        SubImmediate(Use::Def(src_id), c2) => match exprs.get(&src_id).copied() {
            Some(SubImmediate(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                SubImmediate(x, c1.wrapping_add(c2))
            }
            Some(AddImmediate(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                AddImmediate(x, c1.wrapping_sub(c2))
            }
            _ => op,
        },
        // Shift combining with strict overflow-to-zero guard:
        // ((x << a) << b) with a, b < 32 is x << (a + b) ONLY when a + b < 32;
        // when a + b >= 32 it MUST yield Constant32(0), never x << ((a + b) & 31).
        ShiftLeft(Use::Def(src_id), b) if b < 32 => {
            if let Some(ShiftLeft(x, a)) = exprs.get(&src_id).copied()
                && a < 32
            {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_shifts += 1;
                let total = u16::from(a) + u16::from(b);
                if total < 32 {
                    ShiftLeft(x, total as u8)
                } else {
                    Constant32(0)
                }
            } else {
                op
            }
        }
        ShiftRight(Use::Def(src_id), b) if b < 32 => {
            if let Some(ShiftRight(x, a)) = exprs.get(&src_id).copied()
                && a < 32
            {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_shifts += 1;
                let total = u16::from(a) + u16::from(b);
                if total < 32 {
                    ShiftRight(x, total as u8)
                } else {
                    Constant32(0)
                }
            } else {
                op
            }
        }
        ShiftArith32(Use::Def(src_id), b) if b < 32 => {
            if let Some(ShiftArith32(x, a)) = exprs.get(&src_id).copied()
                && a < 32
            {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_shifts += 1;
                let total = (u16::from(a) + u16::from(b)).min(31) as u8;
                ShiftArith32(x, total)
            } else {
                op
            }
        }
        ShiftLeft64(Use::Def(src_id), b) if b < 64 => {
            if let Some(ShiftLeft64(x, a)) = exprs.get(&src_id).copied()
                && a < 64
            {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_shifts += 1;
                let total = u16::from(a) + u16::from(b);
                if total < 64 {
                    ShiftLeft64(x, total as u8)
                } else {
                    Constant64(0)
                }
            } else {
                op
            }
        }
        ShiftRight64(Use::Def(src_id), b) if b < 64 => {
            if let Some(ShiftRight64(x, a)) = exprs.get(&src_id).copied()
                && a < 64
            {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_shifts += 1;
                let total = u16::from(a) + u16::from(b);
                if total < 64 {
                    ShiftRight64(x, total as u8)
                } else {
                    Constant64(0)
                }
            } else {
                op
            }
        }
        Not64(Use::Def(src_id)) => {
            if let Some(Not64(x)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.eliminated_double_unary += 1;
                Move64(x)
            } else {
                op
            }
        }
        Neg64(Use::Def(src_id)) => {
            if let Some(Neg64(x)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.eliminated_double_unary += 1;
                Move64(x)
            } else {
                op
            }
        }
        AddImm64(Use::Def(src_id), c2) => match exprs.get(&src_id).copied() {
            Some(AddImm64(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                AddImm64(x, c1.wrapping_add(c2))
            }
            Some(SubImm64(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                AddImm64(x, c2.wrapping_sub(c1))
            }
            _ => op,
        },
        SubImm64(Use::Def(src_id), c2) => match exprs.get(&src_id).copied() {
            Some(SubImm64(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                SubImm64(x, c1.wrapping_add(c2))
            }
            Some(AddImm64(x, c1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_immediates += 1;
                AddImm64(x, c1.wrapping_sub(c2))
            }
            _ => op,
        },
        AndImm64(Use::Def(src_id), m2) => match exprs.get(&src_id).copied() {
            Some(AndImm64(x, m1)) => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                AndImm64(x, m1 & m2)
            }
            Some(ZeroExtend64(x, w)) if (u64::from(w.mask()) & !m2) == 0 => {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                ZeroExtend64(x, w)
            }
            _ => op,
        },
        OrImm64(Use::Def(src_id), m2) => {
            if let Some(OrImm64(x, m1)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                OrImm64(x, m1 | m2)
            } else {
                op
            }
        }
        XorImm64(Use::Def(src_id), m2) => {
            if let Some(XorImm64(x, m1)) = exprs.get(&src_id).copied() {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_bitmasks += 1;
                XorImm64(x, m1 ^ m2)
            } else {
                op
            }
        }
        ShiftArith64(Use::Def(src_id), b) if b < 64 => {
            if let Some(ShiftArith64(x, a)) = exprs.get(&src_id).copied()
                && a < 64
            {
                origins.extend_from_slice(&evidence[&src_id]);
                absorbed.insert(src_id);
                metrics.combined_shifts += 1;
                let total = (u16::from(a) + u16::from(b)).min(63) as u8;
                ShiftArith64(x, total)
            } else {
                op
            }
        }
        _ => op,
    }
}
