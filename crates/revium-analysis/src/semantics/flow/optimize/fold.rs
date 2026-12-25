//! Pure 32-bit and 64-bit constant folding and algebraic identities.
//!
//! Every rule here operates on already-evaluated pure SSA values. Side-effecting
//! or trapping operations (memory loads/stores, division, calls) are refused.
use super::*;

/// Single-step algebraic identities on 32-bit and 64-bit SSA operations.
pub(super) fn identity(op: Op<Use>) -> Op<Use> {
    use Op::*;
    match op {
        Xor32(x, y) | Sub32(x, y) if x == y => Constant32(0),
        Or32(x, y) | And32(x, y) if x == y => Copy32(x),
        AddImmediate(x, 0)
        | SubImmediate(x, 0)
        | Multiply(x, 1)
        | ShiftLeft(x, 0)
        | ShiftRight(x, 0)
        | RotateImmediate(x, 0)
        | XorImmediate(x, 0)
        | OrImmediate(x, 0)
        | AndImmediate(x, u32::MAX) => Copy32(x),
        Multiply(_, 0) | AndImmediate(_, 0) => Constant32(0),
        OrImmediate(_, u32::MAX) => Constant32(u32::MAX),
        Sub64(x, y) | Xor64(x, y) if x == y => Constant64(0),
        Or64(x, y) | And64(x, y) if x == y => Move64(x),
        AddImm64(x, 0)
        | SubImm64(x, 0)
        | ShiftLeft64(x, 0)
        | ShiftRight64(x, 0)
        | ShiftArith64(x, 0)
        | OrImm64(x, 0)
        | XorImm64(x, 0)
        | AndImm64(x, u64::MAX) => Move64(x),
        ShiftArith32(x, 0) => Copy32(x),
        AndImm64(_, 0) => Constant64(0),
        OrImm64(_, u64::MAX) => Constant64(u64::MAX),
        // IEEE-754 soundness: NEVER fold `fsub x, x` to `0.0` (NaN - NaN = NaN, Inf - Inf = NaN)
        // or fold any floating-point arithmetic across rounding/exception modes.
        FloatBin32(..) | FloatBin64(..) | FloatBinConst32 { .. } | FloatBinConst64 { .. } => op,
        _ => op,
    }
}

/// Evaluate pure 32-bit constant expressions using exact wrapping x86-64 word semantics.
pub(super) fn fold32(op: Op<u32>) -> Option<u32> {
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
        ShiftArith32(x, n) if n < 32 => ((x as i32) >> n) as u32,
        Neg32(x) => x.wrapping_neg(),
        Not32(x) => !x,
        ByteLogic32(x, m, n) => (x & m) ^ n,
        ScaledAdd(a, b, k, d) => a.wrapping_add(b.wrapping_mul(k)).wrapping_add(d),
        _ => return None,
    })
}

/// Evaluate pure 64-bit constant expressions using exact wrapping x86-64 semantics.
pub(super) fn fold64(op: Op<u64>) -> Option<u64> {
    use Op::*;
    Some(match op {
        Move64(n) | CopyWide(n) | Constant64(n) => n,
        Add64(x, y) | AddImm64(x, y) => x.wrapping_add(y),
        Sub64(x, y) | SubImm64(x, y) => x.wrapping_sub(y),
        And64(x, y) | AndImm64(x, y) => x & y,
        Or64(x, y) | OrImm64(x, y) => x | y,
        Xor64(x, y) | XorImm64(x, y) => x ^ y,
        Not64(x) => !x,
        Neg64(x) => x.wrapping_neg(),
        ShiftLeft64(x, n) => x.checked_shl(n.into())?,
        ShiftRight64(x, n) => x.checked_shr(n.into())?,
        ShiftArith64(x, n) if n < 64 => ((x as i64) >> n) as u64,
        ScaledAdd64(a, b, k, d) => a.wrapping_add(b.wrapping_mul(u64::from(k))).wrapping_add(d),
        _ => return None,
    })
}
