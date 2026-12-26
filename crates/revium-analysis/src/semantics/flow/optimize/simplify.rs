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
            | Op::StaticTableQword { .. }
            | Op::FloatBinField { .. }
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

/// Compute sound 64-bit [`KnownBits`] facts for `op` using previously derived
/// facts in `prior`.
///
/// Key x86-64 rules:
/// - `Use::Input(_)` is always unknown (`None`).
/// - 32-bit GPR writes (e.g., `Constant32`, `Copy32`, `Add32`, `AndImmediate`,
///   `ZeroExtend`, `NarrowField`, `TableByte`) zero-extend bits `32..63` to `0`.
/// - Partial-register lane writes (`InsertLane64`) preserve untouched bits via
///   [`KnownBits::apply_write_lane`] (NEVER assuming `al`/`ah`/`ax` clear upper bits!).
/// - `ByteLogic32` / `InsertLow` / `Opaque` / unverified calls return `None`.
pub(super) fn known_bits_of(
    op: Op<Use>,
    prior: &Map<usize, crate::semantics::known_bits::KnownBits>,
) -> Option<crate::semantics::known_bits::KnownBits> {
    use crate::semantics::known_bits::{BitWidth, KnownBits, RegLane};
    let lookup64 = |v: Use| match v {
        Use::Def(id) => prior
            .get(&id)
            .copied()
            .unwrap_or_else(|| KnownBits::unknown(BitWidth::B64)),
        Use::Input(_) => KnownBits::unknown(BitWidth::B64),
    };
    let lookup32 = |v: Use| lookup64(v).trunc(BitWidth::B32);
    use Op::*;
    Some(match op {
        Constant32(c) => KnownBits::constant(u64::from(c), BitWidth::B32).zext(BitWidth::B64),
        Constant64(c) => KnownBits::constant(c, BitWidth::B64),
        Copy32(x) => lookup32(x).zext(BitWidth::B64),
        Move64(x) | CopyWide(x) => lookup64(x),
        ZeroExtend(x, w) | ZeroExtend64(x, w) => {
            let bw = BitWidth::from_bits(w.bits() as u8)?;
            lookup64(x).trunc(bw).zext(BitWidth::B64)
        }
        SignExtend(x, w) => {
            let bw = BitWidth::from_bits(w.bits() as u8)?;
            lookup64(x)
                .trunc(bw)
                .sext(BitWidth::B32)
                .zext(BitWidth::B64)
        }
        SignExtend32To64(x) => lookup32(x).sext(BitWidth::B64),
        SignExtend64(x, w) => {
            let bw = BitWidth::from_bits(w.bits() as u8)?;
            lookup64(x).trunc(bw).sext(BitWidth::B64)
        }
        InsertLane64 {
            dst,
            src,
            dst_shift,
            src_shift,
            bits,
        } => {
            let lane = match (bits, dst_shift) {
                (8, 0) => RegLane::Low8,
                (8, 8) => RegLane::High8,
                (16, 0) => RegLane::Low16,
                _ => return None,
            };
            let val = if src_shift == 0 {
                lookup64(src)
            } else {
                lookup64(src).lshr_const(src_shift)
            };
            KnownBits::apply_write_lane(lookup64(dst), lane, val)
        }
        AndImmediate(x, m) => lookup32(x)
            .bit_and(KnownBits::constant(u64::from(m), BitWidth::B32))
            .zext(BitWidth::B64),
        AndImm64(x, m) => lookup64(x).bit_and(KnownBits::constant(m, BitWidth::B64)),
        And32(x, y) => lookup32(x).bit_and(lookup32(y)).zext(BitWidth::B64),
        And64(x, y) => lookup64(x).bit_and(lookup64(y)),
        OrImmediate(x, m) => lookup32(x)
            .bit_or(KnownBits::constant(u64::from(m), BitWidth::B32))
            .zext(BitWidth::B64),
        OrImm64(x, m) => lookup64(x).bit_or(KnownBits::constant(m, BitWidth::B64)),
        Or32(x, y) => lookup32(x).bit_or(lookup32(y)).zext(BitWidth::B64),
        Or64(x, y) => lookup64(x).bit_or(lookup64(y)),
        XorImmediate(x, m) => lookup32(x)
            .bit_xor(KnownBits::constant(u64::from(m), BitWidth::B32))
            .zext(BitWidth::B64),
        XorImm64(x, m) => lookup64(x).bit_xor(KnownBits::constant(m, BitWidth::B64)),
        Xor32(x, y) => lookup32(x).bit_xor(lookup32(y)).zext(BitWidth::B64),
        Xor64(x, y) => lookup64(x).bit_xor(lookup64(y)),
        Not32(x) => lookup32(x).bit_not().zext(BitWidth::B64),
        Not64(x) => lookup64(x).bit_not(),
        Neg32(x) => lookup32(x).neg().zext(BitWidth::B64),
        Neg64(x) => lookup64(x).neg(),
        Add32(x, y) => lookup32(x).add(lookup32(y)).zext(BitWidth::B64),
        AddImmediate(x, c) => lookup32(x)
            .add(KnownBits::constant(u64::from(c), BitWidth::B32))
            .zext(BitWidth::B64),
        Sub32(x, y) => lookup32(x).sub(lookup32(y)).zext(BitWidth::B64),
        SubImmediate(x, c) => lookup32(x)
            .sub(KnownBits::constant(u64::from(c), BitWidth::B32))
            .zext(BitWidth::B64),
        Add64(x, y) => lookup64(x).add(lookup64(y)),
        AddImm64(x, c) => lookup64(x).add(KnownBits::constant(c, BitWidth::B64)),
        Sub64(x, y) => lookup64(x).sub(lookup64(y)),
        SubImm64(x, c) => lookup64(x).sub(KnownBits::constant(c, BitWidth::B64)),
        Multiply32(x, y) => lookup32(x).mul(lookup32(y)).zext(BitWidth::B64),
        Multiply(x, c) => lookup32(x)
            .mul(KnownBits::constant(u64::from(c), BitWidth::B32))
            .zext(BitWidth::B64),
        Mul64(x, y) | Imul64(x, y) => lookup64(x).mul(lookup64(y)),
        MulImm64(x, c) => lookup64(x).mul(KnownBits::constant(c, BitWidth::B64)),
        ShiftLeft(x, n) => lookup32(x).shl_const(n).zext(BitWidth::B64),
        ShiftRight(x, n) => lookup32(x).lshr_const(n).zext(BitWidth::B64),
        ShiftArith32(x, n) => lookup32(x).ashr_const(n).zext(BitWidth::B64),
        ShiftLeft64(x, n) => lookup64(x).shl_const(n),
        ShiftRight64(x, n) => lookup64(x).lshr_const(n),
        ShiftArith64(x, n) => lookup64(x).ashr_const(n),
        RotateLeftImm64(x, n) => lookup64(x).rol_const(n),
        RotateRightImm64(x, n) => lookup64(x).ror_const(n),
        RotateImmediate(x, n) => lookup32(x).rol_const(n).zext(BitWidth::B64),
        NarrowField { width, .. } => {
            let bw = BitWidth::from_bits(width.bits() as u8)?;
            KnownBits::unknown(bw).zext(BitWidth::B64)
        }
        FieldLoadExt64 {
            bits,
            signed: false,
            ..
        } => {
            let bw = BitWidth::from_bits(bits)?;
            KnownBits::unknown(bw).zext(BitWidth::B64)
        }
        FieldLoadSignedOff {
            bits,
            signed: false,
            ..
        } => {
            let bw = BitWidth::from_bits(bits)?;
            KnownBits::unknown(bw).zext(BitWidth::B64)
        }
        TableByte { .. } | TableByte16 { .. } => {
            KnownBits::unknown(BitWidth::B8).zext(BitWidth::B64)
        }
        SetByte { dst, .. } | SetByteCmp64 { dst, .. } => {
            let bit0 = KnownBits::from_parts(0xfe, 0, BitWidth::B8)?;
            KnownBits::apply_write_lane(lookup64(dst), RegLane::Low8, bit0)
        }
        Field32 { .. } | TableWord { .. } | TableWord4 { .. } | StaticTableWord { .. } => {
            KnownBits::unknown(BitWidth::B32).zext(BitWidth::B64)
        }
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
    known_bits: &Map<usize, crate::semantics::known_bits::KnownBits>,
    origins: &mut Vec<Span>,
    absorbed: &mut Set<usize>,
    metrics: &mut OptimizeMetrics,
) -> Op<Use> {
    use Op::*;
    match op {
        // High-bit-guarded ZeroExtend elimination (Ghidra ruleaction.cc + KnownBits):
        // drop redundant mask only when every bit in 0..32 above `w` is proven zero.
        ZeroExtend(Use::Def(src_id), w) => {
            let high_bits = u64::from(!w.mask());
            if known_bits
                .get(&src_id)
                .is_some_and(|kb| kb.is_zero_for_mask(high_bits))
            {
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
                // If every cleared bit in `m2` (within 0..32) is already proven zero in `src_id`,
                // the mask is a pure no-op.
                let cleared = u64::from(!m2);
                if cleared != 0
                    && known_bits
                        .get(&src_id)
                        .is_some_and(|kb| kb.is_zero_for_mask(cleared))
                {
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
            _ => {
                let cleared = !m2;
                if cleared != 0
                    && known_bits
                        .get(&src_id)
                        .is_some_and(|kb| kb.is_zero_for_mask(cleared))
                {
                    metrics.combined_bitmasks += 1;
                    Move64(Use::Def(src_id))
                } else {
                    op
                }
            }
        },
        And64(Use::Def(a_id), Use::Def(b_id)) => {
            let const_mask = |id: usize| match exprs.get(&id).copied() {
                Some(Constant32(c)) => Some(u64::from(c)),
                Some(Constant64(c)) => Some(c),
                _ => None,
            };
            if let Some(m) = const_mask(b_id)
                && m != 0
                && known_bits
                    .get(&a_id)
                    .is_some_and(|kb| kb.is_zero_for_mask(!m))
            {
                origins.extend_from_slice(&evidence[&b_id]);
                absorbed.insert(b_id);
                metrics.combined_bitmasks += 1;
                Move64(Use::Def(a_id))
            } else if let Some(m) = const_mask(a_id)
                && m != 0
                && known_bits
                    .get(&b_id)
                    .is_some_and(|kb| kb.is_zero_for_mask(!m))
            {
                origins.extend_from_slice(&evidence[&a_id]);
                absorbed.insert(a_id);
                metrics.combined_bitmasks += 1;
                Move64(Use::Def(b_id))
            } else {
                op
            }
        }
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
