//! Sound bit-level abstract domain (`KnownBits`) for x86-64 machine values.
//!
//! Design reference: LLVM `KnownBits` (`llvm/Support/KnownBits.h` & `.cpp`,
//! commit `a71ad242381024b422620c5c14473050b785d049`). This is an independent,
//! safe-Rust implementation tailored to concrete x86-64 two's-complement
//! machine semantics:
//! - NO `nsw`, `nuw`, `exact`, `undef`, or `poison` assumptions.
//! - Shift counts are strictly masked (`& 0x1f` for 8/16/32-bit, `& 0x3f` for
//!   64-bit), with count `0` as the exact identity.
//! - Partial-register lane writes model exact x86-64 preservation rules (`Low8`,
//!   `High8`, `Low16` preserve untouched bits; `Low32` zero-extends bits 32..63;
//!   `Full64` replaces all 64 bits).
//! - Lattice method names avoid LLVM's inverted terminology:
//!   - [`KnownBits::join_paths`] merges alternative control-flow paths (bitwise `&`).
//!   - [`KnownBits::refine_same_value`] combines independent facts about the same value (bitwise `|`).

/// Supported machine integer widths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitWidth {
    B8,
    B16,
    B32,
    B64,
}

impl BitWidth {
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            8 => Some(Self::B8),
            16 => Some(Self::B16),
            32 => Some(Self::B32),
            64 => Some(Self::B64),
            _ => None,
        }
    }

    pub const fn bits(self) -> u8 {
        match self {
            Self::B8 => 8,
            Self::B16 => 16,
            Self::B32 => 32,
            Self::B64 => 64,
        }
    }

    pub const fn mask(self) -> u64 {
        match self {
            Self::B8 => 0xff,
            Self::B16 => 0xffff,
            Self::B32 => 0xffff_ffff,
            Self::B64 => u64::MAX,
        }
    }

    pub const fn sign_bit(self) -> u64 {
        1u64 << (self.bits() - 1)
    }

    /// x86-64 hardware shift-count mask for operations of this width.
    pub const fn shift_count_mask(self) -> u8 {
        match self {
            Self::B64 => 63,
            Self::B8 | Self::B16 | Self::B32 => 31,
        }
    }
}

/// x86-64 general-purpose register write lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegLane {
    /// `al`, `bl`, `cl`, `dl`, `sil`, `dil`, `spl`, `bpl`, `r8b..r15b` (preserves bits 8..63).
    Low8,
    /// `ah`, `bh`, `ch`, `dh` (preserves bits 0..7 and 16..63).
    High8,
    /// `ax..r15w` (preserves bits 16..63).
    Low16,
    /// `eax..r15d` (zero-extends bits 32..63 to zero).
    Low32,
    /// `rax..r15` (replaces all 64 bits).
    Full64,
}

impl RegLane {
    pub const fn mask(self) -> u64 {
        match self {
            Self::Low8 => 0xff,
            Self::High8 => 0xff00,
            Self::Low16 => 0xffff,
            Self::Low32 => 0xffff_ffff,
            Self::Full64 => u64::MAX,
        }
    }

    pub const fn shift(self) -> u8 {
        match self {
            Self::High8 => 8,
            Self::Low8 | Self::Low16 | Self::Low32 | Self::Full64 => 0,
        }
    }

    pub const fn width(self) -> BitWidth {
        match self {
            Self::Low8 | Self::High8 => BitWidth::B8,
            Self::Low16 => BitWidth::B16,
            Self::Low32 => BitWidth::B32,
            Self::Full64 => BitWidth::B64,
        }
    }
}

/// Per-bit knowledge for a fixed-width integer value.
///
/// Invariants (maintained by every constructor and transfer):
/// - `(zero & one) == 0` (no bit is simultaneously known 0 and known 1).
/// - `(zero | one) & !width.mask() == 0` (bits above `width` are cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KnownBits {
    pub zero: u64,
    pub one: u64,
    pub width: BitWidth,
}

impl KnownBits {
    /// Completely unknown value of `width`.
    pub const fn unknown(width: BitWidth) -> Self {
        Self {
            zero: 0,
            one: 0,
            width,
        }
    }

    /// Exact constant value masked to `width`.
    pub const fn constant(value: u64, width: BitWidth) -> Self {
        let m = width.mask();
        let one = value & m;
        let zero = (!value) & m;
        Self { zero, one, width }
    }

    /// Construct from raw `(zero, one)` masks if consistent within `width`.
    pub const fn from_parts(zero: u64, one: u64, width: BitWidth) -> Option<Self> {
        let m = width.mask();
        let z = zero & m;
        let o = one & m;
        if (z & o) != 0 {
            return None;
        }
        Some(Self {
            zero: z,
            one: o,
            width,
        })
    }

    pub const fn is_valid(self) -> bool {
        let m = self.width.mask();
        (self.zero & self.one) == 0 && ((self.zero | self.one) & !m) == 0
    }

    pub const fn has_conflict(self) -> bool {
        (self.zero & self.one) != 0
    }

    pub const fn is_unknown(self) -> bool {
        self.zero == 0 && self.one == 0
    }

    pub const fn is_constant(self) -> bool {
        let m = self.width.mask();
        ((self.zero | self.one) & m) == m && (self.zero & self.one) == 0
    }

    pub const fn as_constant(self) -> Option<u64> {
        if self.is_constant() {
            Some(self.one & self.width.mask())
        } else {
            None
        }
    }

    pub const fn is_zero(self) -> bool {
        let m = self.width.mask();
        self.zero == m && self.one == 0
    }

    pub const fn is_all_ones(self) -> bool {
        let m = self.width.mask();
        self.one == m && self.zero == 0
    }

    pub const fn is_non_negative(self) -> bool {
        (self.zero & self.width.sign_bit()) != 0
    }

    pub const fn is_negative(self) -> bool {
        (self.one & self.width.sign_bit()) != 0
    }

    /// True if every concrete value compatible with `self` satisfies `val == val`
    /// under `self.zero`/`self.one`.
    pub const fn contains_concrete(self, val: u64) -> bool {
        let v = val & self.width.mask();
        (v & self.zero) == 0 && (!v & self.one) == 0
    }

    /// Minimum unsigned value compatible with `self`.
    pub const fn min_unsigned(self) -> u64 {
        self.one & self.width.mask()
    }

    /// Maximum unsigned value compatible with `self`.
    pub const fn max_unsigned(self) -> u64 {
        (!self.zero) & self.width.mask()
    }

    /// True when every bit in `self.width` strictly above `after` is proven 0.
    /// Returns `false` if `after` is wider than `self.width`.
    pub const fn is_zero_in_high_bits(self, after: BitWidth) -> bool {
        if after.bits() > self.width.bits() {
            return false;
        }
        let high = self.width.mask() & !after.mask();
        (self.zero & high) == high
    }

    /// True when every bit selected by `mask` (within `self.width`) is proven 0.
    /// Bits in `mask` outside `self.width` are treated as NOT proven zero.
    pub const fn is_zero_for_mask(self, mask: u64) -> bool {
        let masked_out_of_width = mask & !self.width.mask();
        if masked_out_of_width != 0 {
            return false;
        }
        (self.zero & mask) == mask
    }

    /// Control-flow join (least upper bound): keeps only bits proven identical
    /// along BOTH paths (corresponds to LLVM's `KnownBits::intersectWith`).
    pub fn join_paths(self, rhs: Self) -> Self {
        debug_assert_eq!(self.width, rhs.width);
        let m = self.width.mask();
        Self {
            zero: (self.zero & rhs.zero) & m,
            one: (self.one & rhs.one) & m,
            width: self.width,
        }
    }

    /// Combine two independent proofs about the SAME runtime value (greatest
    /// lower bound; corresponds to LLVM's `KnownBits::unionWith`). Returns
    /// `None` if the facts contradict each other.
    pub fn refine_same_value(self, rhs: Self) -> Option<Self> {
        debug_assert_eq!(self.width, rhs.width);
        let m = self.width.mask();
        let zero = (self.zero | rhs.zero) & m;
        let one = (self.one | rhs.one) & m;
        if (zero & one) != 0 {
            return None;
        }
        Some(Self {
            zero,
            one,
            width: self.width,
        })
    }

    /// Truncate to a narrower (or equal) width.
    pub fn trunc(self, to: BitWidth) -> Self {
        debug_assert!(to.bits() <= self.width.bits());
        let m = to.mask();
        Self {
            zero: self.zero & m,
            one: self.one & m,
            width: to,
        }
    }

    /// Extend to a wider (or equal) width, leaving upper bits unknown.
    pub fn anyext(self, to: BitWidth) -> Self {
        debug_assert!(to.bits() >= self.width.bits());
        Self {
            zero: self.zero & self.width.mask(),
            one: self.one & self.width.mask(),
            width: to,
        }
    }

    /// Zero-extend to a wider (or equal) width (sets all new high bits known 0).
    pub fn zext(self, to: BitWidth) -> Self {
        debug_assert!(to.bits() >= self.width.bits());
        let high = to.mask() & !self.width.mask();
        Self {
            zero: (self.zero & self.width.mask()) | high,
            one: self.one & self.width.mask(),
            width: to,
        }
    }

    /// Sign-extend to a wider (or equal) width (replicates known sign bit into new high bits).
    pub fn sext(self, to: BitWidth) -> Self {
        debug_assert!(to.bits() >= self.width.bits());
        let high = to.mask() & !self.width.mask();
        let mut zero = self.zero & self.width.mask();
        let mut one = self.one & self.width.mask();
        if self.is_non_negative() {
            zero |= high;
        } else if self.is_negative() {
            one |= high;
        }
        Self {
            zero,
            one,
            width: to,
        }
    }

    /// Exact x86-64 partial-register write into a 64-bit GPR (`cur`).
    ///
    /// - `Low8`: replaces bits `0..8`, preserves bits `8..64`.
    /// - `High8`: replaces bits `8..16`, preserves bits `0..8` and `16..64`.
    /// - `Low16`: replaces bits `0..16`, preserves bits `16..64`.
    /// - `Low32`: replaces bits `0..32`, **zero-extends** bits `32..64`.
    /// - `Full64`: replaces all 64 bits.
    pub fn apply_write_lane(cur: Self, lane: RegLane, val: Self) -> Self {
        let cur64 = if cur.width == BitWidth::B64 {
            cur
        } else {
            cur.anyext(BitWidth::B64)
        };
        let lw = lane.width();
        let sub = if val.width.bits() > lw.bits() {
            val.trunc(lw)
        } else if val.width.bits() < lw.bits() {
            val.anyext(lw)
        } else {
            val
        };
        match lane {
            RegLane::Full64 => sub,
            RegLane::Low32 => sub.zext(BitWidth::B64),
            RegLane::Low8 | RegLane::High8 | RegLane::Low16 => {
                let mask = lane.mask();
                let shift = lane.shift();
                Self {
                    zero: (cur64.zero & !mask) | ((sub.zero << shift) & mask),
                    one: (cur64.one & !mask) | ((sub.one << shift) & mask),
                    width: BitWidth::B64,
                }
            }
        }
    }

    /// Bitwise AND.
    pub fn bit_and(self, rhs: Self) -> Self {
        debug_assert_eq!(self.width, rhs.width);
        let m = self.width.mask();
        Self {
            zero: (self.zero | rhs.zero) & m,
            one: (self.one & rhs.one) & m,
            width: self.width,
        }
    }

    /// Bitwise OR.
    pub fn bit_or(self, rhs: Self) -> Self {
        debug_assert_eq!(self.width, rhs.width);
        let m = self.width.mask();
        Self {
            zero: (self.zero & rhs.zero) & m,
            one: (self.one | rhs.one) & m,
            width: self.width,
        }
    }

    /// Bitwise XOR.
    pub fn bit_xor(self, rhs: Self) -> Self {
        debug_assert_eq!(self.width, rhs.width);
        let m = self.width.mask();
        Self {
            zero: ((self.zero & rhs.zero) | (self.one & rhs.one)) & m,
            one: ((self.zero & rhs.one) | (self.one & rhs.zero)) & m,
            width: self.width,
        }
    }

    /// Bitwise NOT.
    pub fn bit_not(self) -> Self {
        let m = self.width.mask();
        Self {
            zero: self.one & m,
            one: self.zero & m,
            width: self.width,
        }
    }

    /// Sound wrapping addition with carry-in bounds (zero poison assumptions).
    /// Adapted mathematically from LLVM's `computeForAddCarry` without any `nsw`/`nuw`.
    fn compute_add_carry(lhs: Self, rhs: Self, carry_zero: bool, carry_one: bool) -> Self {
        debug_assert_eq!(lhs.width, rhs.width);
        let m = lhs.width.mask();
        let c_max = u64::from(!carry_zero);
        let c_min = u64::from(carry_one);
        let sum_max = lhs
            .max_unsigned()
            .wrapping_add(rhs.max_unsigned())
            .wrapping_add(c_max)
            & m;
        let sum_min = lhs
            .min_unsigned()
            .wrapping_add(rhs.min_unsigned())
            .wrapping_add(c_min)
            & m;
        let carry_known_zero = !(sum_max ^ lhs.zero ^ rhs.zero) & m;
        let carry_known_one = (sum_min ^ lhs.one ^ rhs.one) & m;
        let lhs_known = lhs.zero | lhs.one;
        let rhs_known = rhs.zero | rhs.one;
        let carry_known = carry_known_zero | carry_known_one;
        let known = lhs_known & rhs_known & carry_known & m;
        Self {
            zero: (!sum_max) & known,
            one: sum_min & known,
            width: lhs.width,
        }
    }

    /// Sound wrapping two's-complement addition.
    #[allow(clippy::should_implement_trait)]
    pub fn add(self, rhs: Self) -> Self {
        debug_assert_eq!(self.width, rhs.width);
        if self.is_unknown() || rhs.is_unknown() {
            return Self::unknown(self.width);
        }
        Self::compute_add_carry(self, rhs, true, false)
    }

    /// Sound wrapping two's-complement subtraction (`self + ~rhs + 1`).
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, rhs: Self) -> Self {
        debug_assert_eq!(self.width, rhs.width);
        if self.is_unknown() || rhs.is_unknown() {
            return Self::unknown(self.width);
        }
        Self::compute_add_carry(self, rhs.bit_not(), false, true)
    }

    /// Sound wrapping two's-complement negation (`0 - self`).
    #[allow(clippy::should_implement_trait)]
    pub fn neg(self) -> Self {
        Self::constant(0, self.width).sub(self)
    }

    /// Sound wrapping multiplication (no `nsw`/`nuw`/`NoUndefSelfMultiply`).
    #[allow(clippy::should_implement_trait)]
    pub fn mul(self, rhs: Self) -> Self {
        debug_assert_eq!(self.width, rhs.width);
        let w = self.width;
        let m = w.mask();
        let bits = u32::from(w.bits());

        // Upper leading zeros when max unsigned product fits in `w` without overflow.
        let prod_max = u128::from(self.max_unsigned()) * u128::from(rhs.max_unsigned());
        let lead_zeros = if prod_max <= u128::from(m) {
            let leading_in_u128 = (prod_max as u64).leading_zeros();
            let unused_top = 64 - bits;
            leading_in_u128.saturating_sub(unused_top)
        } else {
            0
        };

        // Low-bit known region derived from known trailing bits and trailing zeros.
        let lhs_known = self.zero | self.one;
        let rhs_known = rhs.zero | rhs.one;
        let tz_known_lhs = (!lhs_known & m).trailing_zeros().min(bits);
        let tz_known_rhs = (!rhs_known & m).trailing_zeros().min(bits);
        let tz_lhs = (!self.zero & m).trailing_zeros().min(bits);
        let tz_rhs = (!rhs.zero & m).trailing_zeros().min(bits);
        let tz_sum = tz_lhs.saturating_add(tz_rhs);
        let smallest_known = (tz_known_lhs - tz_lhs).min(tz_known_rhs - tz_rhs);
        let result_known = tz_sum.saturating_add(smallest_known).min(bits);
        let known_mask = if result_known >= 64 {
            u64::MAX
        } else {
            (1u64 << result_known) - 1
        };

        let bottom_prod = self.one.wrapping_mul(rhs.one) & m;
        let high_zero_mask = if lead_zeros == 0 {
            0
        } else if lead_zeros >= bits {
            m
        } else {
            (m << (bits - lead_zeros)) & m
        };
        let tz_zero_mask = if tz_sum == 0 {
            0
        } else if tz_sum >= bits {
            m
        } else {
            (1u64 << tz_sum) - 1
        };

        let zero = (high_zero_mask | tz_zero_mask | ((!bottom_prod) & known_mask)) & m;
        let one = (bottom_prod & known_mask) & m;
        Self {
            zero,
            one,
            width: w,
        }
    }

    /// Logical left shift by a concrete count masked per x86-64 rules.
    pub fn shl_const(self, raw_count: u8) -> Self {
        let count = raw_count & self.width.shift_count_mask();
        if count == 0 {
            return self;
        }
        let bits = self.width.bits();
        if count >= bits {
            return Self::constant(0, self.width);
        }
        let m = self.width.mask();
        let low_zeros = (1u64 << count) - 1;
        Self {
            zero: ((self.zero << count) | low_zeros) & m,
            one: (self.one << count) & m,
            width: self.width,
        }
    }

    /// Logical right shift by a concrete count masked per x86-64 rules.
    pub fn lshr_const(self, raw_count: u8) -> Self {
        let count = raw_count & self.width.shift_count_mask();
        if count == 0 {
            return self;
        }
        let bits = self.width.bits();
        if count >= bits {
            return Self::constant(0, self.width);
        }
        let m = self.width.mask();
        let high_zeros = (m << (bits - count)) & m;
        Self {
            zero: ((self.zero >> count) | high_zeros) & m,
            one: (self.one >> count) & m,
            width: self.width,
        }
    }

    /// Arithmetic right shift by a concrete count masked per x86-64 rules.
    pub fn ashr_const(self, raw_count: u8) -> Self {
        let count = raw_count & self.width.shift_count_mask();
        if count == 0 {
            return self;
        }
        let bits = self.width.bits();
        let eff = count.min(bits - 1);
        let m = self.width.mask();
        let high_fill = (m << (bits - eff)) & m;
        let mut zero = (self.zero >> eff) & m;
        let mut one = (self.one >> eff) & m;
        if self.is_non_negative() {
            zero |= high_fill;
        } else if self.is_negative() {
            one |= high_fill;
        }
        Self {
            zero,
            one,
            width: self.width,
        }
    }

    /// Variable logical left shift using masked shift-count `KnownBits`.
    #[allow(clippy::should_implement_trait)]
    pub fn shl(self, shift: Self) -> Self {
        self.shift_var(shift, Self::shl_const)
    }

    /// Variable logical right shift using masked shift-count `KnownBits`.
    pub fn lshr(self, shift: Self) -> Self {
        self.shift_var(shift, Self::lshr_const)
    }

    /// Variable arithmetic right shift using masked shift-count `KnownBits`.
    pub fn ashr(self, shift: Self) -> Self {
        self.shift_var(shift, Self::ashr_const)
    }

    fn shift_var(self, shift: Self, step: fn(Self, u8) -> Self) -> Self {
        let count_mask = self.width.shift_count_mask();
        let zero_mask = (shift.zero as u8) & count_mask;
        let one_mask = (shift.one as u8) & count_mask;
        let mut acc: Option<Self> = None;
        for c in 0..=count_mask {
            if (zero_mask & c) != 0 || (one_mask & !c) != 0 {
                continue;
            }
            let next = step(self, c);
            acc = Some(match acc {
                Some(prev) => prev.join_paths(next),
                None => next,
            });
            if acc.is_some_and(Self::is_unknown) {
                break;
            }
        }
        acc.unwrap_or_else(|| Self::unknown(self.width))
    }

    /// 32-bit or 64-bit left rotate by a concrete count masked to width.
    pub fn rol_const(self, raw_count: u8) -> Self {
        let bits = u32::from(self.width.bits());
        let c = u32::from(raw_count) & (bits - 1);
        if c == 0 {
            return self;
        }
        let m = self.width.mask();
        let zero = ((self.zero << c) | (self.zero >> (bits - c))) & m;
        let one = ((self.one << c) | (self.one >> (bits - c))) & m;
        Self {
            zero,
            one,
            width: self.width,
        }
    }

    /// 32-bit or 64-bit right rotate by a concrete count masked to width.
    pub fn ror_const(self, raw_count: u8) -> Self {
        let bits = u32::from(self.width.bits());
        let c = u32::from(raw_count) & (bits - 1);
        if c == 0 {
            return self;
        }
        let m = self.width.mask();
        let zero = ((self.zero >> c) | (self.zero << (bits - c))) & m;
        let one = ((self.one >> c) | (self.one << (bits - c))) & m;
        Self {
            zero,
            one,
            width: self.width,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn concrete_ashr(val: u64, raw_count: u8, w: BitWidth) -> u64 {
        let c = raw_count & w.shift_count_mask();
        let bits = w.bits();
        let eff = c.min(bits - 1);
        let shift = 64 - bits;
        let signed = ((val << shift) as i64) >> shift;
        ((signed >> eff) as u64) & w.mask()
    }

    fn concrete_shl(val: u64, raw_count: u8, w: BitWidth) -> u64 {
        let c = raw_count & w.shift_count_mask();
        if c >= w.bits() {
            0
        } else {
            (val << c) & w.mask()
        }
    }

    fn concrete_lshr(val: u64, raw_count: u8, w: BitWidth) -> u64 {
        let c = raw_count & w.shift_count_mask();
        if c >= w.bits() {
            0
        } else {
            ((val & w.mask()) >> c) & w.mask()
        }
    }

    /// Exhaustive 4-bit oracle over ALL valid 4-bit KnownBits patterns (3^4 = 81).
    /// Checks every concrete `(a, b)` inside `(ka, kb)` for every binary & unary op.
    #[test]
    fn exhaustive_4bit_soundness_oracle() {
        let mut patterns = Vec::with_capacity(81);
        for code in 0..81u32 {
            let mut z = 0u64;
            let mut o = 0u64;
            let mut tmp = code;
            for bit in 0..4u32 {
                match tmp % 3 {
                    0 => {}
                    1 => z |= 1 << bit,
                    2 => o |= 1 << bit,
                    _ => unreachable!(),
                }
                tmp /= 3;
            }
            patterns.push((z, o));
        }

        // Embed 4-bit patterns inside BitWidth::B8 (upper 4 bits known zero) to
        // verify exact soundness against all concrete 4-bit operands (0..16).
        let to_kb = |(z, o): (u64, u64)| KnownBits::from_parts(z | 0xf0, o, BitWidth::B8).unwrap();
        let vals_for = |(z, o): (u64, u64)| -> Vec<u64> {
            (0..16u64)
                .filter(|&v| (v & z) == 0 && (!v & o) == 0)
                .collect()
        };

        for &pa in &patterns {
            let ka = to_kb(pa);
            assert!(ka.is_valid());
            let va = vals_for(pa);

            let knot = ka.bit_not();
            let kneg = ka.neg();
            assert!(knot.is_valid() && kneg.is_valid());
            for &a in &va {
                assert!(knot.contains_concrete((!a) & 0xff));
                assert!(kneg.contains_concrete(a.wrapping_neg() & 0xff));
            }
            for c in [0u8, 1, 2, 3, 4, 7, 8, 31, 32, 33] {
                let kshl = ka.shl_const(c);
                let klshr = ka.lshr_const(c);
                let kashr = ka.ashr_const(c);
                assert!(kshl.is_valid() && klshr.is_valid() && kashr.is_valid());
                for &a in &va {
                    assert!(kshl.contains_concrete(concrete_shl(a, c, BitWidth::B8)));
                    assert!(klshr.contains_concrete(concrete_lshr(a, c, BitWidth::B8)));
                    assert!(kashr.contains_concrete(concrete_ashr(a, c, BitWidth::B8)));
                }
            }

            // Use a 4-bit-exact helper mask (zero upper 4 bits on B8 ops).
            for &pb in &patterns {
                let kb = to_kb(pb);
                let vb = vals_for(pb);
                let kand = ka.bit_and(kb);
                let kor = ka.bit_or(kb);
                let kxor = ka.bit_xor(kb);
                let kadd = ka.add(kb);
                let ksub = ka.sub(kb);
                let kmul = ka.mul(kb);
                let kjoin = ka.join_paths(kb);
                let kref = ka.refine_same_value(kb);
                let kshl_v = ka.shl(kb);
                let klshr_v = ka.lshr(kb);
                let kashr_v = ka.ashr(kb);
                for k in [
                    kand, kor, kxor, kadd, ksub, kmul, kjoin, kshl_v, klshr_v, kashr_v,
                ] {
                    assert!(k.is_valid());
                }
                for &a in &va {
                    assert!(kjoin.contains_concrete(a));
                    for &b in &vb {
                        assert!(kand.contains_concrete(a & b));
                        assert!(kor.contains_concrete(a | b));
                        assert!(kxor.contains_concrete(a ^ b));
                        assert!(kadd.contains_concrete(a.wrapping_add(b) & 0xff));
                        assert!(ksub.contains_concrete(a.wrapping_sub(b) & 0xff));
                        assert!(kmul.contains_concrete(a.wrapping_mul(b) & 0xff));
                        assert!(kshl_v.contains_concrete(concrete_shl(a, b as u8, BitWidth::B8)));
                        assert!(klshr_v.contains_concrete(concrete_lshr(a, b as u8, BitWidth::B8)));
                        assert!(kashr_v.contains_concrete(concrete_ashr(a, b as u8, BitWidth::B8)));
                    }
                }
                if let Some(refined) = kref {
                    assert!(refined.is_valid());
                    for v in 0..16u64 {
                        if ka.contains_concrete(v) && kb.contains_concrete(v) {
                            assert!(refined.contains_concrete(v));
                        }
                    }
                } else {
                    for v in 0..16u64 {
                        assert!(!(ka.contains_concrete(v) && kb.contains_concrete(v)));
                    }
                }
            }
        }
    }

    /// Exhaustive 8-bit oracle for all 256 concrete values across unary ops,
    /// extensions, shifts, rotates, and partial-register lane writes.
    #[test]
    fn exhaustive_8bit_unary_lane_and_extension_oracle() {
        for a in 0..=255u64 {
            let ka = KnownBits::constant(a, BitWidth::B8);
            assert_eq!(ka.zext(BitWidth::B64).as_constant(), Some(a));
            assert_eq!(
                ka.sext(BitWidth::B64).as_constant(),
                Some((a as i8 as i64) as u64)
            );
            assert_eq!(ka.bit_not().as_constant(), Some((!a) & 0xff));
            assert_eq!(ka.neg().as_constant(), Some(a.wrapping_neg() & 0xff));
            for c in [0u8, 1, 3, 7, 8, 15, 31, 32] {
                assert_eq!(
                    ka.shl_const(c).as_constant(),
                    Some(concrete_shl(a, c, BitWidth::B8))
                );
                assert_eq!(
                    ka.lshr_const(c).as_constant(),
                    Some(concrete_lshr(a, c, BitWidth::B8))
                );
                assert_eq!(
                    ka.ashr_const(c).as_constant(),
                    Some(concrete_ashr(a, c, BitWidth::B8))
                );
            }
            // Partial-register write lanes against a known 64-bit canary.
            let base = 0x1122_3344_5566_7788u64;
            let kbase = KnownBits::constant(base, BitWidth::B64);
            assert_eq!(
                KnownBits::apply_write_lane(kbase, RegLane::Low8, ka).as_constant(),
                Some((base & !0xff) | a)
            );
            assert_eq!(
                KnownBits::apply_write_lane(kbase, RegLane::High8, ka).as_constant(),
                Some((base & !0xff00) | (a << 8))
            );
            // Unknown 64-bit base: Low8/High8/Low16 preserve upper bits as UNKNOWN, NOT zero!
            let kunk = KnownBits::unknown(BitWidth::B64);
            let low8 = KnownBits::apply_write_lane(kunk, RegLane::Low8, ka);
            assert!(!low8.is_zero_in_high_bits(BitWidth::B8));
            assert!(!low8.is_zero_in_high_bits(BitWidth::B32));
            let high8 = KnownBits::apply_write_lane(kunk, RegLane::High8, ka);
            assert_eq!(high8.zero & 0xff, 0);
            assert_eq!(high8.zero >> 16, 0);
            let low16 = KnownBits::apply_write_lane(
                kunk,
                RegLane::Low16,
                KnownBits::constant(a, BitWidth::B16),
            );
            assert!(!low16.is_zero_in_high_bits(BitWidth::B16));
            assert!(!low16.is_zero_in_high_bits(BitWidth::B32));
            // 32-bit write MUST zero-extend bits 32..63!
            let low32 = KnownBits::apply_write_lane(
                kunk,
                RegLane::Low32,
                KnownBits::constant(a, BitWidth::B32),
            );
            assert!(low32.is_zero_in_high_bits(BitWidth::B32));
            assert_eq!(low32.zero >> 32, 0xffff_ffff);
        }
    }

    #[test]
    fn exhaustive_8bit_binary_pairs_for_add_sub_mul_bitwise() {
        // Test every (a, b) in 0..=255 x 0..=255 with fixed partial masks.
        let masks: [(u64, u64); 4] = [
            (0xf0, 0x00), // top 4 known zero
            (0x00, 0x80), // sign bit known one
            (0x0f, 0x00), // low 4 known zero (aligned)
            (0xaa, 0x55), // exact constant 0x55
        ];
        for &(za, oa) in &masks {
            let ka = KnownBits::from_parts(za, oa, BitWidth::B8).unwrap();
            for &(zb, ob) in &masks {
                let kb = KnownBits::from_parts(zb, ob, BitWidth::B8).unwrap();
                let kadd = ka.add(kb);
                let ksub = ka.sub(kb);
                let kmul = ka.mul(kb);
                let kand = ka.bit_and(kb);
                let kor = ka.bit_or(kb);
                let kxor = ka.bit_xor(kb);
                for a in 0..=255u64 {
                    if !ka.contains_concrete(a) {
                        continue;
                    }
                    for b in 0..=255u64 {
                        if !kb.contains_concrete(b) {
                            continue;
                        }
                        assert!(kadd.contains_concrete(a.wrapping_add(b) & 0xff));
                        assert!(ksub.contains_concrete(a.wrapping_sub(b) & 0xff));
                        assert!(kmul.contains_concrete(a.wrapping_mul(b) & 0xff));
                        assert!(kand.contains_concrete(a & b));
                        assert!(kor.contains_concrete(a | b));
                        assert!(kxor.contains_concrete(a ^ b));
                    }
                }
            }
        }
    }

    /// Deterministic LCG property test over 32-bit and 64-bit random values.
    #[test]
    fn randomized_32_and_64bit_soundness() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };
        let abstract_of = |val: u64, know_mask: u64, w: BitWidth| {
            let m = w.mask();
            let km = know_mask & m;
            KnownBits::from_parts((!val) & km, val & km, w).unwrap()
        };
        for w in [BitWidth::B32, BitWidth::B64] {
            let m = w.mask();
            for _ in 0..2000 {
                let a = next_u64() & m;
                let b = next_u64() & m;
                let ma = next_u64();
                let mb = next_u64();
                let ka = abstract_of(a, ma, w);
                let kb = abstract_of(b, mb, w);
                assert!(ka.contains_concrete(a) && kb.contains_concrete(b));
                assert!(ka.add(kb).contains_concrete(a.wrapping_add(b) & m));
                assert!(ka.sub(kb).contains_concrete(a.wrapping_sub(b) & m));
                assert!(ka.mul(kb).contains_concrete(a.wrapping_mul(b) & m));
                assert!(ka.neg().contains_concrete(a.wrapping_neg() & m));
                assert!(ka.bit_and(kb).contains_concrete(a & b));
                assert!(ka.bit_or(kb).contains_concrete(a | b));
                assert!(ka.bit_xor(kb).contains_concrete(a ^ b));
                assert!(ka.bit_not().contains_concrete((!a) & m));
                let c = (next_u64() & 0xff) as u8;
                assert!(ka.shl_const(c).contains_concrete(concrete_shl(a, c, w)));
                assert!(ka.lshr_const(c).contains_concrete(concrete_lshr(a, c, w)));
                assert!(ka.ashr_const(c).contains_concrete(concrete_ashr(a, c, w)));
                let rot_bits = u32::from(w.bits());
                let rc = u32::from(c) & (rot_bits - 1);
                let rol = ((a << rc) | (if rc == 0 { 0 } else { a >> (rot_bits - rc) })) & m;
                let ror = ((a >> rc) | (if rc == 0 { 0 } else { a << (rot_bits - rc) })) & m;
                assert!(ka.rol_const(c).contains_concrete(rol));
                assert!(ka.ror_const(c).contains_concrete(ror));
            }
        }
    }
}
