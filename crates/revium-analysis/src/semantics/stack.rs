//! Path-sensitive little-endian words relative to an unchanged incoming RSP.
//! Offsets represent relative addresses, not an ABI or a local variable name.
use super::{Op, Slot};
// A terminal symbolic store is an effect, never a readable stack slot.
pub(super) const FIELD_WRITE: Slot = Slot(142);
/// First contiguous XMM register slot (`xmm0..=xmm15` occupy `143..=158`).
pub(super) const XMM_BASE: u8 = 143;
pub(super) const COUNT: usize = 159;
#[allow(dead_code)]
pub(super) fn xmm_slot(n: u8) -> Option<Slot> {
    (n < 16).then_some(Slot(XMM_BASE + n))
}
pub(super) fn is_xmm(s: Slot) -> bool {
    (XMM_BASE..XMM_BASE + 16).contains(&s.0)
}
pub(super) fn is_stack_slot(s: Slot) -> bool {
    (17..=141).contains(&s.0)
}
pub(super) fn slot(offset: i32) -> Option<Slot> {
    (-128..=-4)
        .contains(&offset)
        .then(|| Slot((145 + offset) as u8))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SlotTypeKind {
    Word32,
    Wide64,
    Float32,
    Float64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SlotAccess {
    pub offset: i32,
    pub width: i32,
    pub ty_kind: SlotTypeKind,
}

/// Extract normalized stack-slot range metadata for an `Op`, if any.
pub(super) fn stack_access_of<T: Copy>(op: Op<T>) -> Option<SlotAccess> {
    match op {
        Op::Store32 { offset, .. }
        | Op::StoreImm32 { offset, .. }
        | Op::StackRmw32 { offset, .. }
        | Op::StackRmwImm32 { offset, .. }
        | Op::StackBinOp32 { offset, .. } => Some(SlotAccess {
            offset,
            width: 4,
            ty_kind: SlotTypeKind::Word32,
        }),
        Op::Store64 { offset, .. }
        | Op::StoreImm64 { offset, .. }
        | Op::StackRmw64 { offset, .. }
        | Op::StackBinOp64 { offset, .. } => Some(SlotAccess {
            offset,
            width: 8,
            ty_kind: SlotTypeKind::Wide64,
        }),
        Op::FloatStoreStack { offset, double, .. }
        | Op::FloatReloadStack { offset, double, .. } => Some(SlotAccess {
            offset,
            width: if double { 8 } else { 4 },
            ty_kind: if double {
                SlotTypeKind::Float64
            } else {
                SlotTypeKind::Float32
            },
        }),
        Op::Reload { offset, width, .. }
        | Op::StackInput { offset, width }
        | Op::StackLoadBarrier { offset, width, .. } => Some(SlotAccess {
            offset,
            width: width.size(),
            ty_kind: if width == Width::Qword {
                SlotTypeKind::Wide64
            } else {
                SlotTypeKind::Word32
            },
        }),
        Op::ZeroFillStack16 { offset } => Some(SlotAccess {
            offset,
            width: 16,
            ty_kind: SlotTypeKind::Wide64,
        }),
        _ => None,
    }
}

/// True if two half-open byte intervals `[a.offset, a.offset + a.width)` and
/// `[b.offset, b.offset + b.width)` overlap.
fn overlaps(a: SlotAccess, b: SlotAccess) -> bool {
    let a0 = i64::from(a.offset);
    let a1 = a0 + i64::from(a.width);
    let b0 = i64::from(b.offset);
    let b1 = b0 + i64::from(b.width);
    a0 < b1 && b0 < a1
}

/// Compute the set of strictly promotable stack slots (`mem2reg`) for a region.
///
/// A slot is promotable ONLY when:
/// - `!escaped_all`
/// - if `escaped_min_offset` is `Some(min_off)`, then `offset + width <= min_off`
///   (disjoint non-escaped slot strictly below the lowest escaped stack address)
/// - `offset` maps to `Slot(17..=141)` and `offset + width <= 0` and `width <= 8`
/// - No `StackRmw64` (implicit read), `ZeroFillStack16`, or `FloatStoreStack` touches its bytes
/// - Every access overlapping its byte range has the exact same `(offset, width, ty_kind)`.
pub(super) fn promotable_slots<T: Copy>(
    ops: impl IntoIterator<Item = Op<T>>,
    escaped_all: bool,
    escaped_min_offset: Option<i32>,
) -> std::collections::BTreeMap<u8, SlotAccess> {
    let mut out = std::collections::BTreeMap::new();
    if escaped_all {
        return out;
    }
    let mut accesses = Vec::new();
    let mut banned = std::collections::BTreeSet::new();
    for op in ops {
        if let Some(acc) = stack_access_of(op) {
            if matches!(
                op,
                Op::StackRmw64 { .. }
                    | Op::ZeroFillStack16 { .. }
                    | Op::FloatStoreStack { .. }
                    | Op::StackLoadBarrier { .. }
            ) {
                banned.insert((acc.offset, acc.width));
            }
            // Reject narrow partial reloads/inputs (width < 4) from promotion.
            if acc.width < 4 {
                banned.insert((acc.offset, acc.width));
            }
            accesses.push(acc);
        }
    }
    for &a in &accesses {
        if a.width > 8
            || a.width < 4
            || banned.contains(&(a.offset, a.width))
            || i64::from(a.offset) + i64::from(a.width) > 0
            || escaped_min_offset.is_some_and(|min_off| {
                i64::from(a.offset) + i64::from(a.width) > i64::from(min_off)
            })
        {
            continue;
        }
        let Some(s) = slot(a.offset) else {
            continue;
        };
        if !is_stack_slot(s) {
            continue;
        }
        let conflict = accesses
            .iter()
            .any(|&b| overlaps(a, b) && (a != b || banned.contains(&(b.offset, b.width))));
        if !conflict {
            out.insert(s.0, a);
        }
    }
    out
}

/// Independent check for `Program::validate()`: verify a candidate stack slot `s`
/// is non-overlapping, uniform-width, and free of implicit-read RMW/16-byte ops.
#[allow(dead_code)]
pub(super) fn is_promotable_slot_in<T: Copy>(
    s: Slot,
    ops: &[Op<T>],
    escaped_all: bool,
    escaped_min_offset: Option<i32>,
) -> Option<SlotAccess> {
    if escaped_all || !is_stack_slot(s) {
        return None;
    }
    promotable_slots(ops.iter().copied(), escaped_all, escaped_min_offset)
        .get(&s.0)
        .copied()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Width {
    Word,
    Qword,
    U8,
    I8,
    U16,
    I16,
}
impl Width {
    pub(super) fn size(self) -> i32 {
        match self {
            Self::Word => 4,
            Self::Qword => 8,
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
        }
    }
    pub(super) fn operation(self) -> &'static str {
        match self {
            Self::Word => "read_u32",
            Self::Qword => "read_u64",
            Self::U8 => "zero_extend_u8",
            Self::I8 => "sign_extend_i8",
            Self::U16 => "zero_extend_u16",
            Self::I16 => "sign_extend_i16",
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Slots {
    entries: Vec<(i32, i32, usize)>,
    moved: bool,
    file: bool,
    wrote: bool,
    last_barrier_def: Option<usize>,
}
impl Slots {
    // A load needs the same definition along every path. A possible barrier
    // on even one path is sufficient to prevent forwarding.
    pub(super) fn merge<'a>(mut paths: impl Iterator<Item = &'a Self>) -> Self {
        let Some(first) = paths.next() else {
            return Self::default();
        };
        let mut shared = first.clone();
        for other in paths {
            shared.moved |= other.moved;
            shared.file |= other.file;
            shared.wrote |= other.wrote;
            shared.entries.retain(|entry| other.entries.contains(entry));
            if shared.last_barrier_def != other.last_barrier_def {
                shared.last_barrier_def = None;
            }
        }
        shared
    }
    fn store_sized(&mut self, offset: i32, width: i32, definition: usize) {
        let end = i64::from(offset) + i64::from(width);
        self.entries.retain(|&(start, sz, _)| {
            let s_end = i64::from(start) + i64::from(sz);
            s_end <= i64::from(offset) || i64::from(start) >= end
        });
        self.wrote = true;
        self.entries.push((offset, width, definition));
    }
    #[cfg(test)]
    fn store(&mut self, offset: i32, definition: usize) {
        self.store_sized(offset, 4, definition);
    }
    pub(super) fn is_clean(&self) -> bool {
        !self.moved && !self.file
    }
    pub(super) fn has_exact(&self, offset: i32, width: i32) -> bool {
        !self.moved
            && !self.file
            && self
                .entries
                .iter()
                .any(|&(base, sz, _)| base == offset && sz == width)
    }
    pub(super) fn seed_phi(&mut self, offset: i32, width: i32, definition: usize) {
        let end = i64::from(offset) + i64::from(width);
        self.entries.retain(|&(start, sz, _)| {
            let s_end = i64::from(start) + i64::from(sz);
            s_end <= i64::from(offset) || i64::from(start) >= end
        });
        self.entries.push((offset, width, definition));
    }
    pub(super) fn load(&self, offset: i32, width: Width) -> Option<(i32, usize)> {
        self.entries
            .iter()
            .copied()
            .find(|&(base, sz, _)| {
                let lane = i64::from(offset) - i64::from(base);
                lane >= 0 && lane + i64::from(width.size()) <= i64::from(sz)
            })
            .map(|(base, _, def)| (base, def))
    }
    pub(super) fn invalidate_all(&mut self) {
        self.entries.clear();
    }
    pub(super) fn invalidate_below(&mut self, limit: i64) {
        self.entries
            .retain(|&(start, _, _)| i64::from(start) >= limit);
    }
    /// Invalidate every tracked slot whose byte interval overlaps `[min_offset, 0)`
    /// (i.e. `start + width > min_offset`), preserving disjoint lower slots.
    pub(super) fn invalidate_from(&mut self, min_offset: i32) {
        self.entries
            .retain(|&(start, sz, _)| i64::from(start) + i64::from(sz) <= i64::from(min_offset));
    }
    pub(super) fn set_barrier_def(&mut self, def_id: usize) {
        self.last_barrier_def = Some(def_id);
    }
    pub(super) fn last_barrier_def(&self) -> Option<usize> {
        self.last_barrier_def
    }
    pub(super) fn invalidate_range(&mut self, offset: i32, width: i32) {
        let end = i64::from(offset) + i64::from(width);
        self.entries.retain(|&(start, sz, _)| {
            let s_end = i64::from(start) + i64::from(sz);
            s_end <= i64::from(offset) || i64::from(start) >= end
        });
    }
    // A write to ESP also changes RSP. No tracked slot may survive it.
    // Unknown memory aliasing between file-relative reads and stack stores stops propagation.
    pub(super) fn accept(&mut self, op: Op<Slot>, dest: Option<Slot>, i: usize) -> bool {
        self.accept_inner(op, dest, i, false)
    }

    /// Strict SSA acceptance for `Program` builders and `Program::validate()`:
    /// requires an exact 4-byte definition in `entries` for `StackRmw32`,
    /// `StackRmwImm32`, `StackBinOp32`, and stack-slot comparisons.
    pub(super) fn accept_ssa(&mut self, op: Op<Slot>, dest: Option<Slot>, i: usize) -> bool {
        self.accept_inner(op, dest, i, true)
    }

    fn accept_inner(
        &mut self,
        op: Op<Slot>,
        dest: Option<Slot>,
        i: usize,
        require_defined: bool,
    ) -> bool {
        if dest == Some(Slot(4)) {
            self.moved = true;
            self.entries.clear();
        }
        if let Op::WriteField64 {
            base,
            offset,
            source,
        } = op
        {
            return dest == Some(FIELD_WRITE)
                && matches!(base.0, 0..=3 | 5..=15)
                && source.0 < 16
                && offset <= 65528;
        }
        if let Op::WriteField32 {
            base,
            offset,
            source,
        } = op
        {
            return dest == Some(FIELD_WRITE)
                && matches!(base.0, 0..=3 | 5..=15)
                && source.0 < 16
                && offset <= 65532;
        }
        if let Op::FloatFieldStore {
            base,
            offset,
            source,
            double,
        } = op
        {
            let width = if double { 8 } else { 4 };
            return dest == Some(FIELD_WRITE)
                && matches!(base.0, 0..=3 | 5..=15)
                && is_xmm(source)
                && (-65_536..=(65_536 - width)).contains(&offset);
        }
        if let Op::WriteFieldSignedOff {
            base,
            offset,
            bits,
            src,
        } = op
        {
            return dest == Some(FIELD_WRITE)
                && matches!(base.0, 0..=3 | 5..=15)
                && src.0 < 16
                && (-65_536..=65_536).contains(&offset)
                && matches!(bits, 32 | 64);
        }
        if let Op::WriteRip32 { va, src } | Op::WriteRip64 { va, src } = op {
            return dest == Some(FIELD_WRITE) && va != 0 && src.0 < 16;
        }
        if let Op::ZeroFillField16 { base, offset } = op {
            return dest == Some(FIELD_WRITE)
                && matches!(base.0, 0..=3 | 5..=15)
                && (-65_536..=65_520).contains(&offset);
        }
        if matches!(
            op,
            Op::FieldWriteNarrow { .. }
                | Op::FieldWriteImm { .. }
                | Op::FieldRmw { .. }
                | Op::IndexedStore { .. }
                | Op::PushArg { .. }
        ) {
            return dest == Some(FIELD_WRITE);
        }
        if !matches!(
            op,
            Op::Store32 { .. }
                | Op::Store64 { .. }
                | Op::StoreImm32 { .. }
                | Op::StoreImm64 { .. }
                | Op::StackRmw32 { .. }
                | Op::StackRmwImm32 { .. }
                | Op::StackRmw64 { .. }
                | Op::FloatStoreStack { .. }
                | Op::ZeroFillStack16 { .. }
        ) && dest.is_some_and(|s| s.0 > 16 && !is_xmm(s))
        {
            return false;
        }
        let xmm_dest_op = matches!(
            op,
            Op::FloatCopy32(..)
                | Op::FloatCopy64(..)
                | Op::FloatZero32
                | Op::FloatZero64
                | Op::FloatConst32 { .. }
                | Op::FloatConst64 { .. }
                | Op::FloatBin32(..)
                | Op::FloatBin64(..)
                | Op::FloatBinConst32 { .. }
                | Op::FloatBinConst64 { .. }
                | Op::FloatFieldLoad { .. }
                | Op::FloatBinField { .. }
                | Op::FloatReloadStack { .. }
                | Op::FloatFromInt { .. }
                | Op::FloatConvert { .. }
        );
        if xmm_dest_op {
            if !dest.is_some_and(is_xmm) {
                return false;
            }
        } else if matches!(op, Op::AbiCall { .. } | Op::StackInput { .. }) {
            if !dest.is_some_and(|d| d.0 < 16 || is_xmm(d)) {
                return false;
            }
        } else if matches!(op, Op::StackAddr { .. } | Op::StackLoadBarrier { .. }) {
            // M3: StackAddr and StackLoadBarrier target GPRs only (never RSP or XMM).
            if !dest.is_some_and(|d| d.0 < 16 && d.0 != 4) {
                return false;
            }
        } else if dest.is_some_and(is_xmm) {
            return false;
        }
        let stack_cmp_ok = |s: Slot| {
            is_stack_slot(s)
                && matches!(
                    op,
                    Op::EqualImmediate(..)
                        | Op::Equal32(..)
                        | Op::SignedLtImmediate(..)
                        | Op::SignedLeImmediate(..)
                        | Op::UnsignedLtImmediate(..)
                        | Op::UnsignedLeImmediate(..)
                        | Op::SignedLt32(..)
                        | Op::SignedLe32(..)
                        | Op::UnsignedLt32(..)
                        | Op::UnsignedLe32(..)
                        | Op::Test32(..)
                        | Op::TestImm32(..)
                        | Op::SubSignLtZero32(..)
                )
        };
        let mut valid = true;
        op.map(|s| {
            valid &= s.0 < 16
                || stack_cmp_ok(s)
                || matches!(
                    op,
                    Op::Branch { .. }
                        | Op::CmpBranch { .. }
                        | Op::CarryBranch { .. }
                        | Op::FloatCmpBranch { .. }
                        | Op::Reload { .. }
                        | Op::FloatReloadStack { .. }
                        | Op::StackBinOp64 { .. }
                        | Op::StackRmw32 { .. }
                        | Op::StackRmwImm32 { .. }
                        | Op::StackBinOp32 { .. }
                        | Op::Select32(..)
                        | Op::Select64(..)
                        | Op::SelectPred32 { .. }
                        | Op::SelectPredCmp32 { .. }
                        | Op::SelectCmp32 { .. }
                        | Op::SelectPred64 { .. }
                        | Op::SelectCmp64 { .. }
                        | Op::SetByte { .. }
                        | Op::SetByteCmp64 { .. }
                        | Op::BorrowMask64(..)
                )
                || (is_xmm(s)
                    && matches!(
                        op,
                        Op::FloatCopy32(..)
                            | Op::FloatCopy64(..)
                            | Op::FloatBin32(..)
                            | Op::FloatBin64(..)
                            | Op::FloatBinConst32 { .. }
                            | Op::FloatBinConst64 { .. }
                            | Op::FloatBinField { .. }
                            | Op::FloatStoreStack { .. }
                            | Op::FloatTruncToInt { .. }
                            | Op::FloatConvert { .. }
                            | Op::FloatCmp32 { .. }
                            | Op::FloatCmp64 { .. }
                            | Op::FloatCmpConst32 { .. }
                            | Op::FloatCmpConst64 { .. }
                            | Op::AbiCall { .. }
                    ));
            s
        });
        if !valid {
            return false;
        }
        match op {
            Op::Store32 { offset, .. } | Op::StoreImm32 { offset, .. } => {
                if self.moved || self.file || slot(offset).is_none() || dest != slot(offset) {
                    return false;
                }
                self.store_sized(offset, 4, i);
            }
            Op::StackRmw32 { offset, prev, .. } | Op::StackRmwImm32 { offset, prev, .. } => {
                if self.moved
                    || self.file
                    || slot(offset).is_none()
                    || dest != slot(offset)
                    || prev != slot(offset).unwrap()
                    || (require_defined && !self.has_exact(offset, 4))
                    || self.entries.iter().any(|&(b, sz, _)| {
                        let end = i64::from(offset) + 4;
                        let bend = i64::from(b) + i64::from(sz);
                        b < end as i32 && offset < bend as i32 && (b != offset || sz != 4)
                    })
                {
                    return false;
                }
                self.store_sized(offset, 4, i);
            }
            Op::ZeroFillStack16 { offset } => {
                if self.moved
                    || self.file
                    || offset > -16
                    || slot(offset).is_none()
                    || dest != slot(offset)
                {
                    return false;
                }
                self.store_sized(offset, 16, i);
            }
            Op::Store64 { offset, .. } | Op::StoreImm64 { offset, .. } => {
                if self.moved
                    || self.file
                    || offset > -8
                    || slot(offset).is_none()
                    || dest != slot(offset)
                {
                    return false;
                }
                self.store_sized(offset, 8, i);
            }
            Op::StackAddr { offset } => {
                return !self.moved && !self.file && (-65_472..=-1).contains(&offset);
            }
            Op::StackLoadBarrier { offset, width, .. } => {
                return !self.moved && !self.file && offset >= -128 && offset <= -width.size();
            }
            Op::FloatStoreStack {
                offset,
                source,
                double,
            } => {
                let width = if double { 8 } else { 4 };
                if self.moved
                    || self.file
                    || !is_xmm(source)
                    || offset > -width
                    || slot(offset).is_none()
                    || dest != slot(offset)
                {
                    return false;
                }
                self.store_sized(offset, width, i);
            }
            Op::StackRmw64 { offset, .. } => {
                if self.moved
                    || self.file
                    || offset > -8
                    || slot(offset).is_none()
                    || dest != slot(offset)
                {
                    return false;
                }
                self.store_sized(offset, 8, i);
            }
            Op::Reload {
                offset,
                base,
                source,
                width,
            } => {
                return !self.moved
                    && self
                        .load(offset, width)
                        .is_some_and(|(b, _)| b == base && slot(b) == Some(source));
            }
            Op::FloatReloadStack {
                offset,
                base,
                source,
                double,
            } => {
                let width = if double { Width::Qword } else { Width::Word };
                return !self.moved
                    && self
                        .load(offset, width)
                        .is_some_and(|(b, _)| b == base && slot(b) == Some(source));
            }
            Op::StackBinOp64 {
                offset,
                base,
                source,
                ..
            } => {
                return !self.moved
                    && self
                        .load(offset, Width::Qword)
                        .is_some_and(|(b, _)| b == base && slot(b) == Some(source));
            }
            Op::StackBinOp32 { offset, source, .. } => {
                return !self.moved
                    && !self.file
                    && slot(offset) == Some(source)
                    && (!require_defined || self.has_exact(offset, 4))
                    && !self.entries.iter().any(|&(b, sz, _)| {
                        let end = i64::from(offset) + 4;
                        let bend = i64::from(b) + i64::from(sz);
                        b < end as i32 && offset < bend as i32 && (b != offset || sz != 4)
                    });
            }
            Op::EqualImmediate(..)
            | Op::Equal32(..)
            | Op::SignedLtImmediate(..)
            | Op::SignedLeImmediate(..)
            | Op::UnsignedLtImmediate(..)
            | Op::UnsignedLeImmediate(..)
            | Op::SignedLt32(..)
            | Op::SignedLe32(..)
            | Op::UnsignedLt32(..)
            | Op::UnsignedLe32(..)
            | Op::Test32(..)
            | Op::TestImm32(..)
            | Op::SubSignLtZero32(..) => {
                let mut ok = true;
                op.map(|s| {
                    if is_stack_slot(s) {
                        let offset = i32::from(s.0) - 145;
                        ok &= !self.moved
                            && !self.file
                            && (!require_defined || self.has_exact(offset, 4))
                            && !self.entries.iter().any(|&(b, sz, _)| {
                                let end = i64::from(offset) + 4;
                                let bend = i64::from(b) + i64::from(sz);
                                b < end as i32 && offset < bend as i32 && (b != offset || sz != 4)
                            });
                    }
                    s
                });
                return ok;
            }
            Op::StackInput { offset, width } => {
                return !self.file && !self.moved && offset >= -128 && offset <= -width.size();
            }
            Op::TableByte { .. }
            | Op::TableByte16 { .. }
            | Op::TableWord { .. }
            | Op::TableWord4 { .. }
            | Op::ReadLe32 { .. } => {
                self.file = true;
                return !self.wrote;
            }
            Op::FloatCopy32(s)
            | Op::FloatCopy64(s)
            | Op::FloatTruncToInt { src: s, .. }
            | Op::FloatConvert { src: s, .. } => {
                return is_xmm(s);
            }
            Op::FloatBin32(_, a, b)
            | Op::FloatBin64(_, a, b)
            | Op::FloatCmp32 { lhs: a, rhs: b, .. }
            | Op::FloatCmp64 { lhs: a, rhs: b, .. } => {
                return is_xmm(a) && is_xmm(b);
            }
            Op::FloatBinConst32 { lhs, .. }
            | Op::FloatBinConst64 { lhs, .. }
            | Op::FloatCmpConst32 { lhs, .. }
            | Op::FloatCmpConst64 { lhs, .. } => {
                return is_xmm(lhs);
            }
            Op::FloatFieldLoad {
                base,
                offset,
                double,
            } => {
                let width = if double { 8 } else { 4 };
                return matches!(base.0, 0..=3 | 5..=15)
                    && (-65_536..=(65_536 - width)).contains(&offset);
            }
            Op::FloatBinField {
                lhs,
                base,
                offset,
                double,
                ..
            } => {
                let width = if double { 8 } else { 4 };
                return is_xmm(lhs)
                    && matches!(base.0, 0..=3 | 5..=15)
                    && (-65_536..=(65_536 - width)).contains(&offset);
            }
            Op::FloatFromInt { src, .. } => {
                return src.0 < 16;
            }
            Op::FloatConst32 { .. } | Op::FloatConst64 { .. } => {
                return true;
            }
            _ => (),
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_overlap_invalidates() {
        let mut s = Slots::default();
        s.store(0, 1);
        s.store(2, 2);
        assert_eq!(s.load(0, Width::Word).map(|(_, i)| i), None);
        assert_eq!(s.load(2, Width::Word).map(|(_, i)| i), Some(2));
    }
    #[test]
    fn extreme_offsets() {
        let mut s = Slots::default();
        s.store(i32::MAX, 7);
        s.store(i32::MAX - 2, 9);
        assert_eq!(s.load(i32::MAX, Width::Word).map(|(_, i)| i), None);
        assert_eq!(s.load(i32::MAX - 2, Width::Word).map(|(_, i)| i), Some(9));
        s.store(i32::MIN, 8);
        assert_eq!(s.load(i32::MIN, Width::Word).map(|(_, i)| i), Some(8));
    }
}
