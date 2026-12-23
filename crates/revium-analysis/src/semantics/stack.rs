//! Path-sensitive little-endian words relative to an unchanged incoming RSP.
//! Offsets represent relative addresses, not an ABI or a local variable name.
use super::{Op, Slot};
// A terminal symbolic store is an effect, never a readable stack slot.
pub(super) const FIELD_WRITE: Slot = Slot(142);
pub(super) const COUNT: usize = 143;
pub(super) fn slot(offset: i32) -> Option<Slot> {
    (-128..=-4)
        .contains(&offset)
        .then(|| Slot((145 + offset) as u8))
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
    // A write to ESP also changes RSP. No tracked slot may survive it.
    // Unknown memory aliasing between file-relative reads and stack stores stops propagation.
    pub(super) fn accept(&mut self, op: Op<Slot>, dest: Option<Slot>, i: usize) -> bool {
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
            Op::Store32 { .. } | Op::Store64 { .. } | Op::StackRmw64 { .. }
        ) && dest.is_some_and(|s| s.0 > 16)
        {
            return false;
        }
        let mut valid = true;
        op.map(|s| {
            valid &= s.0 < 16
                || matches!(
                    op,
                    Op::Branch { .. }
                        | Op::CmpBranch { .. }
                        | Op::Reload { .. }
                        | Op::StackBinOp64 { .. }
                        | Op::Select32(..)
                        | Op::Select64(..)
                        | Op::SelectPred64 { .. }
                        | Op::SelectCmp64 { .. }
                        | Op::SetByte { .. }
                        | Op::SetByteCmp64 { .. }
                        | Op::BorrowMask64(..)
                );
            s
        });
        if !valid {
            return false;
        }
        match op {
            Op::Store32 { offset, .. } => {
                if self.moved || self.file || slot(offset).is_none() || dest != slot(offset) {
                    return false;
                }
                self.store_sized(offset, 4, i);
            }
            Op::Store64 { offset, .. } => {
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
            Op::StackInput { offset, width } => {
                return !self.file && !self.moved && offset >= -128 && offset <= -width.size();
            }
            Op::TableByte { .. } | Op::TableWord { .. } | Op::ReadLe32 { .. } => {
                self.file = true;
                return !self.wrote;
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
