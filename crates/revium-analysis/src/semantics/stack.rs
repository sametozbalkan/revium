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
    U8,
    I8,
    U16,
    I16,
}
impl Width {
    pub(super) fn size(self) -> i32 {
        match self {
            Self::Word => 4,
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
        }
    }
    pub(super) fn operation(self) -> &'static str {
        match self {
            Self::Word => "read_u32",
            Self::U8 => "zero_extend_u8",
            Self::I8 => "sign_extend_i8",
            Self::U16 => "zero_extend_u16",
            Self::I16 => "sign_extend_i16",
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Slots {
    entries: Vec<(i32, usize)>,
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
    fn store(&mut self, offset: i32, definition: usize) {
        self.entries
            .retain(|&(start, _)| start.abs_diff(offset) >= 4);
        self.wrote = true;
        self.entries.push((offset, definition));
    }
    pub(super) fn load(&self, offset: i32, width: Width) -> Option<(i32, usize)> {
        self.entries.iter().copied().find(|(base, _)| {
            let lane = i64::from(offset) - i64::from(*base);
            lane >= 0 && lane + i64::from(width.size()) <= 4
        })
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
                && matches!(base.0,0..=3|6..=15)
                && source.0 < 16
                && offset <= 4088;
        }
        if let Op::WriteField32 {
            base,
            offset,
            source,
        } = op
        {
            return dest == Some(FIELD_WRITE)
                && matches!(base.0,0..=3|6..=15)
                && source.0 < 16
                && offset <= 4092;
        }
        if !matches!(op, Op::Store32 { .. }) && dest.is_some_and(|s| s.0 > 16) {
            return false;
        }
        let mut valid = true;
        op.map(|s| {
            valid &= s.0 < 16
                || matches!(
                    op,
                    Op::Branch { .. } | Op::Reload { .. } | Op::Select32(..) | Op::Select64(..)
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
                self.store(offset, i);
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
