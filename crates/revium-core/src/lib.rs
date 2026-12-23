//! Link-time virtual addresses are distinct from positions in the input file.

pub mod source;
pub use source::{ByteSource, MAX_BOUNDED_READ, MAX_LARGE_FILE, OwnedSource, SliceSource};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileOffset(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Va(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backing {
    File(FileOffset),
    ZeroFill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution<T> {
    Unmapped,
    Unique(T),
    Ambiguous,
}

/// Never pick the first of multiple matching segments, even for identical bytes.
pub fn resolve<T>(mut candidates: impl Iterator<Item = T>) -> Resolution<T> {
    match (candidates.next(), candidates.next()) {
        (None, _) => Resolution::Unmapped,
        (Some(item), None) => Resolution::Unique(item),
        (Some(_), Some(_)) => Resolution::Ambiguous,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    file: FileOffset,
    va: Va,
    stored: u64,
    mapped: u64,
}

impl Mapping {
    pub fn new(file: FileOffset, va: Va, stored: u64, mapped: u64, input_len: u64) -> Option<Self> {
        if stored > mapped || file.0.checked_add(stored)? > input_len {
            return None;
        }
        va.0.checked_add(mapped)?;
        Some(Self {
            file,
            va,
            stored,
            mapped,
        })
    }

    pub fn file_start(&self) -> FileOffset {
        self.file
    }
    pub fn va_start(&self) -> Va {
        self.va
    }
    pub fn file_size(&self) -> u64 {
        self.stored
    }
    pub fn memory_size(&self) -> u64 {
        self.mapped
    }

    pub fn backing(&self, address: Va) -> Option<Backing> {
        let offset = address.0.checked_sub(self.va.0)?;
        if offset >= self.mapped {
            return None;
        }
        if offset >= self.stored {
            return Some(Backing::ZeroFill);
        }
        Some(Backing::File(FileOffset(self.file.0 + offset)))
    }

    pub fn address(&self, file: FileOffset) -> Option<Va> {
        let delta = file.0.checked_sub(self.file.0)?;
        (delta < self.stored).then(|| Va(self.va.0 + delta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_open_ranges_round_trip_only_materialized_bytes() {
        let m = Mapping::new(FileOffset(17), Va(1000), 16, 32, 100).unwrap();
        for i in 0..16 {
            assert_eq!(m.address(FileOffset(17 + i)), Some(Va(1000 + i)));
            assert_eq!(
                m.backing(Va(1000 + i)),
                Some(Backing::File(FileOffset(17 + i)))
            );
        }
        assert_eq!(m.backing(Va(999)), None);
        assert_eq!(m.backing(Va(1016)), Some(Backing::ZeroFill));
        assert_eq!(m.backing(Va(1031)), Some(Backing::ZeroFill));
        assert_eq!(m.backing(Va(1032)), None);
        assert_eq!(m.address(FileOffset(33)), None);
        assert_eq!(m.address(FileOffset(16)), None);
    }

    #[test]
    fn rejects_impossible_or_wrapping_extents() {
        for (offset, va, size, length, input) in [
            (0, 0, 2, 1, 3),
            (1, 0, 1, 1, 1),
            (u64::MAX, 0, 1, 1, u64::MAX),
            (0, u64::MAX, 0, 1, 0),
        ] {
            assert!(Mapping::new(FileOffset(offset), Va(va), size, length, input).is_none());
        }
    }

    #[test]
    fn equal_candidates_still_mean_ambiguous_ownership() {
        assert_eq!(resolve([Va(1), Va(1)].into_iter()), Resolution::Ambiguous);
    }
}
