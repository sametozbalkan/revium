use revium_analysis::semantics::ANALYSIS_VERSION;
use std::collections::VecDeque;

const MAX_ENTRIES: usize = 8;
const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Key {
    snapshot: String,
    pub(super) root: u64,
    local: bool,
    version: u32,
}

impl Key {
    #[cfg(test)]
    pub(super) fn new(snapshot: &str, root: u64) -> Self {
        Self::with_mode(snapshot, root, false)
    }

    pub(super) fn with_mode(snapshot: &str, root: u64, local: bool) -> Self {
        Self {
            snapshot: snapshot.into(),
            root,
            local,
            version: ANALYSIS_VERSION,
        }
    }

    pub(super) fn is_current(&self, snapshot: &str) -> bool {
        self.snapshot == snapshot && self.version == ANALYSIS_VERSION
    }
}

/// In-memory worker replies in least-to-most-recently-used order.
#[derive(Default)]
pub(super) struct Cache {
    entries: VecDeque<(Key, Box<[u8]>)>,
    bytes: usize,
}

impl Cache {
    pub(super) fn roots(&self, snapshot: &str) -> Vec<u64> {
        self.entries
            .iter()
            .filter(|(key, _)| key.is_current(snapshot))
            .map(|(key, _)| key.root)
            .collect()
    }
    // Transfer the payload to the analysis thread without an extra copy. A
    // checked payload comes back through insert. A rejected one stays evicted.
    pub(super) fn take(&mut self, key: &Key) -> Option<Box<[u8]>> {
        let index = self.entries.iter().position(|(entry, _)| entry == key)?;
        let (_, raw) = self.entries.remove(index).unwrap();
        self.bytes -= raw.len();
        Some(raw)
    }

    pub(super) fn insert(&mut self, key: Key, raw: Box<[u8]>) {
        self.take(&key);
        if raw.len() > MAX_REPORT_BYTES {
            return;
        }
        while self.entries.len() >= MAX_ENTRIES || self.bytes + raw.len() > MAX_REPORT_BYTES {
            let (_, evicted) = self.entries.pop_front().unwrap();
            self.bytes -= evicted.len();
        }
        self.bytes += raw.len();
        self.entries.push_back((key, raw));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_requires_the_snapshot_root_and_analysis_version() {
        let mut cache = Cache::default();
        let mut old = Key::new("same", 10);
        old.version -= 1;
        assert!(!old.is_current("same"));
        cache.insert(old, vec![1].into_boxed_slice());
        assert!(cache.take(&Key::new("same", 10)).is_none());

        cache.insert(Key::new("same", 10), vec![2].into_boxed_slice());
        assert!(cache.take(&Key::new("same", 11)).is_none());
        assert!(cache.take(&Key::new("different", 10)).is_none());
        assert_eq!(&*cache.take(&Key::new("same", 10)).unwrap(), &[2]);
    }

    #[test]
    fn entry_and_byte_budgets_evict_the_oldest_entries() {
        let key = |root| Key::new("snapshot", root);
        let mut cache = Cache::default();
        for root in 0..MAX_ENTRIES as u64 {
            cache.insert(key(root), vec![root as u8].into_boxed_slice());
        }
        let used_again = cache.take(&key(0)).unwrap();
        cache.insert(key(0), used_again);
        cache.insert(key(9), vec![9].into_boxed_slice());
        assert!(cache.take(&key(1)).is_none());
        assert!(cache.take(&key(0)).is_some());
        assert_eq!(cache.bytes, MAX_ENTRIES - 1);

        cache.insert(key(10), vec![0; MAX_REPORT_BYTES].into_boxed_slice());
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.bytes, MAX_REPORT_BYTES);
        cache.insert(key(11), vec![0; MAX_REPORT_BYTES + 1].into_boxed_slice());
        assert!(cache.take(&key(11)).is_none());
        assert!(cache.take(&key(10)).is_some());
        assert_eq!(cache.bytes, 0);
    }
}
