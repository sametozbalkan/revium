use super::types::{ANALYSIS_VERSION, CallSummary, abi_name};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Reusable, dependency-tracked cache of `CallSummary` objects keyed by
/// `(snapshot_digest, abi, analysis_version)` and callee VA.
#[derive(Debug, Clone)]
pub struct SummaryStore {
    snapshot_digest: String,
    abi: String,
    analysis_version: u32,
    entries: BTreeMap<u64, CallSummary>,
    /// Reverse dependency map: callee VA -> set of dependent caller VAs.
    dependents: BTreeMap<u64, BTreeSet<u64>>,
}

impl SummaryStore {
    pub fn new(snapshot_digest: impl Into<String>, pe: bool) -> Self {
        Self {
            snapshot_digest: snapshot_digest.into(),
            abi: abi_name(pe).into(),
            analysis_version: ANALYSIS_VERSION,
            entries: BTreeMap::new(),
            dependents: BTreeMap::new(),
        }
    }

    pub fn abi(&self) -> &str {
        &self.abi
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, callee: u64) -> Option<&CallSummary> {
        self.entries.get(&callee)
    }

    pub fn entries(&self) -> &BTreeMap<u64, CallSummary> {
        &self.entries
    }

    /// Check whether the store matches the given snapshot digest, ABI, and
    /// analysis version without mutating or clearing cached entries.
    pub fn matches_context(&self, snapshot_digest: &str, pe: bool) -> bool {
        self.snapshot_digest == snapshot_digest
            && self.abi == abi_name(pe)
            && self.analysis_version == ANALYSIS_VERSION
    }

    /// Ensure the store matches the current immutable snapshot, ABI, and
    /// analysis version. Clears all cached summaries on any mismatch.
    pub fn ensure_context(&mut self, snapshot_digest: &str, pe: bool) -> bool {
        let abi = abi_name(pe);
        if self.snapshot_digest == snapshot_digest
            && self.abi == abi
            && self.analysis_version == ANALYSIS_VERSION
        {
            return true;
        }
        self.snapshot_digest = snapshot_digest.into();
        self.abi = abi.into();
        self.analysis_version = ANALYSIS_VERSION;
        self.entries.clear();
        self.dependents.clear();
        false
    }

    pub fn insert(&mut self, summary: CallSummary) {
        let callee = summary.callee;
        for &dep in &summary.dependencies {
            self.dependents.entry(dep).or_default().insert(callee);
        }
        self.entries.insert(callee, summary);
    }

    /// Transitively invalidate `callee` and every summary that depended on it.
    pub fn invalidate(&mut self, callee: u64) -> BTreeSet<u64> {
        let mut evicted = BTreeSet::new();
        let mut work = VecDeque::from([callee]);
        while let Some(va) = work.pop_front() {
            if !evicted.insert(va) {
                continue;
            }
            self.entries.remove(&va);
            if let Some(callers) = self.dependents.remove(&va) {
                for caller in callers {
                    work.push_back(caller);
                }
            }
        }
        for deps in self.dependents.values_mut() {
            deps.retain(|va| !evicted.contains(va));
        }
        evicted
    }
}
