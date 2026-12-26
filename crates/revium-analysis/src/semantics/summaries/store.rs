use super::types::{ANALYSIS_VERSION, CallSummary, abi_name};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Key for top-level (`depth == 0`, empty `visiting` and `query_budget_used`)
/// caller-independent summary lookups, including `Recursive` and
/// `BudgetExhausted` outcomes.
pub(crate) type RootSummaryKey = (u64, usize, usize, usize, usize);

/// Cached caller-independent summary entry paired with its subtree call height
/// so cache hits can enforce caller-specific `max_depth` identically to isolated runs.
#[derive(Debug, Clone)]
pub(crate) struct CachedSummaryEntry {
    pub(crate) summary: CallSummary,
    pub(crate) subtree_depth: usize,
}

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
    /// Budget-keyed, order-independent cache entries: `(callee_va, max_blocks, max_lines)`.
    budget_entries: BTreeMap<(u64, usize, usize), CachedSummaryEntry>,
    budget_order: VecDeque<(u64, usize, usize)>,
    /// Strictly top-level-only cache entries (`depth == 0`, empty `visiting`,
    /// empty `query_budget_used`), safe even for `Recursive`/`BudgetExhausted`.
    root_entries: BTreeMap<RootSummaryKey, CallSummary>,
    root_order: VecDeque<RootSummaryKey>,
    max_budget_entries: Option<usize>,
}

impl SummaryStore {
    pub fn new(snapshot_digest: impl Into<String>, pe: bool) -> Self {
        Self {
            snapshot_digest: snapshot_digest.into(),
            abi: abi_name(pe).into(),
            analysis_version: ANALYSIS_VERSION,
            entries: BTreeMap::new(),
            dependents: BTreeMap::new(),
            budget_entries: BTreeMap::new(),
            budget_order: VecDeque::new(),
            root_entries: BTreeMap::new(),
            root_order: VecDeque::new(),
            max_budget_entries: None,
        }
    }

    pub(crate) fn with_max_entries(
        snapshot_digest: impl Into<String>,
        pe: bool,
        max_entries: usize,
    ) -> Self {
        let mut store = Self::new(snapshot_digest, pe);
        store.max_budget_entries = Some(max_entries);
        store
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

    pub(crate) fn get_budgeted(
        &self,
        callee: u64,
        max_blocks: usize,
        max_lines: usize,
    ) -> Option<&CachedSummaryEntry> {
        self.budget_entries.get(&(callee, max_blocks, max_lines))
    }

    /// Insert a caller-independent, cycle-free summary under its `(callee, max_blocks, max_lines)`
    /// budget key. Enforces `max_budget_entries` with FIFO eviction; returns number of evictions.
    pub(crate) fn insert_budgeted(
        &mut self,
        max_blocks: usize,
        max_lines: usize,
        summary: CallSummary,
        subtree_depth: usize,
    ) -> usize {
        if self.max_budget_entries == Some(0) {
            return 0;
        }
        let key = (summary.callee, max_blocks, max_lines);
        let mut evictions = 0usize;
        if !self.budget_entries.contains_key(&key) {
            if let Some(cap) = self.max_budget_entries {
                while self.budget_entries.len() >= cap {
                    let Some(oldest) = self.budget_order.pop_front() else {
                        break;
                    };
                    if self.budget_entries.remove(&oldest).is_some() {
                        evictions += 1;
                    }
                }
            }
            self.budget_order.push_back(key);
        }
        let callee = summary.callee;
        for &dep in &summary.dependencies {
            self.dependents.entry(dep).or_default().insert(callee);
        }
        self.budget_entries.insert(
            key,
            CachedSummaryEntry {
                summary,
                subtree_depth,
            },
        );
        evictions
    }

    pub(crate) fn get_root(&self, key: RootSummaryKey) -> Option<&CallSummary> {
        self.root_entries.get(&key)
    }

    /// Insert a top-level-only caller-independent summary (including `Recursive`
    /// and `BudgetExhausted` outcomes). Enforces `max_budget_entries` with FIFO
    /// eviction; returns number of evictions.
    pub(crate) fn insert_root(&mut self, key: RootSummaryKey, summary: CallSummary) -> usize {
        if self.max_budget_entries == Some(0) {
            return 0;
        }
        let mut evictions = 0usize;
        if !self.root_entries.contains_key(&key) {
            if let Some(cap) = self.max_budget_entries {
                while self.root_entries.len() >= cap {
                    let Some(oldest) = self.root_order.pop_front() else {
                        break;
                    };
                    if self.root_entries.remove(&oldest).is_some() {
                        evictions += 1;
                    }
                }
            }
            self.root_order.push_back(key);
        }
        let callee = summary.callee;
        for &dep in &summary.dependencies {
            self.dependents.entry(dep).or_default().insert(callee);
        }
        self.root_entries.insert(key, summary);
        evictions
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
        self.budget_entries.clear();
        self.budget_order.clear();
        self.root_entries.clear();
        self.root_order.clear();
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
        self.budget_entries
            .retain(|&(va, _, _), _| !evicted.contains(&va));
        self.budget_order
            .retain(|&(va, _, _)| !evicted.contains(&va));
        self.root_entries
            .retain(|&(va, _, _, _, _), _| !evicted.contains(&va));
        self.root_order
            .retain(|&(va, _, _, _, _)| !evicted.contains(&va));
        evicted
    }
}

/// Atomic per-entry staging overlay over an immutable shared [`SummaryStore`].
///
/// New caller-independent summaries are written ONLY to `staged` and committed
/// to the parent store only after the batch entry finishes without error,
/// timeout, cancellation, or panic.
pub(crate) struct StagedSummaryCache<'b> {
    base: Option<&'b SummaryStore>,
    legacy_base: Option<&'b SummaryStore>,
    staged: BTreeMap<(u64, usize, usize), CachedSummaryEntry>,
    staged_root: BTreeMap<RootSummaryKey, CallSummary>,
    pub(crate) hits: usize,
    pub(crate) misses: usize,
}

impl<'b> StagedSummaryCache<'b> {
    pub(crate) fn new(base: Option<&'b SummaryStore>) -> Self {
        Self {
            base,
            legacy_base: None,
            staged: BTreeMap::new(),
            staged_root: BTreeMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    /// Overlay for classic `summarize_callee` / `analyze_interprocedural_with_store`
    /// so nested callees continue reusing existing `store.entries()`.
    pub(crate) fn new_legacy(legacy_base: &'b SummaryStore) -> Self {
        Self {
            base: None,
            legacy_base: Some(legacy_base),
            staged: BTreeMap::new(),
            staged_root: BTreeMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    pub(crate) fn peek_root_with_source(&self, key: RootSummaryKey) -> Option<(CallSummary, bool)> {
        if let Some(summary) = self.staged_root.get(&key) {
            return Some((summary.clone(), false));
        }
        if let Some(base) = self.base
            && let Some(summary) = base.get_root(key)
        {
            return Some((summary.clone(), true));
        }
        None
    }

    pub(crate) fn insert_root(&mut self, key: RootSummaryKey, summary: CallSummary) {
        self.staged_root.insert(key, summary);
    }

    /// Peek a summary without altering `hits`/`misses`, also reporting whether
    /// it came from the immutable parent `base` store (for accurate hit/miss telemetry).
    pub(crate) fn peek_with_source(
        &self,
        callee: u64,
        max_blocks: usize,
        max_lines: usize,
    ) -> Option<(CachedSummaryEntry, bool)> {
        let key = (callee, max_blocks, max_lines);
        if let Some(entry) = self.staged.get(&key) {
            return Some((entry.clone(), false));
        }
        if let Some(base) = self.base
            && let Some(entry) = base.get_budgeted(callee, max_blocks, max_lines)
        {
            return Some((entry.clone(), true));
        }
        if let Some(legacy) = self.legacy_base
            && let Some(summary) = legacy.get(callee)
        {
            return Some((
                CachedSummaryEntry {
                    summary: summary.clone(),
                    subtree_depth: 0,
                },
                false,
            ));
        }
        None
    }

    pub(crate) fn record_hit(&mut self) {
        if self.base.is_some() {
            self.hits += 1;
        }
    }

    pub(crate) fn record_miss(&mut self) {
        if self.base.is_some() {
            self.misses += 1;
        }
    }

    /// Read a summary without altering `hits`/`misses` telemetry.
    pub(crate) fn peek(
        &self,
        callee: u64,
        max_blocks: usize,
        max_lines: usize,
    ) -> Option<CachedSummaryEntry> {
        self.peek_with_source(callee, max_blocks, max_lines)
            .map(|(entry, _)| entry)
    }

    pub(crate) fn is_legacy(&self) -> bool {
        self.legacy_base.is_some()
    }

    pub(crate) fn insert(
        &mut self,
        max_blocks: usize,
        max_lines: usize,
        summary: CallSummary,
        subtree_depth: usize,
    ) {
        let key = (summary.callee, max_blocks, max_lines);
        self.staged.insert(
            key,
            CachedSummaryEntry {
                summary,
                subtree_depth,
            },
        );
    }

    pub(crate) fn into_staged(
        self,
    ) -> (
        BTreeMap<(u64, usize, usize), CachedSummaryEntry>,
        usize,
        usize,
    ) {
        (self.staged, self.hits, self.misses)
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn into_staged_all(
        self,
    ) -> (
        BTreeMap<(u64, usize, usize), CachedSummaryEntry>,
        BTreeMap<RootSummaryKey, CallSummary>,
        usize,
        usize,
    ) {
        (self.staged, self.staged_root, self.hits, self.misses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantics::summaries::types::SummaryMemory;
    use crate::semantics::summaries::types::SummaryStatus;

    #[test]
    fn s1_invalidate_removes_dependent_callers_from_budget_entries() {
        let mut store = SummaryStore::with_max_entries("snap", false, 16);
        let leaf = CallSummary {
            callee: 0x1000,
            abi: "sysv_amd64".into(),
            analysis_version: ANALYSIS_VERSION,
            status: SummaryStatus::Verified,
            reason: None,
            inputs: Vec::new(),
            return_value: None,
            clobbered_regs: Vec::new(),
            preserved_regs: Vec::new(),
            clobbers_flags: false,
            memory: SummaryMemory::none(),
            rsp_delta: Some(0),
            nested_calls: Vec::new(),
            dependencies: Vec::new(),
            opaque_barriers: 0,
            source_spans: Vec::new(),
        };
        let mut caller = leaf.clone();
        caller.callee = 0x2000;
        caller.nested_calls = vec![0x1000];
        caller.dependencies = vec![0x1000];

        store.insert_budgeted(64, 256, leaf, 0);
        store.insert_budgeted(64, 256, caller, 1);
        assert!(store.get_budgeted(0x1000, 64, 256).is_some());
        assert!(store.get_budgeted(0x2000, 64, 256).is_some());

        let evicted = store.invalidate(0x1000);
        assert!(evicted.contains(&0x1000));
        assert!(evicted.contains(&0x2000));
        assert!(store.get_budgeted(0x1000, 64, 256).is_none());
        assert!(store.get_budgeted(0x2000, 64, 256).is_none());
    }

    #[test]
    fn root_entries_invalidate_evicts_dependent_recursive_and_budget_entries() {
        let mut store = SummaryStore::with_max_entries("snap", false, 16);
        let rec = CallSummary::conservative(
            0x3000,
            "sysv_amd64",
            SummaryStatus::Recursive,
            "cycle",
            vec![0x3000],
            vec![0x3001],
            vec![0x3001],
            0,
            Vec::new(),
        );
        let key_rec = (0x3000, 64, 256, 6, 32);
        let key_other = (0x4000, 64, 256, 6, 32);
        let other = CallSummary::conservative(
            0x4000,
            "sysv_amd64",
            SummaryStatus::BudgetExhausted,
            "budget",
            vec![0x4000],
            Vec::new(),
            Vec::new(),
            0,
            Vec::new(),
        );
        store.insert_root(key_rec, rec);
        store.insert_root(key_other, other);
        assert!(store.get_root(key_rec).is_some());
        assert!(store.get_root(key_other).is_some());

        let evicted = store.invalidate(0x3001);
        assert!(evicted.contains(&0x3000));
        assert!(store.get_root(key_rec).is_none());
        assert!(store.get_root(key_other).is_some());
    }
}
