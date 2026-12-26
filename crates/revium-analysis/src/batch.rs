//! Single-load batch analysis engine with shared immutable image state and
//! order-independent summary reuse (R4.18.11).
//!
//! Guarantees exact semantic parity with isolated single-entry runs:
//! - Immutable image state (`sha256`, `SymbolsReport`, `BoundaryIndex`) is
//!   computed once per [`BatchContext`].
//! - Shared `SummaryStore` entries are keyed by `(callee_va, max_blocks, max_lines)`
//!   and carry subtree height so tight-depth and tight-`max_callees` callers
//!   behave identically to isolated runs.
//! - Cycle-derived `SummaryStatus::Recursive` entries are never persisted.
//! - Newly computed summaries and returnability proofs are staged per entry and
//!   committed ONLY when the entry completes cleanly without error, timeout,
//!   cancellation, or panic.
//! - Cross-function type feedback is strictly excluded from batch parity mode.
use crate::Image;
use crate::functions::{BoundaryIndex, CachedReturnability, SharedRetContext};
use crate::semantics::StagedSummaryCache;
use crate::semantics::{Flow, FlowBudget, Report, SummaryBudget, SummaryStore};
use crate::structure::ExpansionBudget;
use crate::symbols::SymbolsReport;
use revium_core::Va;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

pub const DEFAULT_BATCH_CACHE_ENTRIES: usize = 4_096;
pub const DEFAULT_RETURNABILITY_CACHE_ENTRIES: usize = 16_384;

/// Per-batch analysis configuration.
#[derive(Debug, Clone)]
pub struct BatchConfig {
    pub local: bool,
    pub structure_budget: ExpansionBudget,
    pub flow_budget: FlowBudget,
    pub summary_budget: SummaryBudget,
    pub share_summaries: bool,
    pub max_cache_entries: usize,
    pub entry_timeout: Option<Duration>,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            local: false,
            structure_budget: ExpansionBudget::default(),
            flow_budget: FlowBudget::default(),
            summary_budget: SummaryBudget::default(),
            share_summaries: true,
            max_cache_entries: DEFAULT_BATCH_CACHE_ENTRIES,
            entry_timeout: None,
        }
    }
}

/// Terminal outcome for one requested batch entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchEntryStatus {
    Ready,
    Partial,
    Error,
    Timeout,
    Cancelled,
}

/// Result produced for a single requested function start VA.
///
/// Note: `Report` does not implement `Clone`, so `BatchEntryResult` derives `Debug` only.
#[derive(Debug)]
pub struct BatchEntryResult {
    pub va: u64,
    pub status: BatchEntryStatus,
    pub report: Option<Report>,
    pub error: Option<String>,
    pub elapsed_ms: u64,
    pub summary_hits: usize,
    pub summary_misses: usize,
}

/// Aggregate counters and timing metadata for a batch run.
#[derive(Debug, Clone, Default)]
pub struct BatchStats {
    pub requested: usize,
    pub processed: usize,
    pub ready: usize,
    pub partial: usize,
    pub error: usize,
    pub timeout: usize,
    pub cancelled: usize,
    pub load_ms: u64,
    pub first_result_ms: u64,
    pub total_ms: u64,
    pub analysis_ms: u64,
    pub verification_ms: u64,
    pub serialization_ms: u64,
    pub summary_hits: usize,
    pub summary_misses: usize,
    pub summary_evictions: usize,
    pub summary_builds: u64,
    pub facts_read: u64,
    pub bytes_verified: u64,
    pub returnability_hits: usize,
    pub returnability_misses: usize,
}

/// Single-load batch analysis context bound to one immutable [`Image`].
pub struct BatchContext<'a> {
    image: &'a Image<'a>,
    sha256: String,
    pe: bool,
    symbols: Option<SymbolsReport>,
    boundaries: BoundaryIndex,
    summaries: SummaryStore,
    summary_cache_cap: usize,
    returnability: BTreeMap<u64, CachedReturnability>,
    returnability_order: VecDeque<u64>,
    load_ms: u64,
    summary_hits: usize,
    summary_misses: usize,
    summary_evictions: usize,
    returnability_hits: usize,
    returnability_misses: usize,
}

impl<'a> BatchContext<'a> {
    pub fn new(image: &'a Image<'a>) -> Self {
        let start = Instant::now();
        let sha256 = image.sha256();
        let pe = image.format() == "PE32+";
        let symbols = image.symbols_report().ok();
        let boundaries = BoundaryIndex::from_image_with_symbols(image, symbols.as_ref());
        let summaries = SummaryStore::with_max_entries(&sha256, pe, DEFAULT_BATCH_CACHE_ENTRIES);
        let load_ms = start.elapsed().as_millis() as u64;
        Self {
            image,
            sha256,
            pe,
            symbols,
            boundaries,
            summaries,
            summary_cache_cap: DEFAULT_BATCH_CACHE_ENTRIES,
            returnability: BTreeMap::new(),
            returnability_order: VecDeque::new(),
            load_ms,
            summary_hits: 0,
            summary_misses: 0,
            summary_evictions: 0,
            returnability_hits: 0,
            returnability_misses: 0,
        }
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn symbols(&self) -> Option<&SymbolsReport> {
        self.symbols.as_ref()
    }

    pub fn load_ms(&self) -> u64 {
        self.load_ms
    }

    pub fn summary_hits(&self) -> usize {
        self.summary_hits
    }

    pub fn summary_misses(&self) -> usize {
        self.summary_misses
    }

    pub fn summary_evictions(&self) -> usize {
        self.summary_evictions
    }

    pub fn returnability_hits(&self) -> usize {
        self.returnability_hits
    }

    pub fn returnability_misses(&self) -> usize {
        self.returnability_misses
    }

    fn sync_summary_cap(&mut self, max_cache_entries: usize) {
        if self.summary_cache_cap != max_cache_entries {
            self.summary_cache_cap = max_cache_entries;
            self.summaries =
                SummaryStore::with_max_entries(&self.sha256, self.pe, max_cache_entries);
        }
    }

    fn commit_returnability(&mut self, staged: BTreeMap<u64, CachedReturnability>) {
        for (va, ret) in staged {
            if self.returnability.contains_key(&va) {
                continue;
            }
            while self.returnability.len() >= DEFAULT_RETURNABILITY_CACHE_ENTRIES {
                let Some(oldest) = self.returnability_order.pop_front() else {
                    break;
                };
                self.returnability.remove(&oldest);
            }
            self.returnability_order.push_back(va);
            self.returnability.insert(va, ret);
        }
    }

    pub fn explain_one(
        &mut self,
        va: Va,
        cfg: &BatchConfig,
        global_cancel: &dyn Fn() -> bool,
    ) -> BatchEntryResult {
        let entry_start = Instant::now();
        if global_cancel() {
            return BatchEntryResult {
                va: va.0,
                status: BatchEntryStatus::Cancelled,
                report: None,
                error: None,
                elapsed_ms: 0,
                summary_hits: 0,
                summary_misses: 0,
            };
        }

        if cfg.share_summaries {
            self.sync_summary_cap(cfg.max_cache_entries);
        }

        let deadline = cfg
            .entry_timeout
            .filter(|d| !d.is_zero())
            .map(|d| entry_start + d);
        let entry_cancel = || global_cancel() || deadline.is_some_and(|dl| Instant::now() >= dl);

        let empty_ret = BTreeMap::new();
        let ret_base = if cfg.share_summaries {
            &self.returnability
        } else {
            &empty_ret
        };
        let mut ret_ctx = SharedRetContext::new(ret_base);
        let mut sum_ctx = StagedSummaryCache::new(cfg.share_summaries.then_some(&self.summaries));

        let image = self.image;
        let boundaries = &self.boundaries;
        let local = cfg.local;
        let structure_budget = cfg.structure_budget;
        let flow_budget = cfg.flow_budget;
        let summary_budget = cfg.summary_budget;

        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let mut ret_opt = Some(&mut ret_ctx);
            let mut sum_opt = Some(&mut sum_ctx);
            image.explain_with_shared_state(
                Some(va),
                local,
                structure_budget,
                flow_budget,
                summary_budget,
                Some(boundaries),
                &mut ret_opt,
                &mut sum_opt,
                &entry_cancel,
            )
        }));

        let elapsed_ms = entry_start.elapsed().as_millis() as u64;
        let timed_out = deadline.is_some_and(|dl| Instant::now() >= dl);
        let (staged_sums, staged_roots, entry_sum_hits, entry_sum_misses) =
            sum_ctx.into_staged_all();
        let entry_ret_hits = ret_ctx.hits;
        let entry_ret_misses = ret_ctx.misses;
        let staged_ret = ret_ctx.staged;

        match outcome {
            Ok(Ok(report)) if !global_cancel() && !timed_out => {
                if cfg.share_summaries {
                    self.summary_hits += entry_sum_hits;
                    self.summary_misses += entry_sum_misses;
                    self.returnability_hits += entry_ret_hits;
                    self.returnability_misses += entry_ret_misses;
                    for ((_, max_blocks, max_lines), entry) in staged_sums {
                        self.summary_evictions += self.summaries.insert_budgeted(
                            max_blocks,
                            max_lines,
                            entry.summary,
                            entry.subtree_depth,
                        );
                    }
                    for (root_key, summary) in staged_roots {
                        self.summary_evictions += self.summaries.insert_root(root_key, summary);
                    }
                    self.commit_returnability(staged_ret);
                }
                let status = match &report.flow {
                    Flow::Ready(_) => BatchEntryStatus::Ready,
                    Flow::Partial(_) => BatchEntryStatus::Partial,
                };
                BatchEntryResult {
                    va: va.0,
                    status,
                    report: Some(report),
                    error: None,
                    elapsed_ms,
                    summary_hits: if cfg.share_summaries {
                        entry_sum_hits
                    } else {
                        0
                    },
                    summary_misses: if cfg.share_summaries {
                        entry_sum_misses
                    } else {
                        0
                    },
                }
            }
            Ok(Ok(_)) => {
                // Cancelled or timed out right before returning: drop staged state atomically.
                if global_cancel() {
                    BatchEntryResult {
                        va: va.0,
                        status: BatchEntryStatus::Cancelled,
                        report: None,
                        error: None,
                        elapsed_ms,
                        summary_hits: 0,
                        summary_misses: 0,
                    }
                } else {
                    BatchEntryResult {
                        va: va.0,
                        status: BatchEntryStatus::Timeout,
                        report: None,
                        error: Some("entry timeout exceeded".into()),
                        elapsed_ms,
                        summary_hits: 0,
                        summary_misses: 0,
                    }
                }
            }
            Ok(Err(err)) => {
                let msg = err.to_string();
                let (status, error) = if global_cancel() {
                    (BatchEntryStatus::Cancelled, None)
                } else if timed_out {
                    (
                        BatchEntryStatus::Timeout,
                        Some("entry timeout exceeded".into()),
                    )
                } else if msg.contains("analysis cancelled") {
                    (BatchEntryStatus::Cancelled, None)
                } else {
                    (BatchEntryStatus::Error, Some(msg))
                };
                BatchEntryResult {
                    va: va.0,
                    status,
                    report: None,
                    error,
                    elapsed_ms,
                    summary_hits: 0,
                    summary_misses: 0,
                }
            }
            Err(payload) => {
                let detail = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unexpected panic".into());
                BatchEntryResult {
                    va: va.0,
                    status: BatchEntryStatus::Error,
                    report: None,
                    error: Some(format!("internal panic: {detail}")),
                    elapsed_ms,
                    summary_hits: 0,
                    summary_misses: 0,
                }
            }
        }
    }

    pub fn explain_batch(
        &mut self,
        starts: &[Va],
        cfg: &BatchConfig,
        global_cancel: &dyn Fn() -> bool,
        mut on_entry: impl FnMut(BatchEntryResult) -> bool,
    ) -> BatchStats {
        let batch_start = Instant::now();
        let mut stats = BatchStats {
            requested: starts.len(),
            load_ms: self.load_ms,
            ..BatchStats::default()
        };
        let mut stopped = false;
        let mut first_recorded = false;
        for &va in starts {
            if stopped || global_cancel() {
                stopped = true;
                let res = BatchEntryResult {
                    va: va.0,
                    status: BatchEntryStatus::Cancelled,
                    report: None,
                    error: None,
                    elapsed_ms: 0,
                    summary_hits: 0,
                    summary_misses: 0,
                };
                stats.processed += 1;
                stats.cancelled += 1;
                if !first_recorded {
                    stats.first_result_ms = batch_start.elapsed().as_millis() as u64;
                    first_recorded = true;
                }
                if !on_entry(res) {
                    break;
                }
                continue;
            }
            let res = self.explain_one(va, cfg, global_cancel);
            stats.processed += 1;
            stats.analysis_ms = stats.analysis_ms.saturating_add(res.elapsed_ms);
            if matches!(
                res.status,
                BatchEntryStatus::Ready | BatchEntryStatus::Partial
            ) && let Some(ref rep) = res.report
            {
                let entry_bytes: u64 = rep.graph.lines.values().map(|l| l.bytes.len() as u64).sum();
                stats.bytes_verified = stats.bytes_verified.saturating_add(entry_bytes);
            }
            match res.status {
                BatchEntryStatus::Ready => stats.ready += 1,
                BatchEntryStatus::Partial => stats.partial += 1,
                BatchEntryStatus::Error => stats.error += 1,
                BatchEntryStatus::Timeout => stats.timeout += 1,
                BatchEntryStatus::Cancelled => stats.cancelled += 1,
            }
            if !first_recorded {
                stats.first_result_ms = batch_start.elapsed().as_millis() as u64;
                first_recorded = true;
            }
            if !on_entry(res) {
                break;
            }
        }
        stats.total_ms = batch_start.elapsed().as_millis() as u64;
        if stats.total_ms < stats.first_result_ms {
            stats.total_ms = stats.first_result_ms;
        }
        stats.summary_hits = self.summary_hits;
        stats.summary_misses = self.summary_misses;
        stats.summary_evictions = self.summary_evictions;
        stats.summary_builds = self.summary_misses as u64;
        stats.facts_read = self.summary_hits as u64;
        stats.returnability_hits = self.returnability_hits;
        stats.returnability_misses = self.returnability_misses;
        stats
    }
}
