//! Batch analysis orchestration, wire envelope serialization, and parity rendering (R4.18.11).

use crate::{
    input, parse_number,
    render::{self, DecompileMode, flow_budget_from_args},
};
use anyhow::{Result, ensure};
use revium_analysis::{
    Image,
    batch::{BatchConfig, BatchContext, BatchEntryResult, BatchEntryStatus},
    semantics::{
        ANALYSIS_VERSION, AnalystOverlay, Flow, FlowBudget, FlowDiagnostics, MemoryVersionKind,
        PartialRowKind, PartialRowScope, Report, StackMemoryReport, StackObjectStatus,
        data_ref::DataRef,
    },
};
use revium_core::Va;
use serde::{Deserialize, Serialize};
use std::{io::Write, path::Path, time::Duration};

pub(crate) const SCHEMA_NAME: &str = "revium.decompile_all/1";
pub(crate) const DEFAULT_MAX_ENTRIES: usize = 4_096;
pub(crate) const MAX_ALLOWED_ENTRIES: usize = 16_384;
pub(crate) const DEFAULT_MAX_OUTPUT_BYTES: usize = 33_554_432;
pub(crate) const MAX_ALLOWED_OUTPUT_BYTES: usize = 67_108_864;
pub(crate) const MAX_TIMEOUT_MS: u64 = 600_000;
/// Cap serialized `BatchWorkerReportsResponse` payload safely below `MAX_BATCH_REPLY` (128 MiB).
pub(crate) const MAX_WORKER_REPORTS_BYTES: usize = 96 * 1024 * 1024;
const MAX_STARTS_FILE_BYTES: usize = 8 * 1024 * 1024;
const REPORT_RESPONSE_HEADROOM: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchOptions {
    pub(crate) mode: DecompileMode,
    pub(crate) partial: bool,
    pub(crate) max_blocks: usize,
    pub(crate) max_insns: usize,
    pub(crate) max_entries: usize,
    pub(crate) max_output_bytes: usize,
    pub(crate) timeout_ms: u64,
    pub(crate) shared_summaries: bool,
    pub(crate) json: bool,
    pub(crate) resolved_starts: Option<Vec<u64>>,
    #[serde(default)]
    pub(crate) requested_count: Option<usize>,
}

impl BatchOptions {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_cli(
        starts: Option<Vec<u64>>,
        starts_file: Option<&Path>,
        mode: DecompileMode,
        partial: bool,
        max_blocks: Option<usize>,
        max_insns: Option<usize>,
        max_entries: Option<usize>,
        max_output_bytes: Option<usize>,
        timeout_ms: u64,
        no_shared_summaries: bool,
        json: bool,
    ) -> Result<Self> {
        ensure!(
            !(partial && mode != DecompileMode::CLike),
            "--partial is only supported with --mode c-like"
        );
        let budget = flow_budget_from_args(max_blocks, max_insns)?;
        let max_entries = max_entries.unwrap_or(DEFAULT_MAX_ENTRIES);
        ensure!(
            (1..=MAX_ALLOWED_ENTRIES).contains(&max_entries),
            "--max-entries must be between 1 and {MAX_ALLOWED_ENTRIES}"
        );
        let max_output_bytes = max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
        ensure!(
            (1..=MAX_ALLOWED_OUTPUT_BYTES).contains(&max_output_bytes),
            "--max-output-bytes must be between 1 and {MAX_ALLOWED_OUTPUT_BYTES}"
        );
        ensure!(
            timeout_ms <= MAX_TIMEOUT_MS,
            "--timeout-ms must be between 0 and {MAX_TIMEOUT_MS}"
        );
        ensure!(
            !(starts.is_some() && starts_file.is_some()),
            "--starts and --starts-file cannot be used together"
        );
        let mut resolved_starts = if let Some(list) = starts {
            ensure!(!list.is_empty(), "--starts must specify at least one VA");
            Some(list)
        } else if let Some(path) = starts_file {
            Some(read_starts_file(path)?)
        } else {
            None
        };
        // Record total requested count before slicing to `max_entries` so large
        // valid `--starts-file` inputs never exceed `MAX_BATCH_QUERY` (1 MiB).
        let requested_count = resolved_starts.as_ref().map(Vec::len);
        if let Some(ref mut list) = resolved_starts {
            list.truncate(max_entries);
        }
        Ok(Self {
            mode,
            partial,
            max_blocks: budget.max_blocks,
            max_insns: budget.max_insns,
            max_entries,
            max_output_bytes,
            timeout_ms,
            shared_summaries: !no_shared_summaries,
            json,
            resolved_starts,
            requested_count,
        })
    }

    pub(crate) fn flow_budget(&self) -> FlowBudget {
        let def = FlowBudget::default();
        FlowBudget {
            max_blocks: self.max_blocks,
            max_insns: self.max_insns,
            ..def
        }
    }

    pub(crate) fn batch_config(&self) -> BatchConfig {
        BatchConfig {
            local: false,
            flow_budget: self.flow_budget(),
            share_summaries: self.shared_summaries,
            entry_timeout: (self.timeout_ms > 0).then(|| Duration::from_millis(self.timeout_ms)),
            ..BatchConfig::default()
        }
    }

    pub(crate) fn worker_deadline(&self, count: usize) -> Duration {
        let base_secs = if self.timeout_ms > 0 {
            let per_entry = Duration::from_millis(self.timeout_ms);
            per_entry
                .saturating_mul(count.clamp(1, MAX_ALLOWED_ENTRIES) as u32)
                .saturating_add(Duration::from_secs(30))
                .min(Duration::from_secs(MAX_TIMEOUT_MS / 1000))
        } else {
            Duration::from_secs(600)
        };
        base_secs.max(Duration::from_secs(30))
    }
}

/// Parse a UTF-8 `--starts-file` containing hex (`0x...`) or decimal VAs separated
/// by whitespace or commas, ignoring blank lines and `#` line comments.
pub(crate) fn read_starts_file(path: &Path) -> Result<Vec<u64>> {
    let raw = input::read_bounded(path, MAX_STARTS_FILE_BYTES)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("--starts-file must be valid UTF-8"))?;
    let mut vas = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        let stripped = match line.split_once('#') {
            Some((head, _)) => head,
            None => line,
        };
        for tok in stripped.split(|c: char| c.is_ascii_whitespace() || c == ',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            let va = parse_number(tok).map_err(|e| {
                anyhow::anyhow!(
                    "invalid VA {tok:?} in --starts-file line {}: {e}",
                    line_no + 1
                )
            })?;
            vas.push(va);
        }
    }
    ensure!(
        !vas.is_empty(),
        "--starts-file did not contain any function start VAs"
    );
    Ok(vas)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchImageMeta {
    pub(crate) format: String,
    pub(crate) entry: String,
    pub(crate) sha256: String,
}

impl BatchImageMeta {
    pub(crate) fn from_image(image: &Image<'_>) -> Self {
        Self {
            format: image.format().to_owned(),
            entry: format!("{:#x}", image.entry().map_or(0, |v| v.0)),
            sha256: image.sha256(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchSettings {
    pub(crate) partial: bool,
    pub(crate) max_blocks: usize,
    pub(crate) max_insns: usize,
    pub(crate) max_entries: usize,
    pub(crate) max_output_bytes: usize,
    pub(crate) timeout_ms: u64,
    pub(crate) shared_summaries: bool,
    pub(crate) cache_used: bool,
}

impl BatchSettings {
    pub(crate) fn from_options(opts: &BatchOptions, cache_used: bool) -> Self {
        Self {
            partial: opts.partial,
            max_blocks: opts.max_blocks,
            max_insns: opts.max_insns,
            max_entries: opts.max_entries,
            max_output_bytes: opts.max_output_bytes,
            timeout_ms: opts.timeout_ms,
            shared_summaries: opts.shared_summaries,
            cache_used,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct BatchSummary {
    pub(crate) requested: usize,
    pub(crate) processed: usize,
    pub(crate) ready: usize,
    pub(crate) partial: usize,
    pub(crate) error: usize,
    pub(crate) timeout: usize,
    pub(crate) cancelled: usize,
    pub(crate) truncated: bool,
}

impl BatchSummary {
    pub(crate) fn record(&mut self, status: BatchEntryStatus) {
        self.processed += 1;
        match status {
            BatchEntryStatus::Ready => self.ready += 1,
            BatchEntryStatus::Partial => self.partial += 1,
            BatchEntryStatus::Error => self.error += 1,
            BatchEntryStatus::Timeout => self.timeout += 1,
            BatchEntryStatus::Cancelled => self.cancelled += 1,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct BatchMetrics {
    pub(crate) load_ms: u64,
    pub(crate) first_result_ms: u64,
    pub(crate) total_wall_ms: u64,
    #[serde(default)]
    pub(crate) analysis_ms: u64,
    #[serde(default)]
    pub(crate) verification_ms: u64,
    #[serde(default)]
    pub(crate) serialization_ms: u64,
    pub(crate) peak_rss_bytes: Option<u64>,
    pub(crate) cache_hits: usize,
    pub(crate) cache_misses: usize,
    pub(crate) summary_hits: usize,
    pub(crate) summary_misses: usize,
    #[serde(default)]
    pub(crate) summary_builds: u64,
    #[serde(default)]
    pub(crate) facts_read: u64,
    #[serde(default)]
    pub(crate) bytes_verified: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BatchRow {
    pub(crate) text: String,
    pub(crate) origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<PartialRowKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<PartialRowScope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CacheTag {
    Bypass,
    Hit,
    Miss,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StackMemorySummary {
    pub(crate) objects: usize,
    pub(crate) escaped: usize,
    pub(crate) surviving: usize,
    pub(crate) barriers: usize,
    pub(crate) phis: usize,
}

impl StackMemorySummary {
    pub(crate) fn from_report(sm: &StackMemoryReport) -> Self {
        Self {
            objects: sm.objects.len(),
            escaped: sm
                .objects
                .iter()
                .filter(|o| o.status == StackObjectStatus::Escaped)
                .count(),
            surviving: sm.objects.iter().filter(|o| o.survives_barriers).count(),
            barriers: sm.barriers.len(),
            phis: sm
                .versions
                .iter()
                .filter(|v| v.kind == MemoryVersionKind::Phi)
                .count(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchEntry {
    pub(crate) index: usize,
    pub(crate) va: String,
    pub(crate) status: BatchEntryStatus,
    pub(crate) cache: CacheTag,
    pub(crate) text: Option<String>,
    pub(crate) rows: Option<Vec<BatchRow>>,
    pub(crate) partial_reason: Option<String>,
    pub(crate) partial_text: Option<String>,
    pub(crate) partial_rows: Option<Vec<BatchRow>>,
    pub(crate) diagnostics: Option<FlowDiagnostics>,
    pub(crate) data_refs: Vec<DataRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stack_summary: Option<StackMemorySummary>,
    pub(crate) error: Option<String>,
    pub(crate) elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchEnvelope {
    pub(crate) schema: String,
    pub(crate) analysis_version: u32,
    pub(crate) mode: String,
    pub(crate) selection: String,
    pub(crate) image: BatchImageMeta,
    pub(crate) settings: BatchSettings,
    pub(crate) summary: BatchSummary,
    pub(crate) metrics: BatchMetrics,
    pub(crate) entries: Vec<BatchEntry>,
}

/// Internal request passed to the isolated batch worker subprocess.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchWorkerRequest {
    pub(crate) options: BatchOptions,
    pub(crate) mode: BatchWorkerMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum BatchWorkerMode {
    /// Raw binary path: run analysis + render envelope directly inside the worker.
    Envelope,
    /// Project cache path: return raw serialized `Report` JSONs for cache misses only.
    Reports { discover_if_empty: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchWorkerReportEntry {
    pub(crate) va: u64,
    pub(crate) status: BatchEntryStatus,
    pub(crate) report_json: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BatchWorkerReportsResponse {
    pub(crate) image: BatchImageMeta,
    pub(crate) discovered_vas: Option<Vec<u64>>,
    pub(crate) load_ms: u64,
    pub(crate) first_result_ms: u64,
    pub(crate) total_ms: u64,
    pub(crate) peak_rss_bytes: Option<u64>,
    pub(crate) summary_hits: usize,
    pub(crate) summary_misses: usize,
    pub(crate) entries: Vec<BatchWorkerReportEntry>,
}

/// Safe, dependency-free peak RSS reader (`unsafe_code = "forbid"`).
/// Returns `VmHWM` in bytes on Linux and `None` (`null`) on platforms without a
/// safe stdlib interface.
pub(crate) fn peak_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return kib.checked_mul(1024);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Discover function start VAs in ascending order matching `functions --json`.
pub(crate) fn discover_starts(image: &Image<'_>) -> Result<Vec<u64>> {
    let budget = revium_analysis::functions::DiscoveryBudget::default();
    let page = revium_analysis::functions::PageQuery::default();
    let table = image.functions_page(None, budget, &page, &|| false)?;
    Ok(table.rows.keys().copied().collect())
}

fn norm_nl(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// Extract source-linked rows matching `0x...[, 0x...]  <text>` lines emitted by
/// `pseudocode --c-like` / `--ssa` / `--partial`.
fn parse_plain_rows(text: &str) -> Vec<BatchRow> {
    let mut rows = Vec::new();
    for line in norm_nl(text).lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("0x") && !trimmed.starts_with("0X") {
            continue;
        }
        let Some(sep) = trimmed.find("  ") else {
            continue;
        };
        let addr_part = &trimmed[..sep];
        let body = trimmed[sep..].trim();
        if body.is_empty() {
            continue;
        }
        let mut origins = Vec::new();
        let mut all_valid = true;
        for tok in addr_part.split(',') {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            match parse_number(t) {
                Ok(va) => origins.push(format!("{va:#x}")),
                Err(_) => {
                    all_valid = false;
                    break;
                }
            }
        }
        if all_valid && !origins.is_empty() {
            rows.push(BatchRow {
                text: body.to_owned(),
                origins,
                kind: None,
                scope: None,
            });
        }
    }
    rows
}

fn split_partial_section(rendered: &str) -> Option<String> {
    let normalized = norm_nl(rendered);
    let trimmed = normalized.trim_end_matches('\n');
    let marker = "\nPartial block listing\n";
    trimmed.split_once(marker).map(|(_, tail)| tail.to_owned())
}

fn empty_error_entry(
    index: usize,
    va: u64,
    status: BatchEntryStatus,
    cache: CacheTag,
    error: String,
    elapsed_ms: u64,
) -> BatchEntry {
    // Fail closed: an entry without a Report must never claim Ready or Partial.
    let status = match status {
        BatchEntryStatus::Error | BatchEntryStatus::Timeout | BatchEntryStatus::Cancelled => status,
        BatchEntryStatus::Ready | BatchEntryStatus::Partial => BatchEntryStatus::Error,
    };
    BatchEntry {
        index,
        va: format!("{va:#x}"),
        status,
        cache,
        text: None,
        rows: None,
        partial_reason: None,
        partial_text: None,
        partial_rows: None,
        diagnostics: None,
        data_refs: Vec::new(),
        stack_summary: None,
        error: Some(error),
        elapsed_ms,
    }
}

/// Inputs for rendering a single validated [`Report`] into a wire [`BatchEntry`].
pub(crate) struct RenderEntryInput<'a> {
    pub(crate) index: usize,
    pub(crate) va: u64,
    pub(crate) status: BatchEntryStatus,
    pub(crate) cache: CacheTag,
    pub(crate) report: Option<&'a Report>,
    pub(crate) error: Option<String>,
    pub(crate) elapsed_ms: u64,
    pub(crate) is_pe: bool,
    pub(crate) mode: DecompileMode,
    pub(crate) partial_flag: bool,
    pub(crate) overlay: &'a AnalystOverlay,
}

/// Render a single validated [`Report`] into a wire [`BatchEntry`] matching
/// isolated CLI output for the selected [`DecompileMode`].
pub(crate) fn render_batch_entry(input: RenderEntryInput<'_>) -> BatchEntry {
    let RenderEntryInput {
        index,
        va,
        status,
        cache,
        report,
        error,
        elapsed_ms,
        is_pe,
        mode,
        partial_flag,
        overlay,
    } = input;
    let Some(report) = report else {
        let msg = error.unwrap_or_else(|| match status {
            BatchEntryStatus::Timeout => "analysis timed out".into(),
            BatchEntryStatus::Cancelled => "analysis cancelled".into(),
            _ => "analysis failed".into(),
        });
        return empty_error_entry(index, va, status, cache, msg, elapsed_ms);
    };

    if matches!(
        status,
        BatchEntryStatus::Error | BatchEntryStatus::Timeout | BatchEntryStatus::Cancelled
    ) {
        let msg = error.unwrap_or_else(|| "analysis failed".into());
        return empty_error_entry(index, va, status, cache, msg, elapsed_ms);
    }

    let partial_reason = match &report.flow {
        Flow::Partial(reason) => Some(reason.clone()),
        Flow::Ready(_) => None,
    };
    let diagnostics = report.diagnostics.clone();
    let data_refs = report.data_refs.clone();
    let stack_summary = report
        .stack_memory
        .as_ref()
        .map(StackMemorySummary::from_report);

    match mode {
        DecompileMode::CLike => {
            let mut buf = Vec::new();
            if let Err(e) = render::write_pseudocode_with_overlay_and_partial(
                report,
                is_pe,
                false,
                true,
                partial_flag,
                None,
                overlay,
                &mut buf,
            ) {
                return empty_error_entry(
                    index,
                    va,
                    BatchEntryStatus::Error,
                    cache,
                    e.to_string(),
                    elapsed_ms,
                );
            }
            let rendered = match String::from_utf8(buf) {
                Ok(s) => s,
                Err(e) => {
                    return empty_error_entry(
                        index,
                        va,
                        BatchEntryStatus::Error,
                        cache,
                        e.to_string(),
                        elapsed_ms,
                    );
                }
            };
            match &report.flow {
                Flow::Ready(_) => {
                    let rows = parse_plain_rows(&rendered);
                    BatchEntry {
                        index,
                        va: format!("{va:#x}"),
                        status: BatchEntryStatus::Ready,
                        cache,
                        text: Some(rendered),
                        rows: Some(rows),
                        partial_reason: None,
                        partial_text: None,
                        partial_rows: None,
                        diagnostics,
                        data_refs,
                        stack_summary,
                        error: None,
                        elapsed_ms,
                    }
                }
                Flow::Partial(_) => {
                    let (partial_text, partial_rows) = if partial_flag
                        && let Some(pp) = report.partial_pseudocode.as_ref()
                    {
                        let prows = pp
                            .rows
                            .iter()
                            .map(|r| BatchRow {
                                text: r.text.clone(),
                                origins: r.origins.iter().map(|s| format!("{:#x}", s.va)).collect(),
                                kind: Some(r.kind),
                                scope: Some(r.scope),
                            })
                            .collect();
                        (split_partial_section(&rendered), Some(prows))
                    } else {
                        (None, None)
                    };
                    BatchEntry {
                        index,
                        va: format!("{va:#x}"),
                        status: BatchEntryStatus::Partial,
                        cache,
                        text: Some(rendered),
                        rows: None,
                        partial_reason,
                        partial_text,
                        partial_rows,
                        diagnostics,
                        data_refs,
                        stack_summary,
                        error: None,
                        elapsed_ms,
                    }
                }
            }
        }
        DecompileMode::CValid => match &report.flow {
            Flow::Ready(program) => match program.c_valid_with_overlay(is_pe, overlay) {
                Ok(cv) => {
                    let rows = cv
                        .rows
                        .into_iter()
                        .map(|r| BatchRow {
                            text: r.text,
                            origins: r
                                .origins
                                .into_iter()
                                .map(|s| format!("{:#x}", s.va))
                                .collect(),
                            kind: None,
                            scope: None,
                        })
                        .collect();
                    BatchEntry {
                        index,
                        va: format!("{va:#x}"),
                        status: BatchEntryStatus::Ready,
                        cache,
                        text: Some(cv.source),
                        rows: Some(rows),
                        partial_reason: None,
                        partial_text: None,
                        partial_rows: None,
                        diagnostics,
                        data_refs,
                        stack_summary,
                        error: None,
                        elapsed_ms,
                    }
                }
                Err(e) => empty_error_entry(
                    index,
                    va,
                    BatchEntryStatus::Error,
                    cache,
                    e.to_string(),
                    elapsed_ms,
                ),
            },
            Flow::Partial(_) => BatchEntry {
                index,
                va: format!("{va:#x}"),
                status: BatchEntryStatus::Partial,
                cache,
                text: None,
                rows: None,
                partial_reason,
                partial_text: None,
                partial_rows: None,
                diagnostics,
                data_refs,
                stack_summary,
                error: None,
                elapsed_ms,
            },
        },
        DecompileMode::Ssa => {
            let mut buf = Vec::new();
            if let Err(e) = render::write_pseudocode_with_overlay_and_partial(
                report, is_pe, true, false, false, None, overlay, &mut buf,
            ) {
                return empty_error_entry(
                    index,
                    va,
                    BatchEntryStatus::Error,
                    cache,
                    e.to_string(),
                    elapsed_ms,
                );
            }
            let rendered = match String::from_utf8(buf) {
                Ok(s) => s,
                Err(e) => {
                    return empty_error_entry(
                        index,
                        va,
                        BatchEntryStatus::Error,
                        cache,
                        e.to_string(),
                        elapsed_ms,
                    );
                }
            };
            match &report.flow {
                Flow::Ready(_) => {
                    let rows = parse_plain_rows(&rendered);
                    BatchEntry {
                        index,
                        va: format!("{va:#x}"),
                        status: BatchEntryStatus::Ready,
                        cache,
                        text: Some(rendered),
                        rows: Some(rows),
                        partial_reason: None,
                        partial_text: None,
                        partial_rows: None,
                        diagnostics,
                        data_refs,
                        stack_summary,
                        error: None,
                        elapsed_ms,
                    }
                }
                Flow::Partial(_) => BatchEntry {
                    index,
                    va: format!("{va:#x}"),
                    status: BatchEntryStatus::Partial,
                    cache,
                    text: Some(rendered),
                    rows: None,
                    partial_reason,
                    partial_text: None,
                    partial_rows: None,
                    diagnostics,
                    data_refs,
                    stack_summary,
                    error: None,
                    elapsed_ms,
                },
            }
        }
        DecompileMode::Explain => {
            let eff_status = match &report.flow {
                Flow::Ready(_) => BatchEntryStatus::Ready,
                Flow::Partial(_) => BatchEntryStatus::Partial,
            };
            BatchEntry {
                index,
                va: format!("{va:#x}"),
                status: eff_status,
                cache,
                text: None,
                rows: None,
                partial_reason,
                partial_text: None,
                partial_rows: None,
                diagnostics,
                data_refs,
                stack_summary,
                error: None,
                elapsed_ms,
            }
        }
    }
}

/// Write a `BatchEnvelope` either as `revium.decompile_all/1` JSON or concise text.
pub(crate) fn write_envelope(
    envelope: &BatchEnvelope,
    json: bool,
    mut out: impl Write,
) -> Result<()> {
    if json {
        serde_json::to_writer(&mut out, envelope)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "Batch {}  mode={}  selection={}  requested={}  processed={}  ready={}  partial={}  error={}  timeout={}  cancelled={}  truncated={}",
            envelope.image.format,
            envelope.mode,
            envelope.selection,
            envelope.summary.requested,
            envelope.summary.processed,
            envelope.summary.ready,
            envelope.summary.partial,
            envelope.summary.error,
            envelope.summary.timeout,
            envelope.summary.cancelled,
            envelope.summary.truncated,
        )?;
        for entry in &envelope.entries {
            let status_str = match entry.status {
                BatchEntryStatus::Ready => "ready",
                BatchEntryStatus::Partial => "partial",
                BatchEntryStatus::Error => "error",
                BatchEntryStatus::Timeout => "timeout",
                BatchEntryStatus::Cancelled => "cancelled",
            };
            writeln!(out, "{}  {status_str}  ({} ms)", entry.va, entry.elapsed_ms)?;
        }
    }
    Ok(())
}

/// Execute a batch request inside the raw worker directly on an immutable [`Image`].
pub(crate) fn execute_envelope_on_image(
    image: &Image<'_>,
    opts: &BatchOptions,
    mut out: impl Write,
) -> Result<()> {
    let is_pe = image.format() == "PE32+";
    let image_meta = BatchImageMeta::from_image(image);
    let (selection, all_starts) = match &opts.resolved_starts {
        Some(list) => ("explicit", list.clone()),
        None => ("discovered", discover_starts(image)?),
    };
    let requested = opts.requested_count.unwrap_or(all_starts.len());
    let mut truncated = requested > all_starts.len() || all_starts.len() > opts.max_entries;
    let slice: Vec<Va> = all_starts
        .into_iter()
        .take(opts.max_entries)
        .map(Va)
        .collect();

    let mut ctx = BatchContext::new(image);
    let cfg = opts.batch_config();
    let overlay = AnalystOverlay::default();
    let mut entries = Vec::with_capacity(slice.len());
    let mut summary = BatchSummary {
        requested,
        ..BatchSummary::default()
    };
    let mut used_bytes: usize = 0;
    let mut serialization_ns: u128 = 0;

    let stats = ctx.explain_batch(&slice, &cfg, &|| false, |res: BatchEntryResult| {
        let index = entries.len();
        let entry = render_batch_entry(RenderEntryInput {
            index,
            va: res.va,
            status: res.status,
            cache: CacheTag::Bypass,
            report: res.report.as_ref(),
            error: res.error,
            elapsed_ms: res.elapsed_ms,
            is_pe,
            mode: opts.mode,
            partial_flag: opts.partial,
            overlay: &overlay,
        });
        let ser_start = std::time::Instant::now();
        let entry_bytes = serde_json::to_vec(&entry).map_or(usize::MAX, |v| v.len());
        serialization_ns = serialization_ns.saturating_add(ser_start.elapsed().as_nanos());
        let next_bytes = used_bytes.saturating_add(entry_bytes);
        if next_bytes > opts.max_output_bytes {
            truncated = true;
            return false;
        }
        used_bytes = next_bytes;
        summary.record(entry.status);
        entries.push(entry);
        true
    });

    summary.truncated = truncated;
    let first_result_ms = stats.first_result_ms;
    let total_wall_ms = stats.total_ms.max(first_result_ms);
    let envelope = BatchEnvelope {
        schema: SCHEMA_NAME.to_owned(),
        analysis_version: ANALYSIS_VERSION,
        mode: opts.mode.as_str().to_owned(),
        selection: selection.to_owned(),
        image: image_meta,
        settings: BatchSettings::from_options(opts, false),
        summary,
        metrics: BatchMetrics {
            load_ms: stats.load_ms,
            first_result_ms,
            total_wall_ms,
            analysis_ms: stats.analysis_ms,
            verification_ms: stats.verification_ms,
            serialization_ms: (serialization_ns / 1_000_000) as u64,
            peak_rss_bytes: peak_rss_bytes(),
            cache_hits: 0,
            cache_misses: 0,
            summary_hits: stats.summary_hits,
            summary_misses: stats.summary_misses,
            summary_builds: stats.summary_builds,
            facts_read: stats.facts_read,
            bytes_verified: stats.bytes_verified,
        },
        entries,
    };
    write_envelope(&envelope, opts.json, &mut out)
}

/// Execute a batch request returning raw serialized `Report` JSONs for `.revium`
/// cache population (cache misses only).
pub(crate) fn execute_reports_on_image(
    image: &Image<'_>,
    opts: &BatchOptions,
    discover_if_empty: bool,
    mut out: impl Write,
) -> Result<()> {
    let image_meta = BatchImageMeta::from_image(image);
    let (discovered_vas, raw_starts) = match &opts.resolved_starts {
        Some(list) => (None, list.clone()),
        None if discover_if_empty => {
            let discovered = discover_starts(image)?;
            (Some(discovered.clone()), discovered)
        }
        None => (None, Vec::new()),
    };
    let slice: Vec<Va> = raw_starts
        .into_iter()
        .take(opts.max_entries)
        .map(Va)
        .collect();

    let mut ctx = BatchContext::new(image);
    let cfg = opts.batch_config();
    let mut entries = Vec::with_capacity(slice.len());
    let mut used_bytes: usize = REPORT_RESPONSE_HEADROOM;

    let stats = ctx.explain_batch(&slice, &cfg, &|| false, |res: BatchEntryResult| {
        let report_json = match res.report {
            Some(ref report) => serde_json::to_string(report).ok(),
            None => None,
        };
        let (status, error) = if res.report.is_some() && report_json.is_none() {
            (
                BatchEntryStatus::Error,
                Some("failed to serialize explain report".into()),
            )
        } else {
            (res.status, res.error)
        };
        let mut worker_entry = BatchWorkerReportEntry {
            va: res.va,
            status,
            report_json,
            error,
            elapsed_ms: res.elapsed_ms,
        };
        let mut entry_bytes =
            serde_json::to_vec(&worker_entry).map_or(usize::MAX, |v| v.len().saturating_add(1));
        if entry_bytes > MAX_WORKER_REPORTS_BYTES.saturating_sub(REPORT_RESPONSE_HEADROOM) {
            worker_entry.status = BatchEntryStatus::Error;
            worker_entry.report_json = None;
            worker_entry.error =
                Some("serialized explain report exceeds worker reply budget".into());
            entry_bytes =
                serde_json::to_vec(&worker_entry).map_or(usize::MAX, |v| v.len().saturating_add(1));
        }
        let next_bytes = used_bytes.saturating_add(entry_bytes);
        if !entries.is_empty() && next_bytes > MAX_WORKER_REPORTS_BYTES {
            // Stop cleanly below `MAX_BATCH_REPLY`; parent continues with remaining misses.
            return false;
        }
        used_bytes = next_bytes;
        entries.push(worker_entry);
        true
    });

    let response = BatchWorkerReportsResponse {
        image: image_meta,
        discovered_vas,
        load_ms: stats.load_ms,
        first_result_ms: stats.first_result_ms,
        total_ms: stats.total_ms.max(stats.first_result_ms),
        peak_rss_bytes: peak_rss_bytes(),
        summary_hits: stats.summary_hits,
        summary_misses: stats.summary_misses,
        entries,
    };
    serde_json::to_writer(&mut out, &response)?;
    Ok(())
}

/// Entry point used by `render::render_image` for `Query::DecompileAll`.
pub(crate) fn render_decompile_all_error() -> anyhow::Error {
    anyhow::anyhow!("internal error: DecompileAll must be routed via batch worker")
}
