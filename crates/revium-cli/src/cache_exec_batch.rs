//! Project-backed `decompile-all` orchestration with batched SQLite v5 cache
//! reuse, bounded worker miss chunking, and analyst overlay application.

use crate::{
    batch::{
        BatchEnvelope, BatchImageMeta, BatchMetrics, BatchOptions, BatchSettings, BatchSummary,
        BatchWorkerMode, BatchWorkerReportsResponse, BatchWorkerRequest, CacheTag,
        RenderEntryInput, SCHEMA_NAME, peak_rss_bytes, render_batch_entry, write_envelope,
    },
    cache_exec::{FetchOpts, cache_key_for, ensure_not_cancelled, fetch_or_compute, recipe_hash},
    render::Query,
    worker,
};
use anyhow::{Result, ensure};
use revium_analysis::{
    Image, SparseBytes,
    batch::BatchEntryStatus,
    semantics::{
        ANALYSIS_VERSION, AnalystOverlay, AnalystTypeDecision, BatchVerifyContext, Flow, Report,
    },
};
use revium_core::{ByteSource, OwnedSource};
use revium_project::{
    CACHE_SCHEMA_MIN, CacheKey, CacheOutcome, Journal, Project, SnapshotMeta, hash_hex,
};
use std::{
    collections::{BTreeMap, HashSet},
    io::Write,
    time::Instant,
};

fn explain_cache_key(
    meta: &SnapshotMeta,
    schema_version: i64,
    va: u64,
    max_blocks: usize,
    max_insns: usize,
) -> CacheKey {
    let norm_blocks =
        (max_blocks != revium_analysis::semantics::DEFAULT_FLOW_BLOCKS).then_some(max_blocks);
    let norm_insns =
        (max_insns != revium_analysis::semantics::DEFAULT_FLOW_INSNS).then_some(max_insns);
    let flags = if norm_blocks.is_none() && norm_insns.is_none() {
        "local=false|effects=false|json=true".to_owned()
    } else {
        format!(
            "local=false|effects=false|json=true|max_blocks={norm_blocks:?}|max_insns={norm_insns:?}"
        )
    };
    CacheKey {
        input_sha256: meta.manifest.artifact.clone(),
        debug_sha256: String::new(),
        recipe_hash: recipe_hash(meta),
        analysis_version: ANALYSIS_VERSION,
        schema_version,
        query_kind: "explain".to_owned(),
        scope: format!("{va:#x}"),
        flags_hash: hash_hex(flags.as_bytes()),
    }
}

fn overlay_for_root(journal: &Journal, root: u64) -> AnalystOverlay {
    AnalystOverlay {
        labels: journal.labels.clone(),
        type_decisions: journal
            .decisions_for_root(root)
            .into_iter()
            .map(|(target, spec)| AnalystTypeDecision { target, spec })
            .collect(),
    }
}

struct MissResult {
    status: BatchEntryStatus,
    report_bytes: Option<Vec<u8>>,
    error: Option<String>,
    elapsed_ms: u64,
}

fn run_bypass_inspect(
    meta: &SnapshotMeta,
    source: &dyn revium_core::ByteSource,
    journal: &Journal,
    opts: BatchOptions,
    stats: bool,
    wall_start: Instant,
    mut out: impl Write,
) -> Result<()> {
    let is_pe = meta.manifest.is_pe();
    let flow_budget = opts.flow_budget();
    let empty_overlay = AnalystOverlay::default();
    let discover_if_empty = opts.resolved_starts.is_none();
    let selection = if discover_if_empty {
        "discovered"
    } else {
        "explicit"
    };
    let req_count_hint = opts
        .resolved_starts
        .as_ref()
        .map_or(opts.max_entries, |v| v.len().min(opts.max_entries));
    let deadline = opts.worker_deadline(req_count_hint);
    let req = BatchWorkerRequest {
        options: opts.clone(),
        mode: BatchWorkerMode::Reports { discover_if_empty },
    };
    let raw = worker::run_batch_source(source, &req, worker::WorkerLimits::batch(deadline), stats)?;
    let resp: BatchWorkerReportsResponse = serde_json::from_slice(&raw)?;

    let mut image_meta = resp.image;
    let mut load_ms = resp.load_ms;
    let mut first_result_ms = resp.first_result_ms;
    let mut worker_rss = resp.peak_rss_bytes;
    let mut summary_hits = resp.summary_hits;
    let mut summary_misses = resp.summary_misses;
    let mut analysis_ms: u64 = resp.entries.iter().map(|e| e.elapsed_ms).sum();
    let mut verification_ns: u128 = 0;
    let mut serialization_ns: u128 = 0;
    let mut bytes_verified: u64 = 0;

    let all_vas = match (&opts.resolved_starts, resp.discovered_vas) {
        (Some(list), _) => list.clone(),
        (None, Some(disc)) => disc.into_iter().take(opts.max_entries).collect(),
        (None, None) => resp.entries.iter().map(|e| e.va).collect(),
    };
    let requested = opts.requested_count.unwrap_or(all_vas.len());
    let mut truncated = requested > all_vas.len() || all_vas.len() > opts.max_entries;
    let mut summary = BatchSummary {
        requested,
        ..BatchSummary::default()
    };
    let mut entries = Vec::with_capacity(all_vas.len());
    let mut used_bytes: usize = 0;

    let owned_source =
        if source.as_slice().is_none() && source.len() <= revium_analysis::MAX_BYTES as u64 {
            Some(OwnedSource(source.read_range(
                0,
                source.len() as usize,
                revium_analysis::MAX_BYTES,
            )?))
        } else {
            None
        };
    let verify_source: &dyn ByteSource = match owned_source.as_ref() {
        Some(buf) => buf,
        None => source,
    };
    let owned_sparse = match verify_source.as_slice() {
        Some(_) => None,
        None => Some(SparseBytes::from_source(verify_source)?),
    };
    let verify_image = match (verify_source.as_slice(), owned_sparse.as_ref()) {
        (Some(slice), _) => Image::parse(slice)?,
        (None, Some(sparse)) => Image::parse_sparse(sparse)?,
        (None, None) => unreachable!(),
    };
    let mut verifier = BatchVerifyContext::new(verify_source, &verify_image);

    let mut cursor = 0usize;
    let mut pending_entries = std::collections::VecDeque::from(resp.entries);

    while cursor < all_vas.len() {
        if pending_entries.is_empty() {
            let remaining = all_vas[cursor..].to_vec();
            let chunk_opts = BatchOptions {
                resolved_starts: Some(remaining.clone()),
                ..opts.clone()
            };
            let chunk_deadline = chunk_opts.worker_deadline(remaining.len());
            let chunk_req = BatchWorkerRequest {
                options: chunk_opts,
                mode: BatchWorkerMode::Reports {
                    discover_if_empty: false,
                },
            };
            let chunk_raw = worker::run_batch_source(
                source,
                &chunk_req,
                worker::WorkerLimits::batch(chunk_deadline),
                stats,
            )?;
            let chunk_resp: BatchWorkerReportsResponse = serde_json::from_slice(&chunk_raw)?;
            ensure!(
                !chunk_resp.entries.is_empty(),
                "batch worker returned no entries for remaining VAs"
            );
            image_meta = chunk_resp.image;
            load_ms = load_ms.saturating_add(chunk_resp.load_ms);
            worker_rss = worker_rss
                .into_iter()
                .chain(chunk_resp.peak_rss_bytes)
                .max();
            summary_hits = summary_hits.saturating_add(chunk_resp.summary_hits);
            summary_misses = summary_misses.saturating_add(chunk_resp.summary_misses);
            analysis_ms = analysis_ms
                .saturating_add(chunk_resp.entries.iter().map(|e| e.elapsed_ms).sum::<u64>());
            pending_entries.extend(chunk_resp.entries);
        }

        let w_entry = pending_entries
            .pop_front()
            .expect("non-empty pending chunk");
        let mut eff_status = w_entry.status;
        let mut eff_error = w_entry.error;
        let parsed_report = match w_entry.report_json {
            Some(ref json_str) => match serde_json::from_str::<Report>(json_str) {
                Ok(report) => {
                    let ver_start = std::time::Instant::now();
                    let ver_res = ensure_not_cancelled(&report)
                        .and_then(|()| verifier.verify_report(&report, flow_budget));
                    verification_ns =
                        verification_ns.saturating_add(ver_start.elapsed().as_nanos());
                    if let Err(e) = ver_res {
                        eff_status = BatchEntryStatus::Error;
                        eff_error = Some(e.to_string());
                        None
                    } else {
                        let entry_bytes: u64 = report
                            .graph
                            .lines
                            .values()
                            .map(|l| l.bytes.len() as u64)
                            .sum();
                        bytes_verified = bytes_verified.saturating_add(entry_bytes);
                        Some(report)
                    }
                }
                Err(e) => {
                    eff_status = BatchEntryStatus::Error;
                    eff_error = Some(e.to_string());
                    None
                }
            },
            None => None,
        };
        let overlay = parsed_report
            .as_ref()
            .map(|r| overlay_for_root(journal, r.graph.root));
        let entry = render_batch_entry(RenderEntryInput {
            index: entries.len(),
            va: w_entry.va,
            status: eff_status,
            cache: CacheTag::Bypass,
            report: parsed_report.as_ref(),
            error: eff_error,
            elapsed_ms: w_entry.elapsed_ms,
            is_pe,
            mode: opts.mode,
            partial_flag: opts.partial,
            overlay: overlay.as_ref().unwrap_or(&empty_overlay),
        });
        let ser_start = std::time::Instant::now();
        let entry_bytes = serde_json::to_vec(&entry).map_or(usize::MAX, |v| v.len());
        serialization_ns = serialization_ns.saturating_add(ser_start.elapsed().as_nanos());
        let next_bytes = used_bytes.saturating_add(entry_bytes);
        if next_bytes > opts.max_output_bytes {
            truncated = true;
            break;
        }
        used_bytes = next_bytes;
        if entries.is_empty() && first_result_ms == 0 {
            first_result_ms = wall_start.elapsed().as_millis() as u64;
        }
        summary.record(entry.status);
        entries.push(entry);
        cursor += 1;
    }

    summary.truncated = truncated;
    let total_wall_ms = (wall_start.elapsed().as_millis() as u64).max(first_result_ms);
    let envelope = BatchEnvelope {
        schema: SCHEMA_NAME.to_owned(),
        analysis_version: ANALYSIS_VERSION,
        mode: opts.mode.as_str().to_owned(),
        selection: selection.to_owned(),
        image: image_meta,
        settings: BatchSettings::from_options(&opts, false),
        summary,
        metrics: BatchMetrics {
            load_ms,
            first_result_ms,
            total_wall_ms,
            analysis_ms,
            verification_ms: (verification_ns / 1_000_000) as u64,
            serialization_ms: (serialization_ns / 1_000_000) as u64,
            peak_rss_bytes: peak_rss_bytes().into_iter().chain(worker_rss).max(),
            cache_hits: 0,
            cache_misses: 0,
            summary_hits,
            summary_misses,
            summary_builds: summary_misses as u64,
            facts_read: summary_hits as u64,
            bytes_verified,
        },
        entries,
    };
    write_envelope(&envelope, opts.json, &mut out)
}

pub(crate) fn run_decompile_all_inspect(
    db: &mut Project,
    meta: &SnapshotMeta,
    schema_ver: i64,
    opts: BatchOptions,
    no_cache: bool,
    stats: bool,
    mut out: impl Write,
) -> Result<()> {
    let wall_start = Instant::now();
    let is_pe = meta.manifest.is_pe();
    let flow_budget = opts.flow_budget();
    let journal = db.journal_meta(meta)?;
    let empty_overlay = AnalystOverlay::default();
    let source = db.open_source(meta)?;

    // S2: Bypass persistent cache cleanly on `--no-cache` or legacy v1-v4 projects.
    if no_cache || schema_ver < CACHE_SCHEMA_MIN {
        return run_bypass_inspect(meta, &source, &journal, opts, stats, wall_start, out);
    }

    // Cache-enabled path (`settings.cache_used = true`).
    let (selection, all_starts) = match &opts.resolved_starts {
        Some(list) => ("explicit", list.clone()),
        None => {
            let fn_query = Query::Functions {
                start: None,
                limit: None,
                after: None,
                evidence: None,
                no_calls: false,
                json: true,
            };
            let (fn_key, fn_worker_query) = cache_key_for(meta, schema_ver, "", &fn_query);
            let fn_opts = FetchOpts {
                meta,
                key: &fn_key,
                debug_bytes: None,
                no_cache: false,
                stats,
            };
            let raw = fetch_or_compute(
                db,
                &fn_opts,
                fn_worker_query,
                |bytes| {
                    let _: serde_json::Value = serde_json::from_slice(bytes)?;
                    Ok(())
                },
                |bytes, _| {
                    let _: serde_json::Value = serde_json::from_slice(bytes)?;
                    Ok(())
                },
            )?;
            let doc: serde_json::Value = serde_json::from_slice(&raw)?;
            let mut vas: Vec<u64> = doc
                .get("rows")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.keys()
                        .filter_map(|k| k.parse::<u64>().ok())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            vas.sort_unstable();
            ("discovered", vas)
        }
    };

    let requested = opts.requested_count.unwrap_or(all_starts.len());
    let mut truncated = requested > all_starts.len() || all_starts.len() > opts.max_entries;
    let slice: Vec<u64> = all_starts.into_iter().take(opts.max_entries).collect();

    let keys: Vec<CacheKey> = slice
        .iter()
        .map(|&va| explain_cache_key(meta, schema_ver, va, opts.max_blocks, opts.max_insns))
        .collect();
    let outcomes = db.cache_get_many(&keys)?;

    // S3: Deserialize each warm hit Report once and store directly.
    let mut hit_reports: Vec<Option<Report>> = Vec::with_capacity(slice.len());
    let mut corrupt_keys: Vec<CacheKey> = Vec::new();
    for (idx, outcome) in outcomes.into_iter().enumerate() {
        match outcome {
            CacheOutcome::Hit(bytes) => {
                match serde_json::from_slice::<Report>(&bytes)
                    .map_err(anyhow::Error::from)
                    .and_then(|r| ensure_not_cancelled(&r).map(|()| r))
                {
                    Ok(report) => hit_reports.push(Some(report)),
                    Err(_) => {
                        corrupt_keys.push(keys[idx].clone());
                        hit_reports.push(None);
                    }
                }
            }
            CacheOutcome::Miss | CacheOutcome::Corrupt(_) | CacheOutcome::Unavailable => {
                hit_reports.push(None);
            }
        }
    }
    for k in corrupt_keys {
        let _ = db.cache_evict(&k);
    }

    let mut image_meta = BatchImageMeta {
        format: if is_pe { "PE32+" } else { "ELF64" }.to_owned(),
        entry: format!("{:#x}", meta.manifest.entry.unwrap_or(0)),
        sha256: meta.manifest.artifact.clone(),
    };
    let mut load_ms: u64 = 0;
    let mut first_result_ms: u64 = 0;
    let mut worker_rss: Option<u64> = None;
    let mut summary_hits: usize = 0;
    let mut summary_misses: usize = 0;
    let mut analysis_ms: u64 = 0;
    let mut verification_ns: u128 = 0;
    let mut serialization_ns: u128 = 0;
    let mut bytes_verified: u64 = 0;

    let mut miss_map: BTreeMap<u64, MissResult> = BTreeMap::new();
    let mut summary = BatchSummary {
        requested,
        ..BatchSummary::default()
    };
    let mut entries = Vec::with_capacity(slice.len());
    let mut used_bytes: usize = 0;
    let mut cache_hits: usize = 0;
    let mut cache_misses: usize = 0;
    let mut first_recorded = false;

    let has_misses = hit_reports.iter().any(Option::is_none);
    let owned_source = if has_misses
        && source.as_slice().is_none()
        && source.len() <= revium_analysis::MAX_BYTES as u64
    {
        Some(OwnedSource(source.read_range(
            0,
            source.len() as usize,
            revium_analysis::MAX_BYTES,
        )?))
    } else {
        None
    };
    let verify_source: &dyn ByteSource = match owned_source.as_ref() {
        Some(buf) => buf,
        None => &source,
    };
    let owned_sparse = if has_misses {
        match verify_source.as_slice() {
            Some(_) => None,
            None => Some(SparseBytes::from_source(verify_source)?),
        }
    } else {
        None
    };
    let verify_image = if has_misses {
        Some(match (verify_source.as_slice(), owned_sparse.as_ref()) {
            (Some(slice), _) => Image::parse(slice)?,
            (None, Some(sparse)) => Image::parse_sparse(sparse)?,
            (None, None) => unreachable!(),
        })
    } else {
        None
    };
    let mut verifier = verify_image
        .as_ref()
        .map(|img| BatchVerifyContext::new(verify_source, img));

    // M4: Emit entries in requested order, fetching missing VAs in bounded worker
    // chunks only as needed (1 worker call in the common case; stops immediately
    // on `--max-output-bytes` truncation without spawning further chunks).
    let mut cursor = 0usize;
    while cursor < slice.len() {
        let va = slice[cursor];
        let ready_to_emit = hit_reports[cursor].is_some() || miss_map.contains_key(&va);
        if !ready_to_emit {
            let mut seen = HashSet::new();
            let pending_misses: Vec<u64> = slice[cursor..]
                .iter()
                .enumerate()
                .filter_map(|(offset, &mva)| {
                    let idx = cursor + offset;
                    if hit_reports[idx].is_none()
                        && !miss_map.contains_key(&mva)
                        && seen.insert(mva)
                    {
                        Some(mva)
                    } else {
                        None
                    }
                })
                .collect();

            let miss_opts = BatchOptions {
                resolved_starts: Some(pending_misses.clone()),
                ..opts.clone()
            };
            let deadline = miss_opts.worker_deadline(pending_misses.len());
            let req = BatchWorkerRequest {
                options: miss_opts,
                mode: BatchWorkerMode::Reports {
                    discover_if_empty: false,
                },
            };
            let raw = worker::run_batch_source(
                &source,
                &req,
                worker::WorkerLimits::batch(deadline),
                stats,
            )?;
            let resp: BatchWorkerReportsResponse = serde_json::from_slice(&raw)?;
            ensure!(
                !resp.entries.is_empty(),
                "batch worker returned no entries for missing VAs"
            );

            image_meta = resp.image;
            load_ms = load_ms.saturating_add(resp.load_ms);
            if !first_recorded && resp.first_result_ms > 0 {
                first_result_ms = resp.first_result_ms;
                first_recorded = true;
            }
            worker_rss = worker_rss.into_iter().chain(resp.peak_rss_bytes).max();
            summary_hits = summary_hits.saturating_add(resp.summary_hits);
            summary_misses = summary_misses.saturating_add(resp.summary_misses);
            analysis_ms =
                analysis_ms.saturating_add(resp.entries.iter().map(|e| e.elapsed_ms).sum::<u64>());

            let mut to_store: Vec<(CacheKey, Vec<u8>)> = Vec::new();
            for w_entry in resp.entries {
                let mut eff_status = w_entry.status;
                let mut eff_error = w_entry.error;
                let mut validated_bytes: Option<Vec<u8>> = None;

                if matches!(
                    eff_status,
                    BatchEntryStatus::Ready | BatchEntryStatus::Partial
                ) && let Some(ref json_str) = w_entry.report_json
                {
                    let bytes = json_str.as_bytes();
                    match serde_json::from_slice::<Report>(bytes) {
                        Ok(report) => {
                            let ver_start = std::time::Instant::now();
                            let ver_res = ensure_not_cancelled(&report).and_then(|()| {
                                if let Some(ref mut v) = verifier {
                                    v.verify_report(&report, flow_budget)
                                } else {
                                    report.verify_sources_with_budget(&source, flow_budget)
                                }
                            });
                            verification_ns =
                                verification_ns.saturating_add(ver_start.elapsed().as_nanos());
                            if let Err(e) = ver_res {
                                eff_status = BatchEntryStatus::Error;
                                eff_error = Some(e.to_string());
                            } else {
                                let entry_bytes: u64 = report
                                    .graph
                                    .lines
                                    .values()
                                    .map(|l| l.bytes.len() as u64)
                                    .sum();
                                bytes_verified = bytes_verified.saturating_add(entry_bytes);
                                let owned = bytes.to_vec();
                                let key = explain_cache_key(
                                    meta,
                                    schema_ver,
                                    w_entry.va,
                                    opts.max_blocks,
                                    opts.max_insns,
                                );
                                to_store.push((key, owned.clone()));
                                validated_bytes = Some(owned);
                            }
                        }
                        Err(e) => {
                            eff_status = BatchEntryStatus::Error;
                            eff_error = Some(e.to_string());
                        }
                    }
                }

                miss_map.insert(
                    w_entry.va,
                    MissResult {
                        status: eff_status,
                        report_bytes: validated_bytes,
                        error: eff_error,
                        elapsed_ms: w_entry.elapsed_ms,
                    },
                );
            }
            if !to_store.is_empty() {
                db.cache_put_many(&to_store)?;
            }
        }

        let (entry, is_hit) = if let Some(report) = hit_reports[cursor].take() {
            let status = match &report.flow {
                Flow::Ready(_) => BatchEntryStatus::Ready,
                Flow::Partial(_) => BatchEntryStatus::Partial,
            };
            let overlay = overlay_for_root(&journal, report.graph.root);
            let e = render_batch_entry(RenderEntryInput {
                index: entries.len(),
                va,
                status,
                cache: CacheTag::Hit,
                report: Some(&report),
                error: None,
                elapsed_ms: 0,
                is_pe,
                mode: opts.mode,
                partial_flag: opts.partial,
                overlay: &overlay,
            });
            (e, true)
        } else if let Some(mr) = miss_map.get(&va) {
            let parsed_report = mr
                .report_bytes
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Report>(b).ok());
            let overlay = parsed_report
                .as_ref()
                .map(|r| overlay_for_root(&journal, r.graph.root));
            let e = render_batch_entry(RenderEntryInput {
                index: entries.len(),
                va,
                status: mr.status,
                cache: CacheTag::Miss,
                report: parsed_report.as_ref(),
                error: mr.error.clone(),
                elapsed_ms: mr.elapsed_ms,
                is_pe,
                mode: opts.mode,
                partial_flag: opts.partial,
                overlay: overlay.as_ref().unwrap_or(&empty_overlay),
            });
            (e, false)
        } else {
            let e = render_batch_entry(RenderEntryInput {
                index: entries.len(),
                va,
                status: BatchEntryStatus::Error,
                cache: CacheTag::Miss,
                report: None,
                error: Some("missing worker result for requested VA".into()),
                elapsed_ms: 0,
                is_pe,
                mode: opts.mode,
                partial_flag: opts.partial,
                overlay: &empty_overlay,
            });
            (e, false)
        };

        let ser_start = std::time::Instant::now();
        let entry_bytes = serde_json::to_vec(&entry).map_or(usize::MAX, |v| v.len());
        serialization_ns = serialization_ns.saturating_add(ser_start.elapsed().as_nanos());
        let next_bytes = used_bytes.saturating_add(entry_bytes);
        if next_bytes > opts.max_output_bytes {
            truncated = true;
            break;
        }
        used_bytes = next_bytes;
        if is_hit {
            cache_hits += 1;
        } else {
            cache_misses += 1;
        }
        if !first_recorded {
            first_result_ms = wall_start.elapsed().as_millis() as u64;
            first_recorded = true;
        }
        summary.record(entry.status);
        entries.push(entry);
        cursor += 1;
    }

    summary.truncated = truncated;
    let total_wall_ms = (wall_start.elapsed().as_millis() as u64).max(first_result_ms);
    let envelope = BatchEnvelope {
        schema: SCHEMA_NAME.to_owned(),
        analysis_version: ANALYSIS_VERSION,
        mode: opts.mode.as_str().to_owned(),
        selection: selection.to_owned(),
        image: image_meta,
        settings: BatchSettings::from_options(&opts, true),
        summary,
        metrics: BatchMetrics {
            load_ms,
            first_result_ms,
            total_wall_ms,
            analysis_ms,
            verification_ms: (verification_ns / 1_000_000) as u64,
            serialization_ms: (serialization_ns / 1_000_000) as u64,
            peak_rss_bytes: peak_rss_bytes().into_iter().chain(worker_rss).max(),
            cache_hits,
            cache_misses,
            summary_hits,
            summary_misses,
            summary_builds: summary_misses as u64,
            facts_read: summary_hits as u64,
            bytes_verified,
        },
        entries,
    };
    write_envelope(&envelope, opts.json, &mut out)
}
