//! Persistent validated cache execution for `revium <project> inspect`.

use crate::{
    input,
    render::{self, Query},
    worker,
};
use anyhow::Result;
use revium_analysis::{MAX_BYTES, semantics::ANALYSIS_VERSION};
use revium_project::{CacheKey, CacheOutcome, Project, SnapshotMeta, hash_hex};
use std::{io::Write, path::Path};

pub(crate) fn recipe_hash(meta: &SnapshotMeta) -> String {
    let canonical = format!("recipe={}|loader=v1", meta.manifest.recipe_str());
    hash_hex(canonical.as_bytes())
}

pub(crate) fn cache_key_for(
    meta: &SnapshotMeta,
    schema_version: i64,
    debug_sha256: &str,
    query: &Query,
) -> (CacheKey, Query) {
    let (query_kind, scope, flags_canon, worker_query) = match query {
        Query::Info => ("info", "all".to_owned(), "v1".to_owned(), Query::Info),
        Query::Map { value, from_file } => (
            "map",
            format!("{value:#x}"),
            format!("from_file={from_file}"),
            Query::Map {
                value: *value,
                from_file: *from_file,
            },
        ),
        Query::Symbols { name, json } => (
            "symbols",
            if !name.is_empty() && name.len() <= 120 {
                name.clone()
            } else {
                hash_hex(name.as_bytes())
            },
            format!("name={}|json={json}", hash_hex(name.as_bytes())),
            Query::Symbols {
                name: name.clone(),
                json: *json,
            },
        ),
        Query::Summary { start, local, json } => (
            "summary",
            start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
            format!("local={local}|json={json}"),
            Query::Summary {
                start: *start,
                local: *local,
                json: *json,
            },
        ),
        Query::Lookup {
            va,
            start,
            direction,
            json,
        } => (
            "lookup",
            format!("{va:#x}"),
            format!("start={start:?}|direction={direction}|json={json}"),
            Query::Lookup {
                va: *va,
                start: *start,
                direction: direction.clone(),
                json: *json,
            },
        ),
        Query::Xrefs {
            start,
            local,
            va,
            debug: _,
            json: _,
        } => (
            "xrefs",
            start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
            format!("local={local}|va={va:?}|json=true"),
            Query::Xrefs {
                start: *start,
                local: *local,
                va: *va,
                debug: None,
                json: true,
            },
        ),
        Query::Functions {
            start,
            limit,
            after,
            evidence,
            no_calls,
            json,
        } => (
            "functions",
            start.map_or_else(|| "all".into(), |v| format!("{v:#x}")),
            format!(
                "limit={limit:?}|after={after:?}|evidence={evidence:?}|no_calls={no_calls}|json={json}"
            ),
            Query::Functions {
                start: *start,
                limit: *limit,
                after: *after,
                evidence: evidence.clone(),
                no_calls: *no_calls,
                json: *json,
            },
        ),
        Query::Strings { limit } => (
            "strings",
            "all".to_owned(),
            format!("limit={limit}"),
            Query::Strings { limit: *limit },
        ),
        // Share the underlying validated Explain JSON Report across Explain and Pseudocode
        // so analyst overlays (rename, set-type) render immediately with zero re-decode!
        Query::Pseudocode { start, .. } => (
            "explain",
            start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
            "local=false|effects=false|json=true".to_owned(),
            Query::Explain {
                start: *start,
                local: false,
                effects: false,
                max_blocks: None,
                max_insns: None,
                json: true,
            },
        ),
        Query::Memory { start, local, json } => (
            "memory",
            start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
            format!("local={local}|json={json}"),
            Query::Memory {
                start: *start,
                local: *local,
                json: *json,
            },
        ),
        Query::Types { start, local, .. } => (
            "types",
            start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
            format!("local={local}|json=true"),
            Query::Types {
                start: *start,
                local: *local,
                json: true,
            },
        ),
        Query::Calls {
            start,
            local,
            summaries,
            json,
        } => (
            "calls",
            start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
            format!("local={local}|summaries={summaries}|json={json}"),
            Query::Calls {
                start: *start,
                local: *local,
                summaries: *summaries,
                json: *json,
            },
        ),
        Query::Explain {
            start,
            local,
            effects,
            max_blocks,
            max_insns,
            json,
        } => {
            let norm_blocks =
                max_blocks.filter(|&b| b != revium_analysis::semantics::DEFAULT_FLOW_BLOCKS);
            let norm_insns =
                max_insns.filter(|&n| n != revium_analysis::semantics::DEFAULT_FLOW_INSNS);
            let flags = if norm_blocks.is_none() && norm_insns.is_none() {
                format!("local={local}|effects={effects}|json={json}")
            } else {
                format!(
                    "local={local}|effects={effects}|json={json}|max_blocks={norm_blocks:?}|max_insns={norm_insns:?}"
                )
            };
            (
                "explain",
                start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
                flags,
                Query::Explain {
                    start: *start,
                    local: *local,
                    effects: *effects,
                    max_blocks: *max_blocks,
                    max_insns: *max_insns,
                    json: *json,
                },
            )
        }
        Query::Structure {
            start,
            local,
            max_lines,
            max_seen,
            json,
        } => (
            "structure",
            start.map_or_else(|| "entry".into(), |v| format!("{v:#x}")),
            format!("local={local}|max_lines={max_lines:?}|max_seen={max_seen:?}|json={json}"),
            Query::Structure {
                start: *start,
                local: *local,
                max_lines: *max_lines,
                max_seen: *max_seen,
                json: *json,
            },
        ),
        Query::Listing { va, count } => (
            "listing",
            format!("{va:#x}"),
            format!("count={count}"),
            Query::Listing {
                va: *va,
                count: *count,
            },
        ),
        Query::DecompileAll { .. } => unreachable!("DecompileAll uses run_decompile_all_inspect"),
    };

    let key = CacheKey {
        input_sha256: meta.manifest.artifact.clone(),
        debug_sha256: debug_sha256.to_owned(),
        recipe_hash: recipe_hash(meta),
        analysis_version: ANALYSIS_VERSION,
        schema_version,
        query_kind: query_kind.to_owned(),
        scope,
        flags_hash: hash_hex(flags_canon.as_bytes()),
    };
    (key, worker_query)
}

pub(crate) struct FetchOpts<'a> {
    pub(crate) meta: &'a SnapshotMeta,
    pub(crate) key: &'a CacheKey,
    pub(crate) debug_bytes: Option<&'a [u8]>,
    pub(crate) no_cache: bool,
    pub(crate) stats: bool,
}

pub(crate) fn fetch_or_compute<FHit, FFresh>(
    db: &mut Project,
    opts: &FetchOpts<'_>,
    worker_query: Query,
    validate_hit: FHit,
    validate_fresh: FFresh,
) -> Result<Vec<u8>>
where
    FHit: Fn(&[u8]) -> Result<()>,
    FFresh: Fn(&[u8], &dyn revium_core::ByteSource) -> Result<()>,
{
    let FetchOpts {
        meta,
        key,
        debug_bytes,
        no_cache,
        stats,
    } = *opts;
    if no_cache {
        if stats {
            eprintln!("cache=bypass query={} scope={}", key.query_kind, key.scope);
        }
        let source = db.open_source(meta)?;
        let raw = worker::run_source_with_debug(&source, debug_bytes, Some(worker_query), stats)?;
        validate_fresh(&raw, &source)?;
        return Ok(raw);
    }

    let status;
    let mut cached_payload = None;
    match db.cache_get(key)? {
        CacheOutcome::Hit(bytes) => {
            if validate_hit(&bytes).is_ok() {
                status = "hit";
                cached_payload = Some(bytes);
            } else {
                let _ = db.cache_evict(key);
                status = "corrupt";
            }
        }
        CacheOutcome::Miss => {
            status = "miss";
        }
        CacheOutcome::Corrupt(_) => {
            status = "corrupt";
        }
        CacheOutcome::Unavailable => {
            status = "bypass";
        }
    }

    if let Some(bytes) = cached_payload {
        if stats {
            eprintln!(
                "cache={status} query={} scope={} bytes={}",
                key.query_kind,
                key.scope,
                bytes.len()
            );
        }
        return Ok(bytes);
    }

    if stats {
        eprintln!(
            "cache={status} query={} scope={}",
            key.query_kind, key.scope
        );
    }
    let source = db.open_source(meta)?;
    let raw = worker::run_source_with_debug(&source, debug_bytes, Some(worker_query), stats)?;
    validate_fresh(&raw, &source)?;
    if status != "bypass" {
        db.cache_put(key, &raw)?;
    }
    Ok(raw)
}

pub(crate) fn ensure_not_cancelled(report: &revium_analysis::semantics::Report) -> Result<()> {
    if matches!(
        &report.flow,
        revium_analysis::semantics::Flow::Partial(r) if r.contains("analysis cancelled")
    ) {
        anyhow::bail!("analysis cancelled");
    }
    Ok(())
}

pub(crate) fn run_inspect(
    path: &Path,
    snapshot: Option<&str>,
    no_cache: bool,
    query: Query,
    stats: bool,
    mut out: impl Write,
) -> Result<()> {
    let mut db = Project::open(path)?;
    let meta = db.load_meta(snapshot)?;
    let schema_ver = db.schema_version()?;

    if let Query::DecompileAll {
        starts,
        starts_file,
        mode,
        partial,
        max_blocks,
        max_insns,
        max_entries,
        max_output_bytes,
        timeout_ms,
        no_shared_summaries,
        json,
    } = query
    {
        let opts = crate::batch::BatchOptions::from_cli(
            starts,
            starts_file.as_deref(),
            mode,
            partial,
            max_blocks,
            max_insns,
            max_entries,
            max_output_bytes,
            timeout_ms,
            no_shared_summaries,
            json,
        )?;
        return crate::cache_exec_batch::run_decompile_all_inspect(
            &mut db, &meta, schema_ver, opts, no_cache, stats, out,
        );
    }

    let debug_bytes = match &query {
        Query::Xrefs {
            debug: Some(dbg_path),
            ..
        } => Some(input::read_bounded(dbg_path, MAX_BYTES)?),
        _ => None,
    };
    let debug_sha = debug_bytes.as_deref().map(hash_hex).unwrap_or_default();

    let (key, worker_query) = cache_key_for(&meta, schema_ver, &debug_sha, &query);
    let opts = FetchOpts {
        meta: &meta,
        key: &key,
        debug_bytes: debug_bytes.as_deref(),
        no_cache,
        stats,
    };

    match query {
        Query::Pseudocode {
            ssa,
            c_like,
            partial,
            c_valid,
            json,
            dependencies,
            ..
        } => {
            let raw = fetch_or_compute(
                &mut db,
                &opts,
                worker_query,
                |bytes| {
                    let report: revium_analysis::semantics::Report = serde_json::from_slice(bytes)?;
                    ensure_not_cancelled(&report)?;
                    Ok(())
                },
                |bytes, source| {
                    let report: revium_analysis::semantics::Report = serde_json::from_slice(bytes)?;
                    ensure_not_cancelled(&report)?;
                    report.verify_sources_with(source)?;
                    Ok(())
                },
            )?;
            let report: revium_analysis::semantics::Report = serde_json::from_slice(&raw)?;
            let journal = db.journal_meta(&meta)?;
            let overlay = revium_analysis::semantics::AnalystOverlay {
                labels: journal.labels.clone(),
                type_decisions: journal
                    .decisions_for_root(report.graph.root)
                    .into_iter()
                    .map(
                        |(target, spec)| revium_analysis::semantics::AnalystTypeDecision {
                            target,
                            spec,
                        },
                    )
                    .collect(),
            };
            if c_valid {
                render::write_c_valid_with_overlay(
                    &report,
                    meta.manifest.is_pe(),
                    json,
                    &overlay,
                    &mut out,
                )?;
            } else {
                render::write_pseudocode_with_overlay_and_partial(
                    &report,
                    meta.manifest.is_pe(),
                    ssa,
                    c_like,
                    partial,
                    dependencies,
                    &overlay,
                    &mut out,
                )?;
            }
        }
        Query::Xrefs { json, .. } => {
            let raw = fetch_or_compute(
                &mut db,
                &opts,
                worker_query,
                |bytes| {
                    let _: revium_analysis::symbols::ReferencesBundle =
                        serde_json::from_slice(bytes)?;
                    Ok(())
                },
                |bytes, _| {
                    let _: revium_analysis::symbols::ReferencesBundle =
                        serde_json::from_slice(bytes)?;
                    Ok(())
                },
            )?;
            let mut bundle: revium_analysis::symbols::ReferencesBundle =
                serde_json::from_slice(&raw)?;
            let journal = db.journal_meta(&meta)?;
            bundle.apply_analyst_labels(&journal.labels);
            if json {
                serde_json::to_writer(&mut out, &bundle)?;
                writeln!(out)?;
            } else {
                render::write_xrefs_bundle(&bundle, &mut out)?;
            }
        }
        Query::Types { json, .. } => {
            let raw = fetch_or_compute(
                &mut db,
                &opts,
                worker_query,
                |bytes| {
                    let _: revium_analysis::semantics::TypeReport = serde_json::from_slice(bytes)?;
                    Ok(())
                },
                |bytes, _| {
                    let _: revium_analysis::semantics::TypeReport = serde_json::from_slice(bytes)?;
                    Ok(())
                },
            )?;
            let mut report: revium_analysis::semantics::TypeReport = serde_json::from_slice(&raw)?;
            let journal = db.journal_meta(&meta)?;
            report.analyst_decisions = journal
                .decisions_for_root(report.root)
                .into_iter()
                .map(
                    |(target, spec)| revium_analysis::semantics::AnalystTypeDecision {
                        target,
                        spec,
                    },
                )
                .collect();
            if json {
                serde_json::to_writer(&mut out, &report)?;
                writeln!(out)?;
            } else {
                render::write_type_report(&report, &mut out)?;
            }
        }
        other => {
            let explain_budget = match other {
                Query::Explain {
                    json: true,
                    max_blocks,
                    max_insns,
                    ..
                } => Some(render::flow_budget_from_args(max_blocks, max_insns)?),
                _ => None,
            };
            let is_explain_json = explain_budget.is_some();
            let is_json = matches!(
                other,
                Query::Functions { json: true, .. }
                    | Query::Explain { json: true, .. }
                    | Query::Structure { json: true, .. }
                    | Query::Calls { json: true, .. }
                    | Query::Memory { json: true, .. }
                    | Query::Symbols { json: true, .. }
                    | Query::Summary { json: true, .. }
                    | Query::Lookup { json: true, .. }
            );
            let raw = fetch_or_compute(
                &mut db,
                &opts,
                worker_query,
                |bytes| {
                    if is_explain_json {
                        let report: revium_analysis::semantics::Report =
                            serde_json::from_slice(bytes)?;
                        ensure_not_cancelled(&report)?;
                    } else if is_json {
                        let _: serde_json::Value = serde_json::from_slice(bytes)?;
                    } else {
                        let _ = std::str::from_utf8(bytes)?;
                    }
                    Ok(())
                },
                |bytes, source| {
                    if let Some(budget) = explain_budget {
                        let report: revium_analysis::semantics::Report =
                            serde_json::from_slice(bytes)?;
                        ensure_not_cancelled(&report)?;
                        report.verify_sources_with_budget(source, budget)?;
                    } else if is_json {
                        let _: serde_json::Value = serde_json::from_slice(bytes)?;
                    } else {
                        let _ = std::str::from_utf8(bytes)?;
                    }
                    Ok(())
                },
            )?;
            out.write_all(&raw)?;
        }
    }
    Ok(())
}
