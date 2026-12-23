//! Bounded read-only projection of a function discovery catalog page for MCP/CLI review.
use super::{View, addr, native};
use revium_analysis::functions::Catalog;

/// Maximum candidate records included in a single prepared catalog view,
/// safely below `View::validate`'s 20,000-record and 8 MiB view limits even
/// under worst-case escaped label lengths.
pub const MAX_CATALOG_VIEW_RECORDS: usize = 2048;

fn truncate_utf8_with_ellipsis(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut cut = max_bytes.saturating_sub(3);
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    text.push_str("...");
}

impl View {
    /// Project a paged function discovery [`Catalog`] into an immutable,
    /// parent-cited `revium.view/1` without altering default R4 views.
    pub fn project_catalog(catalog: &Catalog, snapshot: String, revision: i64) -> Self {
        let root_va = catalog.rows.keys().next().copied().unwrap_or(0);
        let mut records = Vec::new();
        let summary_id = "catalog:summary".to_owned();
        let emitted = catalog.rows.len().min(MAX_CATALOG_VIEW_RECORDS);
        let view_capped = catalog.rows.len() > MAX_CATALOG_VIEW_RECORDS;
        let effective_next = if view_capped {
            catalog
                .rows
                .keys()
                .nth(MAX_CATALOG_VIEW_RECORDS - 1)
                .copied()
        } else {
            catalog.next_after
        };
        let next_tag = effective_next.map_or_else(|| "none".to_owned(), addr);
        let total = if catalog.total == 0 {
            catalog.rows.len()
        } else {
            catalog.total
        };
        let summary_text = format!(
            "showing={emitted} total={total} rejected={} duplicates={} truncated={} view_capped={} next_after={next_tag}",
            catalog.rejected, catalog.duplicate_starts, catalog.truncated, view_capped,
        );
        records.push(native(
            summary_id.clone(),
            "catalog",
            summary_text.clone(),
            root_va,
            vec![],
        ));

        for (&va, candidate) in catalog.rows.iter().take(MAX_CATALOG_VIEW_RECORDS) {
            let mut text = format!("{}  [{}]", candidate.label(va), candidate.evidence());
            if let Some(end) = candidate.unwind_end {
                text.push_str(&format!("  unwind_end={}", addr(end)));
            }
            if let Some(end) = candidate.runtime_end {
                text.push_str(&format!("  runtime_end={}", addr(end)));
            }
            truncate_utf8_with_ellipsis(&mut text, 4000);
            records.push(native(
                format!("catalog_fn:{va:x}"),
                "catalog_candidate",
                text,
                va,
                vec![summary_id.clone()],
            ));
        }

        for (idx, diag) in catalog.diagnostics.iter().take(64).enumerate() {
            let mut text = diag.clone();
            truncate_utf8_with_ellipsis(&mut text, 4000);
            records.push(native(
                format!("catalog:diag:{idx}"),
                "catalog_diagnostic",
                text,
                root_va,
                vec![summary_id.clone()],
            ));
        }

        let mut coverage = format!("function catalog: {summary_text}");
        truncate_utf8_with_ellipsis(&mut coverage, 512);

        Self {
            schema: "revium.view/1".into(),
            snapshot,
            revision: revision.to_string(),
            root: addr(root_va),
            coverage,
            records,
            providers: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use revium_analysis::functions::{Candidate, Catalog, PageQuery};

    #[test]
    fn catalog_view_round_trips_and_paginates_via_session() -> anyhow::Result<()> {
        let mut full = Catalog::default();
        for i in 0..60 {
            let va = 0x401000 + (i as u64) * 16;
            full.rows.insert(
                va,
                Candidate {
                    entry: i == 0,
                    elf_unwind: true,
                    unwind_end: Some(va + 12),
                    ..Default::default()
                },
            );
        }
        full.total = full.rows.len();
        full.duplicate_starts = 3;
        let page = full.paginate(&PageQuery {
            after: None,
            limit: Some(40),
            evidence: None,
        })?;
        let snapshot = "a".repeat(64);
        let view = View::project_catalog(&page, snapshot.clone(), 0);
        let encoded = view.encode()?;
        let grant = crate::digest(&encoded);
        let session = crate::Session::open(&encoded, &grant, 60)?;

        let desc = session
            .call("describe_view", serde_json::json!({}))
            .map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(desc["count"], 41); // 1 summary + 40 candidates
        assert!(
            desc["coverage"]
                .as_str()
                .unwrap()
                .contains("showing=40 total=60")
        );

        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut args = serde_json::json!({
                "view": grant,
                "snapshot": snapshot,
                "kind": "catalog_candidate",
                "limit": 15,
            });
            if let Some(c) = &cursor {
                args["cursor"] = serde_json::json!(c);
            }
            let reply = session
                .call("list_entities", args)
                .map_err(|e| anyhow::anyhow!(e))?;
            for rec in reply["records"].as_array().unwrap() {
                seen.push(rec["id"].as_str().unwrap().to_owned());
            }
            cursor = reply["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(seen.len(), 40);
        assert_eq!(seen[0], "catalog_fn:401000");
        assert_eq!(seen[39], format!("catalog_fn:{:x}", 0x401000 + 39 * 16));
        Ok(())
    }

    #[test]
    fn catalog_view_truncates_multibyte_utf8_safely_and_reports_capped_cursor() -> anyhow::Result<()>
    {
        let mut catalog = Catalog::default();
        // 4-byte UTF-8 emojis straddling byte 3997.
        let wide_name = "🦀".repeat(1200);
        for i in 0..(MAX_CATALOG_VIEW_RECORDS + 5) {
            let va = 0x401000 + (i as u64) * 16;
            catalog.rows.insert(
                va,
                Candidate {
                    names: if i == 0 {
                        vec![wide_name.clone()]
                    } else {
                        vec![]
                    },
                    elf_unwind: true,
                    ..Default::default()
                },
            );
        }
        catalog.total = catalog.rows.len();
        catalog.diagnostics.push("é".repeat(2500));

        let view = View::project_catalog(&catalog, "b".repeat(64), 1);
        let encoded = view.encode()?;
        let decoded = View::decode(&encoded)?;
        let summary = &decoded.records[0];
        let expected_last = 0x401000 + ((MAX_CATALOG_VIEW_RECORDS - 1) as u64) * 16;
        assert!(summary.text.contains("view_capped=true"));
        assert!(
            summary
                .text
                .contains(&format!("next_after=0x{expected_last:x}"))
        );
        assert!(decoded.records[1].text.len() <= 4000);
        assert!(decoded.records[1].text.ends_with("..."));
        let diag = decoded
            .records
            .iter()
            .find(|r| r.kind == "catalog_diagnostic")
            .unwrap();
        assert!(diag.text.len() <= 4000);
        assert!(diag.text.ends_with("..."));
        Ok(())
    }
}
