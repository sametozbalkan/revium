//! Bounded read-only projection of symbols, imports, relocations, conflicts, and xrefs for MCP.
use super::{Record, View, addr, native};
use revium_analysis::symbols::ReferencesBundle;

/// Conservative record cap and cumulative serialized byte budget keeping
/// `View::project_symbols` strictly within `View::validate`'s 20,000-record
/// and `MAX_VIEW` (8 MiB) limits even under worst-case JSON escaping.
pub const MAX_SYMBOL_VIEW_RECORDS: usize = 4096;
pub const MAX_SYMBOL_VIEW_BYTES: usize = 6 * 1024 * 1024;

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

fn push_bounded(
    records: &mut Vec<Record>,
    bytes_used: &mut usize,
    view_capped: &mut bool,
    record: Record,
) -> bool {
    if records.len() >= MAX_SYMBOL_VIEW_RECORDS {
        *view_capped = true;
        return false;
    }
    let size = serde_json::to_vec(&record).map_or(usize::MAX, |v| v.len() + 2);
    if bytes_used.saturating_add(size) > MAX_SYMBOL_VIEW_BYTES {
        *view_capped = true;
        return false;
    }
    *bytes_used += size;
    records.push(record);
    true
}

impl View {
    /// Project a [`ReferencesBundle`] (symbols, conflicts, imports, relocations,
    /// debug identity, and bidirectional xrefs) as a bounded, parent-cited
    /// `revium.view/1` without altering default R4 views.
    pub fn project_symbols(bundle: &ReferencesBundle, snapshot: String, revision: i64) -> Self {
        let mut records = Vec::new();
        let summary_id = format!("symbols:summary:{:x}", bundle.root);
        let syms = &bundle.symbols;
        let xrefs = &bundle.xrefs;

        // Reserve slot 0 for the summary record; finalize its text after knowing `view_capped`.
        records.push(native(
            summary_id.clone(),
            "symbols_summary",
            String::new(),
            bundle.root,
            vec![],
        ));
        let mut bytes_used = 4096usize;
        let mut view_capped = false;

        for (idx, imp) in syms.imports.iter().enumerate() {
            let lib = imp.library.as_deref().unwrap_or("-");
            let thunk = imp.thunk_va.map_or_else(|| "none".into(), addr);
            let mut text = format!(
                "{} lib={} slot={} thunk={} kind={}",
                imp.display_name(),
                lib,
                addr(imp.slot_va),
                thunk,
                imp.reloc_kind
            );
            truncate_utf8_with_ellipsis(&mut text, 4000);
            if !push_bounded(
                &mut records,
                &mut bytes_used,
                &mut view_capped,
                native(
                    format!("import:{idx}:{:x}", imp.slot_va),
                    "import",
                    text,
                    imp.slot_va,
                    vec![summary_id.clone()],
                ),
            ) {
                break;
            }
        }

        for (idx, conflict) in syms.conflicts.iter().enumerate() {
            let names = conflict
                .names
                .iter()
                .map(|n| format!("{}({})", n.name, n.source))
                .collect::<Vec<_>>()
                .join(" | ");
            let mut text = format!("conflict at {}: {names}", addr(conflict.va));
            truncate_utf8_with_ellipsis(&mut text, 4000);
            if !push_bounded(
                &mut records,
                &mut bytes_used,
                &mut view_capped,
                native(
                    format!("sym_conflict:{idx}:{:x}", conflict.va),
                    "symbol_conflict",
                    text,
                    conflict.va,
                    vec![summary_id.clone()],
                ),
            ) {
                break;
            }
        }

        for (idx, rel) in syms.relocations.iter().enumerate() {
            let sym = rel.symbol.as_deref().unwrap_or("-");
            let mut text = format!(
                "{} {} sym={} addend={} sec={}",
                addr(rel.va),
                rel.kind,
                sym,
                rel.addend,
                rel.section
            );
            truncate_utf8_with_ellipsis(&mut text, 4000);
            if !push_bounded(
                &mut records,
                &mut bytes_used,
                &mut view_capped,
                native(
                    format!("reloc:{idx}:{:x}", rel.va),
                    "relocation",
                    text,
                    rel.va,
                    vec![summary_id.clone()],
                ),
            ) {
                break;
            }
        }

        for (idx, sym) in syms.symbols.iter().enumerate() {
            let mut text = format!("{} [{}]", sym.name, sym.source);
            if let Some(bind) = &sym.binding {
                text.push_str(&format!(" bind={bind}"));
            }
            if let Some(sz) = sym.size {
                text.push_str(&format!(" size={sz}"));
            }
            truncate_utf8_with_ellipsis(&mut text, 4000);
            if !push_bounded(
                &mut records,
                &mut bytes_used,
                &mut view_capped,
                native(
                    format!("sym:{idx}:{:x}", sym.va),
                    "symbol_provenance",
                    text,
                    sym.va,
                    vec![summary_id.clone()],
                ),
            ) {
                break;
            }
        }

        for (idx, edge) in xrefs.edges.iter().enumerate() {
            let mut text = format!(
                "{} [{}] unresolved={} writable_slot={}",
                edge.kind, edge.provenance, edge.unresolved, edge.writable_slot
            );
            if let Some(name) = &edge.target_name {
                text.push_str(&format!(" target={name}"));
            }
            if let Some(lib) = &edge.target_library {
                text.push_str(&format!(" lib={lib}"));
            }
            if let Some(slot) = edge.via_slot {
                text.push_str(&format!(" slot={}", addr(slot)));
            }
            if let Some(thunk) = edge.via_thunk {
                text.push_str(&format!(" thunk={}", addr(thunk)));
            }
            truncate_utf8_with_ellipsis(&mut text, 4000);
            let mut rec = native(
                format!("xref:{idx}:{:x}", edge.from),
                "xref",
                text,
                edge.from,
                vec![summary_id.clone()],
            );
            rec.target = edge.to.map(addr);
            if !push_bounded(&mut records, &mut bytes_used, &mut view_capped, rec) {
                break;
            }
        }

        let mut summary_text = format!(
            "format={} debug_status={} symbols={} conflicts={} imports={} relocations={} xrefs={} resolved_imports={} resolved_relocs={} unresolved={} view_capped={}",
            syms.format,
            syms.debug_status,
            syms.symbols.len(),
            syms.conflicts.len(),
            syms.imports.len(),
            syms.relocations.len(),
            xrefs.edges.len(),
            xrefs.resolved_imports,
            xrefs.resolved_relocs,
            xrefs.unresolved_count,
            view_capped,
        );
        if let Some(bid) = &syms.debug_identity.elf_build_id {
            summary_text.push_str(&format!(" build_id={bid}"));
        }
        if let Some(guid) = &syms.debug_identity.pe_pdb_guid {
            summary_text.push_str(&format!(
                " pdb_guid={guid} pdb_age={}",
                syms.debug_identity.pe_pdb_age.unwrap_or(0)
            ));
        }
        truncate_utf8_with_ellipsis(&mut summary_text, 4000);
        records[0].text = summary_text.clone();

        let mut coverage = format!("symbols & xrefs: {summary_text}");
        truncate_utf8_with_ellipsis(&mut coverage, 512);

        Self {
            schema: "revium.view/1".into(),
            snapshot,
            revision: revision.to_string(),
            root: addr(bundle.root),
            coverage,
            records,
            providers: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use revium_analysis::symbols::{
        ConflictName, DebugIdentity, ImportEntry, RelocationEntry, SymbolConflict, SymbolRecord,
        SymbolsReport, XrefEdge, XrefReport,
    };

    #[test]
    fn symbols_view_round_trips_and_serves_via_session() -> anyhow::Result<()> {
        let bundle = ReferencesBundle {
            root: 0x401000,
            local: false,
            symbols: SymbolsReport {
                format: "ELF64".into(),
                debug_identity: DebugIdentity {
                    elf_build_id: Some("aabbccdd".into()),
                    ..Default::default()
                },
                debug_status: "matched_build_id".into(),
                needed_libraries: vec!["libc.so.6".into()],
                symbols: vec![SymbolRecord {
                    va: 0x401000,
                    name: "main".into(),
                    source: "elf_debug_symtab".into(),
                    size: Some(32),
                    binding: Some("global".into()),
                    truncated_name: false,
                }],
                conflicts: vec![SymbolConflict {
                    va: 0x401000,
                    names: vec![
                        ConflictName {
                            name: "main".into(),
                            source: "elf_debug_symtab".into(),
                        },
                        ConflictName {
                            name: "main_dwarf".into(),
                            source: "elf_dwarf_subprogram".into(),
                        },
                    ],
                }],
                imports: vec![ImportEntry {
                    library: None,
                    name: Some("free".into()),
                    ordinal: None,
                    slot_va: 0x404000,
                    thunk_va: Some(0x401080),
                    reloc_kind: "R_X86_64_JUMP_SLOT".into(),
                }],
                relocations: vec![RelocationEntry {
                    va: 0x404000,
                    kind: "R_X86_64_JUMP_SLOT".into(),
                    symbol: Some("free".into()),
                    addend: 0,
                    section: ".rela.plt".into(),
                }],
                truncated: false,
                diagnostics: vec![],
            },
            xrefs: XrefReport {
                edges: vec![XrefEdge {
                    from: 0x401005,
                    to: Some(0x401080),
                    kind: "import_call".into(),
                    unresolved: false,
                    via_slot: Some(0x404000),
                    via_thunk: Some(0x401080),
                    target_name: Some("free".into()),
                    target_library: None,
                    provenance: "elf_plt_thunk:R_X86_64_JUMP_SLOT".into(),
                    writable_slot: true,
                }],
                resolved_imports: 1,
                resolved_relocs: 0,
                unresolved_count: 0,
                filter_va: None,
                incoming: vec![],
                outgoing: vec![],
            },
        };
        let snapshot = "c".repeat(64);
        let view = View::project_symbols(&bundle, snapshot.clone(), 2);
        let encoded = view.encode()?;
        let grant = crate::digest(&encoded);
        let session = crate::Session::open(&encoded, &grant, 60)?;
        let desc = session
            .call("describe_view", serde_json::json!({}))
            .map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(desc["count"], 6);
        let imports = session
            .call(
                "list_entities",
                serde_json::json!({
                    "view": grant,
                    "snapshot": snapshot,
                    "kind": "import",
                }),
            )
            .map_err(|e| anyhow::anyhow!(e))?;
        assert_eq!(imports["records"].as_array().unwrap().len(), 1);
        Ok(())
    }

    #[test]
    fn symbols_view_enforces_byte_budget_under_worst_case_records() -> anyhow::Result<()> {
        let mut symbols = Vec::new();
        let big = "x".repeat(3800);
        for i in 0..3000u64 {
            symbols.push(SymbolRecord {
                va: 0x401000 + i * 16,
                name: big.clone(),
                source: "elf_symtab".into(),
                size: None,
                binding: None,
                truncated_name: false,
            });
        }
        let bundle = ReferencesBundle {
            root: 0x401000,
            local: false,
            symbols: SymbolsReport {
                format: "ELF64".into(),
                debug_status: "none".into(),
                symbols,
                ..Default::default()
            },
            xrefs: XrefReport::default(),
        };
        let view = View::project_symbols(&bundle, "d".repeat(64), 0);
        let encoded = view.encode()?;
        assert!(encoded.len() <= crate::MAX_VIEW);
        assert!(view.records[0].text.contains("view_capped=true"));
        Ok(())
    }
}
