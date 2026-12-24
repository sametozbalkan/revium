//! Bidirectional cross-reference resolution over a decoded `Structure` and `SymbolsReport`.
use super::{
    ImportEntry, RelocationEntry, SymbolRecord, SymbolsReport, XrefEdge, XrefReport,
    escape_symbol_name, source_rank,
};
use crate::structure::{Kind, Structure};
use std::collections::BTreeMap;

impl XrefReport {
    pub(super) fn apply_analyst_labels(&mut self, labels: &BTreeMap<u64, String>) {
        let update = |edges: &mut [XrefEdge]| {
            for edge in edges {
                if matches!(edge.kind.as_str(), "call" | "jump" | "data")
                    && let Some(dst) = edge.to
                    && let Some(label) = labels.get(&dst)
                    && !label.is_empty()
                {
                    edge.target_name = Some(escape_symbol_name(label.as_bytes()).0);
                    edge.provenance = "analyst_label".into();
                }
            }
        };
        update(&mut self.edges);
        update(&mut self.incoming);
        update(&mut self.outgoing);
    }
}

pub(super) fn build_xrefs(
    graph: &Structure,
    symbols: &SymbolsReport,
    filter_va: Option<u64>,
) -> XrefReport {
    let mut imports_by_slot: BTreeMap<u64, &ImportEntry> = BTreeMap::new();
    let mut imports_by_thunk: BTreeMap<u64, &ImportEntry> = BTreeMap::new();
    for imp in &symbols.imports {
        imports_by_slot.entry(imp.slot_va).or_insert(imp);
        if let Some(thunk) = imp.thunk_va {
            imports_by_thunk.entry(thunk).or_insert(imp);
        }
    }

    let mut relocs_by_va: BTreeMap<u64, &RelocationEntry> = BTreeMap::new();
    for rel in &symbols.relocations {
        relocs_by_va.entry(rel.va).or_insert(rel);
    }

    let mut primary_sym: BTreeMap<u64, &SymbolRecord> = BTreeMap::new();
    for sym in &symbols.symbols {
        primary_sym
            .entry(sym.va)
            .and_modify(|cur| {
                if source_rank(&sym.source) < source_rank(&cur.source) {
                    *cur = sym;
                }
            })
            .or_insert(sym);
    }

    let mut edges = Vec::new();
    let mut resolved_imports = 0usize;
    let mut resolved_relocs = 0usize;
    let mut unresolved_count = 0usize;

    for &va in graph.lines.keys() {
        let outs: Vec<_> = graph.outgoing(va).collect();
        let data_target = outs
            .iter()
            .find(|e| e.kind == Kind::Data)
            .and_then(|e| e.to);
        let has_indirect_ctrl = outs
            .iter()
            .any(|e| matches!(e.kind, Kind::Call | Kind::Jump) && e.to.is_none());

        // Whenever an instruction is an indirect `call/jmp [rip + disp]`, its
        // matching `Kind::Data` slot edge is folded into the control-flow xref
        // (resolved import/reloc or single `indirect_unrelocated_slot` unresolved
        // edge) so it is never emitted twice or double-counted in `unresolved_count`.
        let consumed_data_slot = if has_indirect_ctrl { data_target } else { None };

        for e in &outs {
            match e.kind {
                Kind::Call | Kind::Jump => {
                    let is_call = e.kind == Kind::Call;
                    if let Some(dst) = e.to {
                        if let Some(imp) = imports_by_thunk.get(&dst) {
                            resolved_imports += 1;
                            edges.push(XrefEdge {
                                from: va,
                                to: Some(dst),
                                kind: if is_call {
                                    "import_call".into()
                                } else {
                                    "import_jump".into()
                                },
                                unresolved: false,
                                via_slot: Some(imp.slot_va),
                                via_thunk: Some(dst),
                                target_name: Some(imp.display_name()),
                                target_library: imp.library.clone(),
                                provenance: format!("elf_plt_thunk:{}", imp.reloc_kind),
                                writable_slot: true,
                            });
                        } else {
                            let unresolved = graph.unresolved(e);
                            if unresolved {
                                unresolved_count += 1;
                            }
                            let sym = primary_sym.get(&dst);
                            edges.push(XrefEdge {
                                from: va,
                                to: Some(dst),
                                kind: if is_call {
                                    "call".into()
                                } else {
                                    "jump".into()
                                },
                                unresolved,
                                via_slot: None,
                                via_thunk: None,
                                target_name: sym.map(|s| s.name.clone()),
                                target_library: None,
                                provenance: sym
                                    .map(|s| s.source.clone())
                                    .unwrap_or_else(|| "direct_code".into()),
                                writable_slot: false,
                            });
                        }
                    } else if let Some(slot_va) = data_target {
                        if let Some(imp) = imports_by_slot.get(&slot_va) {
                            resolved_imports += 1;
                            edges.push(XrefEdge {
                                from: va,
                                to: Some(slot_va),
                                kind: if is_call {
                                    "import_call".into()
                                } else {
                                    "import_jump".into()
                                },
                                unresolved: false,
                                via_slot: Some(slot_va),
                                via_thunk: imp.thunk_va,
                                target_name: Some(imp.display_name()),
                                target_library: imp.library.clone(),
                                provenance: format!("slot_import:{}", imp.reloc_kind),
                                writable_slot: true,
                            });
                        } else if let Some(rel) = relocs_by_va.get(&slot_va) {
                            resolved_relocs += 1;
                            edges.push(XrefEdge {
                                from: va,
                                to: Some(slot_va),
                                kind: if is_call {
                                    "import_call".into()
                                } else {
                                    "import_jump".into()
                                },
                                unresolved: false,
                                via_slot: Some(slot_va),
                                via_thunk: None,
                                target_name: rel.symbol.clone(),
                                target_library: None,
                                provenance: format!("reloc:{}", rel.kind),
                                writable_slot: true,
                            });
                        } else {
                            unresolved_count += 1;
                            edges.push(XrefEdge {
                                from: va,
                                to: None,
                                kind: "unresolved".into(),
                                unresolved: true,
                                via_slot: Some(slot_va),
                                via_thunk: None,
                                target_name: None,
                                target_library: None,
                                provenance: "indirect_unrelocated_slot".into(),
                                writable_slot: false,
                            });
                        }
                    } else {
                        unresolved_count += 1;
                        edges.push(XrefEdge {
                            from: va,
                            to: None,
                            kind: "unresolved".into(),
                            unresolved: true,
                            via_slot: None,
                            via_thunk: None,
                            target_name: None,
                            target_library: None,
                            provenance: "indirect_unresolved".into(),
                            writable_slot: false,
                        });
                    }
                }
                Kind::Data => {
                    if consumed_data_slot.is_some() && e.to == consumed_data_slot {
                        continue;
                    }
                    if let Some(dst) = e.to {
                        if let Some(rel) = relocs_by_va.get(&dst) {
                            resolved_relocs += 1;
                            edges.push(XrefEdge {
                                from: va,
                                to: Some(dst),
                                kind: "reloc_data".into(),
                                unresolved: false,
                                via_slot: Some(dst),
                                via_thunk: None,
                                target_name: rel.symbol.clone(),
                                target_library: None,
                                provenance: format!("reloc:{}", rel.kind),
                                writable_slot: true,
                            });
                        } else if let Some(imp) = imports_by_slot.get(&dst) {
                            resolved_imports += 1;
                            edges.push(XrefEdge {
                                from: va,
                                to: Some(dst),
                                kind: "reloc_data".into(),
                                unresolved: false,
                                via_slot: Some(dst),
                                via_thunk: imp.thunk_va,
                                target_name: Some(imp.display_name()),
                                target_library: imp.library.clone(),
                                provenance: format!("slot_import:{}", imp.reloc_kind),
                                writable_slot: true,
                            });
                        } else {
                            let unresolved = graph.unresolved(e);
                            if unresolved {
                                unresolved_count += 1;
                            }
                            let sym = primary_sym.get(&dst);
                            edges.push(XrefEdge {
                                from: va,
                                to: Some(dst),
                                kind: "data".into(),
                                unresolved,
                                via_slot: None,
                                via_thunk: None,
                                target_name: sym.map(|s| s.name.clone()),
                                target_library: None,
                                provenance: sym
                                    .map(|s| s.source.clone())
                                    .unwrap_or_else(|| "direct_data".into()),
                                writable_slot: false,
                            });
                        }
                    } else {
                        unresolved_count += 1;
                        edges.push(XrefEdge {
                            from: va,
                            to: None,
                            kind: "unresolved".into(),
                            unresolved: true,
                            via_slot: None,
                            via_thunk: None,
                            target_name: None,
                            target_library: None,
                            provenance: "unresolved_data".into(),
                            writable_slot: false,
                        });
                    }
                }
                Kind::Taken | Kind::Next => {
                    let unresolved = graph.unresolved(e);
                    if unresolved {
                        unresolved_count += 1;
                    }
                    edges.push(XrefEdge {
                        from: va,
                        to: e.to,
                        kind: if e.kind == Kind::Taken {
                            "taken".into()
                        } else {
                            "next".into()
                        },
                        unresolved,
                        via_slot: None,
                        via_thunk: None,
                        target_name: None,
                        target_library: None,
                        provenance: "control_flow".into(),
                        writable_slot: false,
                    });
                }
                Kind::Trap => {
                    edges.push(XrefEdge {
                        from: va,
                        to: None,
                        kind: "trap".into(),
                        unresolved: false,
                        via_slot: None,
                        via_thunk: None,
                        target_name: None,
                        target_library: None,
                        provenance: "hardware_trap".into(),
                        writable_slot: false,
                    });
                }
                Kind::Unknown => {
                    unresolved_count += 1;
                    edges.push(XrefEdge {
                        from: va,
                        to: None,
                        kind: "unresolved".into(),
                        unresolved: true,
                        via_slot: None,
                        via_thunk: None,
                        target_name: None,
                        target_library: None,
                        provenance: "unknown_control_flow".into(),
                        writable_slot: false,
                    });
                }
            }
        }
    }

    let (incoming, outgoing) = if let Some(va) = filter_va {
        let inc = edges
            .iter()
            .filter(|e| e.to == Some(va) || e.via_slot == Some(va) || e.via_thunk == Some(va))
            .cloned()
            .collect();
        let out = edges.iter().filter(|e| e.from == va).cloned().collect();
        (inc, out)
    } else {
        (Vec::new(), Vec::new())
    };

    XrefReport {
        edges,
        resolved_imports,
        resolved_relocs,
        unresolved_count,
        filter_va,
        incoming,
        outgoing,
    }
}
