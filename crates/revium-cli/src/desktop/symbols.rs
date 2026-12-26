//! Symbols, imports, relocations, debug identity, conflicts, and bidirectional xrefs panel.
use super::*;
#[cfg(test)]
use revium_analysis::Image;
use revium_analysis::symbols::{ReferencesBundle, SymbolsReport, XrefEdge, XrefReport};
use std::{cell::RefCell, collections::BTreeSet};

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
enum SubTab {
    #[default]
    All,
    Imports,
    Conflicts,
    Relocations,
    Xrefs,
    Symbols,
}

struct CachedSymbols {
    root: u64,
    revision: i64,
    bundle: ReferencesBundle,
    error: Option<String>,
}

#[derive(Default)]
pub(super) struct Panel {
    cache: RefCell<Option<CachedSymbols>>,
    filter: String,
    tab: SubTab,
}

impl Panel {
    pub(super) fn clear(&self) {
        *self.cache.borrow_mut() = None;
    }
}

fn matches_filter(needle: &str, va: u64, parts: &[&str]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hex = format!("{va:#x}");
    if hex.to_lowercase().contains(needle) {
        return true;
    }
    parts.iter().any(|p| p.to_lowercase().contains(needle))
}

impl Workbench {
    pub(super) fn ensure_symbols(&self) {
        {
            let guard = self.symbols.cache.borrow();
            if guard
                .as_ref()
                .is_some_and(|c| c.root == self.graph.root && c.revision == self.log.revision)
            {
                return;
            }
        }
        #[cfg(not(test))]
        let fetched = crate::worker::run(
            &self.view.bytes,
            Some(crate::Query::Xrefs {
                start: Some(self.graph.root),
                local: self.graph.local_only,
                va: None,
                debug: None,
                json: true,
            }),
            false,
        )
        .and_then(|raw| {
            let mut bundle: ReferencesBundle = serde_json::from_slice(&raw)?;
            bundle.apply_analyst_labels(&self.log.labels);
            Ok(bundle)
        });
        #[cfg(test)]
        let fetched = Image::parse(&self.view.bytes).and_then(|img| {
            // Unit-test binaries run the libtest harness instead of `revium::main`.
            let mut symbols = img.symbols_report()?;
            symbols.apply_analyst_labels(&self.log.labels);
            let xrefs = img.xrefs_for_structure(&self.graph, &symbols, None);
            Ok(ReferencesBundle {
                root: self.graph.root,
                local: self.graph.local_only,
                symbols,
                xrefs,
            })
        });
        let next = match fetched {
            Ok(bundle) => CachedSymbols {
                root: self.graph.root,
                revision: self.log.revision,
                bundle,
                error: None,
            },
            Err(err) => CachedSymbols {
                root: self.graph.root,
                revision: self.log.revision,
                bundle: ReferencesBundle {
                    root: self.graph.root,
                    local: self.graph.local_only,
                    symbols: SymbolsReport::default(),
                    xrefs: XrefReport::default(),
                },
                error: Some(err.to_string()),
            },
        };
        *self.symbols.cache.borrow_mut() = Some(next);
    }

    pub(super) fn symbol_provenance_lines(&self, va: u64) -> Vec<(String, Color32)> {
        self.ensure_symbols();
        let guard = self.symbols.cache.borrow();
        let Some(cached) = guard.as_ref() else {
            return Vec::new();
        };
        if cached.error.is_some() {
            return Vec::new();
        }
        let mut lines = Vec::new();
        let syms = &cached.bundle.symbols;
        for sym in syms.symbols_at(va) {
            let color = if sym.source == "analyst_label" {
                TEAL
            } else {
                PAPER
            };
            lines.push((format!("{} [{}]", sym.name, sym.source), color));
        }
        if let Some(conflict) = syms.conflicts.iter().find(|c| c.va == va) {
            lines.push((
                format!("conflict ({} distinct entries)", conflict.names.len()),
                GOLD,
            ));
        }
        for imp in &syms.imports {
            if imp.slot_va == va || imp.thunk_va == Some(va) {
                let lib = imp.library.as_deref().unwrap_or("-");
                lines.push((
                    format!(
                        "import {} ({lib}) slot {:#x}",
                        imp.display_name(),
                        imp.slot_va
                    ),
                    TEAL,
                ));
            }
        }
        for edge in cached.bundle.xrefs.edges.iter().filter(|e| e.from == va) {
            if matches!(
                edge.kind.as_str(),
                "import_call" | "import_jump" | "reloc_data"
            ) {
                let target = edge.target_name.as_deref().unwrap_or("?");
                let lib = edge
                    .target_library
                    .as_deref()
                    .map(|l| format!(" ({l})"))
                    .unwrap_or_default();
                let slot_tag = if edge.writable_slot {
                    " writable_slot=true"
                } else {
                    ""
                };
                lines.push((
                    format!("-> {target}{lib} [{}]{slot_tag}", edge.provenance),
                    TEAL,
                ));
            } else if edge.unresolved {
                lines.push((format!("-> unresolved [{}]", edge.provenance), GOLD));
            }
        }
        lines
    }

    fn render_symbol_va_link(&self, ui: &mut Ui, va: u64, jump: &mut Option<u64>) {
        if self.line(va).is_some() {
            if ui
                .link(mono(format!("{va:#x}"), TEAL))
                .on_hover_text("Select VA in workbench")
                .clicked()
            {
                *jump = Some(va);
            }
        } else {
            ui.label(mono(format!("{va:#x}"), MUTED));
        }
    }

    fn render_xref_edge(&self, ui: &mut Ui, dir: &str, edge: &XrefEdge, jump: &mut Option<u64>) {
        ui.horizontal_wrapped(|ui| {
            ui.label(mono(dir, MUTED));
            self.render_symbol_va_link(ui, edge.from, jump);
            ui.label(mono("->", MUTED));
            if let Some(to) = edge.to {
                self.render_symbol_va_link(ui, to, jump);
            } else {
                ui.label(mono("?", GOLD));
            }
            let kind_color = if edge.unresolved { GOLD } else { TEAL };
            ui.label(mono(&edge.kind, kind_color));
            if let Some(name) = &edge.target_name {
                let lib = edge
                    .target_library
                    .as_deref()
                    .map(|l| format!(" ({l})"))
                    .unwrap_or_default();
                ui.label(mono(format!("{name}{lib}"), PAPER));
            }
            ui.label(mono(format!("[{}]", edge.provenance), MUTED));
            if edge.writable_slot {
                ui.label(mono("writable_slot=true", GOLD));
            }
            if edge.unresolved {
                ui.label(mono("unresolved", GOLD));
            }
        });
    }

    pub(super) fn symbols_panel(&mut self, ui: &mut Ui) {
        self.ensure_symbols();
        ui.horizontal_wrapped(|ui| {
            ui.heading("Symbols & Xrefs");
            ui.label(mono("Keys: S Listing", MUTED));
        });
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.;
            for (tab, label) in [
                (SubTab::All, "All"),
                (SubTab::Imports, "Imports"),
                (SubTab::Conflicts, "Conflicts"),
                (SubTab::Relocations, "Relocations"),
                (SubTab::Xrefs, "Xrefs"),
                (SubTab::Symbols, "Symbols"),
            ] {
                ui.selectable_value(&mut self.symbols.tab, tab, label);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.symbols.filter)
                    .id(Id::new("symbols-filter"))
                    .hint_text("Filter name, VA, source, or library")
                    .desired_width(ui.available_width().clamp(120., 280.)),
            );
            if !self.symbols.filter.is_empty() && ui.button("Clear").clicked() {
                self.symbols.filter.clear();
            }
        });

        let tab = self.symbols.tab;
        let needle = self.symbols.filter.trim().to_lowercase();
        let selected_va = self.selected;
        let mut jump = None;

        {
            let guard = self.symbols.cache.borrow();
            let Some(cached) = guard.as_ref() else {
                ui.colored_label(MUTED, "No symbol data loaded.");
                return;
            };
            if let Some(err) = &cached.error {
                ui.colored_label(GOLD, format!("Symbol analysis unavailable: {err}"));
                return;
            }
            let syms = &cached.bundle.symbols;
            let xrefs = &cached.bundle.xrefs;
            let conflict_vas: BTreeSet<u64> = syms.conflicts.iter().map(|c| c.va).collect();

            ScrollArea::vertical()
                .id_salt("symbols-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // 1. Debug identity & needed libraries
                    caption(ui, "DEBUG IDENTITY");
                    ui.horizontal_wrapped(|ui| {
                        ui.label(mono(format!("Format {}", syms.format), PAPER));
                        ui.label(mono(format!("Status {}", syms.debug_status), MUTED));
                    });
                    let id = &syms.debug_identity;
                    if let Some(bid) = &id.elf_build_id {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(mono(format!("Build-ID {bid}"), TEAL));
                        });
                    }
                    if let Some(link) = &id.elf_debuglink {
                        let crc = id
                            .elf_debuglink_crc32
                            .map_or_else(|| "none".into(), |c| format!("{c:#010x}"));
                        ui.horizontal_wrapped(|ui| {
                            ui.label(mono(format!("Debuglink {link} crc32 {crc}"), MUTED));
                        });
                    }
                    if let Some(guid) = &id.pe_pdb_guid {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(mono(
                                format!(
                                    "PDB {guid} age {} path {}",
                                    id.pe_pdb_age.unwrap_or(0),
                                    id.pe_pdb_path.as_deref().unwrap_or("-")
                                ),
                                MUTED,
                            ));
                        });
                    }
                    if id.elf_build_id.is_none()
                        && id.elf_debuglink.is_none()
                        && id.pe_pdb_guid.is_none()
                    {
                        ui.colored_label(MUTED, "No embedded debug identity");
                    }
                    ui.colored_label(MUTED, "Embedded paths are never auto-opened.");

                    if !syms.needed_libraries.is_empty() {
                        caption(ui, "NEEDED LIBRARIES");
                        ui.horizontal_wrapped(|ui| {
                            for lib in &syms.needed_libraries {
                                ui.label(mono(lib, PAPER));
                            }
                        });
                    }

                    // 2. Summary counters
                    caption(ui, "SUMMARY");
                    ui.horizontal_wrapped(|ui| {
                        ui.label(mono(format!("Symbols {}", syms.symbols.len()), PAPER));
                        ui.label(mono(
                            format!("Conflicts {}", syms.conflicts.len()),
                            if syms.conflicts.is_empty() {
                                MUTED
                            } else {
                                GOLD
                            },
                        ));
                        ui.label(mono(format!("Imports {}", syms.imports.len()), TEAL));
                        ui.label(mono(
                            format!("Relocations {}", syms.relocations.len()),
                            PAPER,
                        ));
                        ui.label(mono(
                            format!("Resolved Imports {}", xrefs.resolved_imports),
                            TEAL,
                        ));
                        ui.label(mono(
                            format!("Resolved Relocs {}", xrefs.resolved_relocs),
                            TEAL,
                        ));
                        ui.label(mono(
                            format!("Unresolved {}", xrefs.unresolved_count),
                            if xrefs.unresolved_count == 0 {
                                MUTED
                            } else {
                                GOLD
                            },
                        ));
                    });

                    // 3. Imports
                    if matches!(tab, SubTab::All | SubTab::Imports) {
                        caption(ui, "IMPORTS");
                        let mut shown = 0usize;
                        for imp in &syms.imports {
                            let name = imp.display_name();
                            let lib = imp.library.as_deref().unwrap_or("-");
                            if !matches_filter(&needle, imp.slot_va, &[&name, lib, &imp.reloc_kind])
                            {
                                continue;
                            }
                            shown += 1;
                            ui.horizontal_wrapped(|ui| {
                                ui.label(mono(&name, TEAL));
                                ui.label(mono(lib, MUTED));
                                self.render_symbol_va_link(ui, imp.slot_va, &mut jump);
                                if let Some(thunk) = imp.thunk_va {
                                    ui.label(mono("thunk", MUTED));
                                    self.render_symbol_va_link(ui, thunk, &mut jump);
                                }
                                ui.label(mono(&imp.reloc_kind, MUTED));
                            });
                        }
                        if shown == 0 {
                            ui.colored_label(MUTED, "No matching imports");
                        }
                    }

                    // 4. Conflicts
                    if matches!(tab, SubTab::All | SubTab::Conflicts) {
                        caption(ui, "CONFLICTS");
                        let mut shown = 0usize;
                        for conflict in &syms.conflicts {
                            let joined = conflict
                                .names
                                .iter()
                                .map(|n| format!("{} [{}]", n.name, n.source))
                                .collect::<Vec<_>>()
                                .join(" | ");
                            if !matches_filter(&needle, conflict.va, &[&joined]) {
                                continue;
                            }
                            shown += 1;
                            ui.horizontal_wrapped(|ui| {
                                self.render_symbol_va_link(ui, conflict.va, &mut jump);
                                ui.label(mono(joined, GOLD));
                            });
                        }
                        if shown == 0 {
                            ui.colored_label(MUTED, "No conflicts");
                        }
                    }

                    // 5. Xrefs at selection (bidirectional)
                    if matches!(tab, SubTab::All | SubTab::Xrefs) {
                        caption(ui, format!("XREFS AT SELECTION  {selected_va:#x}"));
                        let incoming: Vec<&XrefEdge> = xrefs
                            .edges
                            .iter()
                            .filter(|e| {
                                e.to == Some(selected_va)
                                    || e.via_slot == Some(selected_va)
                                    || e.via_thunk == Some(selected_va)
                            })
                            .collect();
                        let outgoing: Vec<&XrefEdge> = xrefs
                            .edges
                            .iter()
                            .filter(|e| e.from == selected_va)
                            .collect();
                        ui.label(mono(format!("INCOMING ({})", incoming.len()), MUTED));
                        if incoming.is_empty() {
                            ui.colored_label(MUTED, "None");
                        } else {
                            for e in incoming {
                                self.render_xref_edge(ui, "IN", e, &mut jump);
                            }
                        }
                        ui.label(mono(format!("OUTGOING ({})", outgoing.len()), MUTED));
                        if outgoing.is_empty() {
                            ui.colored_label(MUTED, "None");
                        } else {
                            for e in outgoing {
                                self.render_xref_edge(ui, "OUT", e, &mut jump);
                            }
                        }
                    }

                    // 6. Relocations
                    if matches!(tab, SubTab::All | SubTab::Relocations) {
                        caption(ui, "RELOCATIONS");
                        let mut shown = 0usize;
                        for rel in &syms.relocations {
                            let sym = rel.symbol.as_deref().unwrap_or("-");
                            if !matches_filter(&needle, rel.va, &[&rel.kind, sym, &rel.section]) {
                                continue;
                            }
                            shown += 1;
                            ui.horizontal_wrapped(|ui| {
                                self.render_symbol_va_link(ui, rel.va, &mut jump);
                                ui.label(mono(&rel.kind, PAPER));
                                ui.label(mono(sym, TEAL));
                                ui.label(mono(format!("+{:#x}", rel.addend), MUTED));
                                ui.label(mono(&rel.section, MUTED));
                            });
                        }
                        if shown == 0 {
                            ui.colored_label(MUTED, "No matching relocations");
                        }
                    }

                    // 7. Symbol provenance list
                    if matches!(tab, SubTab::All | SubTab::Symbols) {
                        caption(ui, "SYMBOL PROVENANCE");
                        let mut shown = 0usize;
                        for sym in &syms.symbols {
                            if !matches_filter(&needle, sym.va, &[&sym.name, &sym.source]) {
                                continue;
                            }
                            shown += 1;
                            let is_conflict = conflict_vas.contains(&sym.va);
                            ui.horizontal_wrapped(|ui| {
                                self.render_symbol_va_link(ui, sym.va, &mut jump);
                                ui.label(mono(
                                    &sym.name,
                                    if sym.source == "analyst_label" {
                                        TEAL
                                    } else {
                                        PAPER
                                    },
                                ));
                                ui.label(mono(format!("[{}]", sym.source), MUTED));
                                if is_conflict {
                                    ui.label(mono("CONFLICT", GOLD));
                                }
                            });
                        }
                        if shown == 0 {
                            ui.colored_label(MUTED, "No matching symbols");
                        }
                    }

                    for diag in &syms.diagnostics {
                        ui.colored_label(GOLD, diag);
                    }
                });
        }

        if let Some(va) = jump {
            self.go(va);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use revium_project::Manifest;

    fn open_app(bytes: &[u8]) -> Result<(tempfile::TempDir, Workbench)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("symbols.revium");
        let mut wire = Vec::new();
        crate::render::render(None, bytes, &mut wire)?;
        Project::import(&path, bytes, &Manifest::decode(&wire, bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let report = Image::parse(bytes)?.explain(None)?;
        Ok((dir, Workbench::new("Symbols".into(), db, view, log, report)))
    }

    fn collect_text(ctx: &Context, app: &mut Workbench, size: Vec2) -> String {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            ..Default::default()
        };
        let out = ctx.run(input, |ctx| {
            CentralPanel::default().frame(frame(INK)).show(ctx, |ui| {
                app.symbols_panel(ui);
            });
        });
        out.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], at: usize, v: u64) {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// Minimal ELF64 with `.dynsym`, `.dynstr`, `.rela.plt` (`puts`), `.plt.sec`,
    /// a call to the PLT thunk, an indirect unresolved `call rax`, and a second function.
    fn elf_with_import_and_indirect_call() -> Vec<u8> {
        let base = 0x400000u64;
        let text_va = base + 0x1000;
        let plt_va = base + 0x1100;
        let got_va = base + 0x2000;
        let sym_va = base + 0x2100;
        let str_va = base + 0x2200;
        let rela_va = base + 0x2300;
        let shstr_va = base + 0x2400;
        let shoff = 0x2500usize;
        let mut b = vec![0u8; shoff + 7 * 64];

        // ELF header.
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16..20].copy_from_slice(&[2, 0, 62, 0]);
        put32(&mut b, 20, 1);
        put64(&mut b, 24, text_va);
        put64(&mut b, 32, 64);
        put64(&mut b, 40, shoff as u64);
        b[52..58].copy_from_slice(&[64, 0, 56, 0, 2, 0]);
        b[58..64].copy_from_slice(&[64, 0, 7, 0, 6, 0]);

        // PT_LOAD RX (0x1000..0x2000) and RW (0x2000..0x3000).
        let ph = |b: &mut [u8], i: usize, flags: u32, off: u64, va: u64, sz: u64| {
            let at = 64 + i * 56;
            put32(b, at, 1);
            put32(b, at + 4, flags);
            put64(b, at + 8, off);
            put64(b, at + 16, va);
            put64(b, at + 32, sz);
            put64(b, at + 40, sz);
            put64(b, at + 48, 0x1000);
        };
        ph(&mut b, 0, 5, 0x1000, text_va, 0x200);
        ph(&mut b, 1, 6, 0x2000, got_va, 0x500);

        // .text at 0x1000: call plt_va; call rax; ret
        let rel = i32::try_from(plt_va as i64 - (text_va + 5) as i64).unwrap();
        b[0x1000] = 0xe8;
        b[0x1001..0x1005].copy_from_slice(&rel.to_le_bytes());
        b[0x1005..0x1008].copy_from_slice(&[0xff, 0xd0, 0xc3]);
        // Second function at 0x1020: ret
        b[0x1020] = 0xc3;

        // .plt.sec at 0x1100: endbr64; jmp [rip + disp32 -> got_va]
        b[0x1100..0x1106].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]);
        let disp = i32::try_from(got_va as i64 - (plt_va + 10) as i64).unwrap();
        b[0x1106..0x110a].copy_from_slice(&disp.to_le_bytes());

        // .dynstr at 0x2200: "\0puts\0entry_sym\0"
        let dynstr = b"\0puts\0entry_sym\0";
        b[0x2200..0x2200 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym at 0x2100: [0]=UNDEF, [1]=puts (UNDEF), [2]=entry_sym (FUNC at text_va)
        put32(&mut b, 0x2100 + 24, 1);
        b[0x2100 + 24 + 4] = 0x12; // STB_GLOBAL | STT_FUNC
        put32(&mut b, 0x2100 + 48, 6);
        b[0x2100 + 48 + 4] = 0x12;
        b[0x2100 + 48 + 6..0x2100 + 48 + 8].copy_from_slice(&1u16.to_le_bytes()); // shndx = .text
        put64(&mut b, 0x2100 + 48 + 8, text_va);
        put64(&mut b, 0x2100 + 48 + 16, 8);

        // .rela.plt at 0x2300: R_X86_64_JUMP_SLOT (7) at got_va for sym 1
        put64(&mut b, 0x2300, got_va);
        put64(&mut b, 0x2300 + 8, (1u64 << 32) | 7);

        // .shstrtab at 0x2400
        let shstr = b"\0.text\0.plt.sec\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab\0";
        b[0x2400..0x2400 + shstr.len()].copy_from_slice(shstr);

        let sh = |b: &mut [u8],
                  i: usize,
                  name: u32,
                  ty: u32,
                  flags: u64,
                  va: u64,
                  off: u64,
                  sz: u64,
                  link: u32,
                  info: u32,
                  ent: u64| {
            let at = shoff + i * 64;
            put32(b, at, name);
            put32(b, at + 4, ty);
            put64(b, at + 8, flags);
            put64(b, at + 16, va);
            put64(b, at + 24, off);
            put64(b, at + 32, sz);
            put32(b, at + 40, link);
            put32(b, at + 44, info);
            put64(b, at + 48, 8);
            put64(b, at + 56, ent);
        };
        sh(&mut b, 1, 1, 1, 6, text_va, 0x1000, 0x40, 0, 0, 0);
        sh(&mut b, 2, 7, 1, 6, plt_va, 0x1100, 0x10, 0, 0, 16);
        sh(&mut b, 3, 16, 11, 2, sym_va, 0x2100, 72, 4, 1, 24);
        sh(
            &mut b,
            4,
            24,
            3,
            2,
            str_va,
            0x2200,
            dynstr.len() as u64,
            0,
            0,
            0,
        );
        sh(&mut b, 5, 32, 4, 2, rela_va, 0x2300, 24, 3, 0, 24);
        sh(
            &mut b,
            6,
            42,
            3,
            0,
            shstr_va,
            0x2400,
            shstr.len() as u64,
            0,
            0,
            0,
        );
        b
    }

    #[test]
    fn lazy_cache_refreshes_on_region_switch_and_analyst_label_conflict() -> Result<()> {
        let bytes = elf_with_import_and_indirect_call();
        let (_dir, mut app) = open_app(&bytes)?;
        let root = app.graph.root;
        app.ensure_symbols();
        assert_eq!(app.symbols.cache.borrow().as_ref().unwrap().root, root);
        assert_eq!(app.symbols.cache.borrow().as_ref().unwrap().revision, 0);

        // Analyst rename creates a preserved conflict with the binary symbol.
        app.save(Action::Rename("analyst_override".into()));
        assert!(app.error.is_empty(), "rename failed: {}", app.error);
        app.ensure_symbols();
        let rev = app.log.revision;
        assert_eq!(app.symbols.cache.borrow().as_ref().unwrap().revision, rev);
        let conflict = app
            .symbols
            .cache
            .borrow()
            .as_ref()
            .unwrap()
            .bundle
            .symbols
            .conflicts
            .iter()
            .find(|c| c.va == root)
            .cloned()
            .expect("expected symbol conflict after analyst rename");
        assert!(
            conflict
                .names
                .iter()
                .any(|n| n.name == "entry_sym" && n.source == "elf_dynsym")
        );
        assert!(
            conflict
                .names
                .iter()
                .any(|n| n.name == "analyst_override" && n.source == "analyst_label")
        );

        // Switching region clears cache and lazily rebuilds for new root.
        let next = Image::parse(&bytes)?.explain(Some(revium_core::Va(0x401020)))?;
        app.apply_region(next)?;
        assert!(app.symbols.cache.borrow().is_none());
        app.ensure_symbols();
        assert_eq!(app.symbols.cache.borrow().as_ref().unwrap().root, 0x401020);
        Ok(())
    }

    #[test]
    fn bidirectional_xrefs_show_import_call_and_unresolved_call_rax() -> Result<()> {
        let bytes = elf_with_import_and_indirect_call();
        let (_dir, mut app) = open_app(&bytes)?;
        let prov = app.symbol_provenance_lines(0x401000);
        assert!(
            prov.iter()
                .any(|(t, _)| t.contains("puts") && t.contains("writable_slot=true"))
        );

        let ctx = Context::default();
        theme(&ctx);
        let text = collect_text(&ctx, &mut app, vec2(900., 600.));
        assert!(text.contains("import_call"));
        assert!(text.contains("puts"));
        assert!(text.contains("writable_slot=true"));

        app.go(0x401005);
        let text_ind = collect_text(&ctx, &mut app, vec2(900., 600.));
        assert!(text_ind.contains("unresolved"));
        Ok(())
    }

    #[test]
    fn narrow_viewport_renders_imports_conflicts_and_xrefs() -> Result<()> {
        let bytes = elf_with_import_and_indirect_call();
        let (_dir, mut app) = open_app(&bytes)?;
        app.save(Action::Rename("narrow_alias".into()));
        assert!(app.error.is_empty(), "rename failed: {}", app.error);
        let ctx = Context::default();
        theme(&ctx);
        let text = collect_text(&ctx, &mut app, vec2(260., 480.));
        assert!(text.contains("IMPORTS"), "missing IMPORTS in:\n{text}");
        assert!(text.contains("puts"), "missing puts in:\n{text}");
        assert!(text.contains("CONFLICTS"), "missing CONFLICTS in:\n{text}");
        assert!(
            text.contains("narrow_alias"),
            "missing narrow_alias in:\n{text}"
        );
        app.symbols.tab = SubTab::Xrefs;
        let xrefs_text = collect_text(&ctx, &mut app, vec2(260., 480.));
        assert!(
            xrefs_text.contains("XREFS AT SELECTION"),
            "missing XREFS AT SELECTION in:\n{xrefs_text}"
        );
        assert!(
            xrefs_text.contains("import_call"),
            "missing import_call in:\n{xrefs_text}"
        );
        Ok(())
    }
}
