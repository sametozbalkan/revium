//! Explicit local reanalysis. Never enlarge an already approved projection.
use super::*;
mod cache;
mod navigation;
mod paging;
use cache::{Cache, Key as CacheKey};
use revium_analysis::functions::Catalog;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

#[derive(Default)]
pub(super) struct Browser {
    pub catalog: Option<Catalog>,
    // Fixed per window. Its cache never mixes local and expanded results.
    pub(super) local: bool,
    filter: String,
    evidence_filter: Option<String>,
    /// Evidence filter that produced the currently loaded `catalog` page.
    catalog_evidence: Option<String>,
    pub cursor: Option<u64>,
    paging: paging::PageState,
    cancel: Option<Arc<AtomicBool>>,
    request_id: u64,
    pending_id: u64,
    pending: Option<thread::JoinHandle<Result<(u64, Reply)>>>,
    failed: bool,
    discovery_cancelled: bool,
    cache: Cache,
    initial_region: Option<CacheKey>,
}
enum Reply {
    Index {
        snapshot: String,
        evidence: Option<String>,
        catalog: Catalog,
    },
    Region(Box<Region>),
}

struct Region {
    key: CacheKey,
    raw: Box<[u8]>,
    report: Report,
}

impl Browser {
    pub(super) fn remember_initial(&mut self, snapshot: &str, root: u64, raw: Vec<u8>) {
        let key = CacheKey::with_mode(snapshot, root, self.local);
        self.initial_region = Some(key.clone());
        self.cache.insert(key, raw.into_boxed_slice());
    }

    fn ensure_initial(&mut self, snapshot: &str, root: u64) {
        if self
            .initial_region
            .as_ref()
            .is_none_or(|key| !key.is_current(snapshot))
        {
            self.initial_region = Some(CacheKey::with_mode(snapshot, root, self.local));
        }
    }

    fn initial_root(&self, snapshot: &str) -> Option<u64> {
        self.initial_region
            .as_ref()
            .filter(|key| key.is_current(snapshot))
            .map(|key| key.root)
    }
}

fn row_hover_text(row: &navigation::Row<'_>, is_current: bool, is_initial: bool) -> String {
    let mut lines = Vec::new();
    if row.candidate.names.len() > 1 {
        lines.push(format!("Names: {}", row.candidate.names.join(", ")));
    } else {
        lines.push(format!("{:#x}  {}", row.va, row.name));
    }
    if !row.evidence.is_empty() {
        lines.push(format!("Evidence: {}", row.evidence));
    }
    if let Some(end) = row.candidate.unwind_end {
        lines.push(format!("ELF unwind range to {end:#x}"));
    }
    if is_initial {
        lines.push("Initial function for this snapshot.".into());
    }
    if is_current {
        lines.push("Currently loaded function. Click or press Enter to view.".into());
    } else {
        lines.push("Click or press Enter to analyze this function.".into());
    }
    lines.join("\n")
}

pub(super) fn discover_page(
    bytes: &[u8],
    start: Option<u64>,
    limit: Option<usize>,
    after: Option<u64>,
    evidence: Option<String>,
    cancel: Option<&AtomicBool>,
) -> Result<Catalog> {
    let raw = worker::run_cancellable(
        bytes,
        Some(Query::Functions {
            start,
            limit,
            after,
            evidence,
            no_calls: false,
            json: true,
        }),
        false,
        cancel,
    )?;
    Ok(serde_json::from_slice(&raw)?)
}

pub(super) fn discover(bytes: &[u8], start: Option<u64>) -> Result<Catalog> {
    discover_page(
        bytes,
        start,
        Some(paging::DEFAULT_PAGE_SIZE),
        None,
        None,
        None,
    )
}

fn read_region(
    key: CacheKey,
    bytes: &[u8],
    cached: Option<Box<[u8]>>,
    fresh: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Region> {
    let verify = |raw: &[u8]| -> Result<Report> {
        let report: Report = serde_json::from_slice(raw)?;
        anyhow::ensure!(
            report.graph.root == key.root,
            "reader returned a different root"
        );
        report.verify_sources(bytes)?;
        Ok(report)
    };
    if let Some(raw) = cached
        && let Ok(report) = verify(&raw)
    {
        return Ok(Region { key, raw, report });
    }
    let raw = fresh()?.into_boxed_slice();
    let report = verify(&raw)?;
    Ok(Region { key, raw, report })
}

impl Workbench {
    fn recent_label(&self, root: u64) -> String {
        if let Some(label) = self.log.labels.get(&root) {
            return label.clone();
        }
        if let Some(candidate) = self
            .browser
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.rows.get(&root))
        {
            return candidate.label(root);
        }
        if let Some(name) = self
            .graph
            .functions
            .get(&root)
            .and_then(|names| names.first())
        {
            return name.clone();
        }
        format!("sub_{root:x}")
    }

    pub(super) fn cancel_pending(&mut self) {
        if let Some(flag) = self.browser.cancel.take() {
            flag.store(true, Ordering::Release);
        }
        self.browser.request_id = self.browser.request_id.wrapping_add(1);
        self.browser.pending_id = 0;
        self.browser.pending = None;
        if self.browser.catalog.is_none() {
            self.browser.discovery_cancelled = true;
        }
    }

    pub(super) fn function_tabs(&mut self, ui: &mut Ui) {
        if self.browser.pending.is_some() {
            let mut cancel = false;
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading region…");
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
            if cancel {
                self.cancel_pending();
            }
            return;
        }
        let initial = self.browser.initial_root(&self.view.id);
        let cached = self.browser.cache.roots(&self.view.id);
        let roots = navigation::recent_roots(&cached, self.graph.root, initial);
        if roots.len() < 2 {
            return;
        }
        let mut switch_to = None;
        ScrollArea::horizontal()
            .id_salt("verified-regions")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(mono("RECENT", MUTED));
                    for root in roots {
                        let active = root == self.graph.root;
                        let is_initial = initial == Some(root);
                        let full_name = self.recent_label(root);
                        let short_name = navigation::compact_label(&full_name, 24);
                        let display = if is_initial {
                            format!("{short_name} (initial)")
                        } else {
                            short_name
                        };
                        let hover = if active && is_initial {
                            format!("{full_name} ({root:#x}) — current, initial function")
                        } else if active {
                            format!("{full_name} ({root:#x}) — current function")
                        } else if is_initial {
                            format!("Return to initial function {full_name} ({root:#x})")
                        } else {
                            format!("Switch to {full_name} ({root:#x})")
                        };
                        if ui
                            .selectable_label(
                                active,
                                mono(display, if active { TEAL } else { PAPER }),
                            )
                            .on_hover_text(hover)
                            .clicked()
                            && !active
                        {
                            switch_to = Some(root);
                        }
                    }
                });
            });
        if let Some(root) = switch_to {
            self.request_region(Some(root));
            ui.ctx().request_repaint();
        }
    }

    pub(super) fn request_region(&mut self, va: Option<u64>) {
        if self.browser.pending.is_some() {
            return;
        }
        if va.is_some() && self.has_unsaved_draft() {
            self.error = "Save or clear the draft before changing functions".into();
            return;
        }
        if va.is_some() {
            self.browser.ensure_initial(&self.view.id, self.graph.root);
        } else {
            self.browser.discovery_cancelled = false;
        }
        let data = self.view.bytes.clone();
        let root = self.graph.root;
        self.error.clear();
        self.browser.failed = false;
        let local = self.browser.local;
        let page_size = self.browser.paging.page_size;
        let after = self.browser.paging.current_after();
        let evidence = self.browser.evidence_filter.clone();
        let snapshot_id = self.view.id.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        self.browser.request_id = self.browser.request_id.wrapping_add(1);
        let req_id = self.browser.request_id;
        self.browser.pending_id = req_id;
        self.browser.cancel = Some(cancel.clone());
        let lookup = va.map(|va| {
            let key = CacheKey::with_mode(&self.view.id, va, local);
            // Keep cached bytes in the LRU cache so cancelling an in-flight switch
            // does not evict a verified region and force recomputation on resume.
            let cached = self.browser.cache.take(&key).map(|raw| {
                let copy = raw.clone();
                self.browser.cache.insert(key.clone(), raw);
                copy
            });
            (key, cached)
        });
        self.browser.pending = Some(thread::spawn(move || {
            let Some((key, cached)) = lookup else {
                let catalog = discover_page(
                    &data,
                    Some(root),
                    Some(page_size),
                    after,
                    evidence.clone(),
                    Some(cancel.as_ref()),
                )?;
                return Ok((
                    req_id,
                    Reply::Index {
                        snapshot: snapshot_id,
                        evidence,
                        catalog,
                    },
                ));
            };
            let start = Some(key.root);
            let region = read_region(key, &data, cached, || {
                worker::run_cancellable(
                    &data,
                    Some(Query::Explain {
                        local,
                        start,
                        json: true,
                        effects: false,
                        max_blocks: None,
                        max_insns: None,
                    }),
                    false,
                    Some(cancel.as_ref()),
                )
            })?;
            Ok((req_id, Reply::Region(Box::new(region))))
        }));
    }
    pub(super) fn apply_region(&mut self, report: Report) -> Result<()> {
        anyhow::ensure!(
            !self.has_unsaved_draft(),
            "Save or clear the draft before changing functions"
        );
        self.browser.ensure_initial(&self.view.id, self.graph.root);
        self.covered = report.covered();
        let pe = self.view.bytes.starts_with(b"MZ");
        self.frame = report.frame_analysis(pe);
        self.memory_rows = report.memory_accesses();
        self.base_flow = report.base_flow(&self.memory_rows);
        self.stack_memory = report.stack_memory.clone();
        self.type_report = worker::run(
            &self.view.bytes,
            Some(Query::Types {
                start: Some(report.graph.root),
                local: report.graph.local_only,
                json: true,
            }),
            false,
        )
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_else(|| report.type_recovery_from(pe, &self.memory_rows, &self.base_flow));
        self.type_target.clear();
        self.type_spec.clear();
        self.routes = routes(&report.graph);
        self.unresolved = report
            .graph
            .edges
            .iter()
            .filter(|e| report.graph.unresolved(e))
            .count();
        self.selected = report.graph.root;
        self.browser.cursor = Some(self.selected);
        if let Some(catalog) = &mut self.browser.catalog {
            for (&va, candidate) in &mut catalog.rows {
                candidate.selected = va == self.selected;
            }
        }
        self.call_rows.take();
        self.interprocedural_report.take();
        self.symbols.clear();
        self.graph = report.graph;
        self.traces = report.traces;
        self.flow = report.flow;
        self.diagnostics = report.diagnostics;
        self.partial_pseudocode = report.partial_pseudocode;
        self.decompiler.clear();
        self.back.clear();
        self.forward.clear();
        self.search.clear();
        self.mode = if matches!(self.flow, Flow::Ready(_)) {
            Mode::Program
        } else {
            Mode::Listing
        };
        self.refresh();
        Ok(())
    }
    pub(super) fn poll_browser(&mut self, ctx: &Context) {
        let Some(task) = self.browser.pending.as_ref() else {
            return;
        };
        if !task.is_finished() {
            ctx.request_repaint_after(Duration::from_millis(20));
            return;
        }
        let expected_id = self.browser.pending_id;
        let cancel = self.browser.cancel.take();
        let cancelled = cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire));
        let outcome = self
            .browser
            .pending
            .take()
            .unwrap()
            .join()
            .map_err(|_| anyhow::anyhow!("Function worker stopped"))
            .and_then(|r| r);
        let reply = match outcome {
            Ok((req_id, reply)) => {
                if req_id != expected_id || cancelled {
                    return;
                }
                reply
            }
            Err(e) => {
                if cancelled {
                    return;
                }
                self.browser.failed = true;
                self.error = e.to_string();
                return;
            }
        };
        let result = match reply {
            Reply::Index {
                snapshot,
                evidence,
                catalog,
            } => {
                if snapshot != self.view.id {
                    Err(anyhow::anyhow!(
                        "The snapshot changed while discovering functions"
                    ))
                } else {
                    self.browser.catalog = Some(catalog);
                    self.browser.catalog_evidence = evidence;
                    self.browser.cursor = Some(self.graph.root);
                    Ok(())
                }
            }
            Reply::Region(region) => {
                let Region { key, raw, report } = *region;
                if !key.is_current(&self.view.id) {
                    Err(anyhow::anyhow!(
                        "The snapshot changed while reading the selected region"
                    ))
                } else {
                    self.browser.cache.insert(key, raw);
                    self.apply_region(report)
                }
            }
        };
        if let Err(e) = result {
            self.browser.failed = true;
            self.error = e.to_string()
        }
    }
    pub(super) fn functions(&mut self, ui: &mut Ui) {
        if self.browser.pending.is_some() {
            let mut cancel = false;
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading the selected snapshot…");
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
            if cancel {
                self.cancel_pending();
            }
            return;
        }
        if self.browser.catalog.is_none() {
            if self.browser.discovery_cancelled {
                ui.colored_label(MUTED, "Discovery cancelled.");
                if ui.button("Resume discovery").clicked() {
                    self.browser.discovery_cancelled = false;
                    self.request_region(None);
                    ui.ctx().request_repaint();
                }
                return;
            }
            if !self.browser.failed || ui.button("Retry discovery").clicked() {
                self.request_region(None);
                ui.ctx().request_repaint();
            }
            return;
        }
        let needs_backend_filter = self.browser.catalog_evidence.is_some()
            || self.browser.catalog.as_ref().is_some_and(|c| {
                c.total > c.rows.len() || c.next_after.is_some() || self.browser.paging.can_prev()
            });
        let mut requery = false;
        let initial_root = self.browser.initial_root(&self.view.id);
        let current_root = self.graph.root;
        let initial_outside = initial_root.filter(|va| {
            *va != current_root && !self.browser.catalog.as_ref().unwrap().rows.contains_key(va)
        });
        if let Some(va) = initial_outside
            && ui.button("Return to initial region").clicked()
        {
            self.request_region(Some(va));
            ui.ctx().request_repaint();
            return;
        }
        let wants_kb_before = ui.ctx().wants_keyboard_input();
        let (filter_response, refresh) = ui
            .horizontal_wrapped(|ui| {
                let filter = ui
                    .add(
                        TextEdit::singleline(&mut self.browser.filter)
                            .id(Id::new("functions-filter"))
                            .hint_text("Name, address or evidence   /")
                            .desired_width(240.),
                    )
                    .on_hover_text(
                        "Match name, hex address, or evidence. Press / to focus, Up/Down to select, Enter to analyze.",
                    );
                if (!self.browser.filter.is_empty() || self.browser.evidence_filter.is_some())
                    && ui
                        .button("Clear")
                        .on_hover_text("Clear text and evidence filters (Esc)")
                        .clicked()
                {
                    let evidence_changed = self.browser.evidence_filter.take().is_some();
                    self.browser.filter.clear();
                    if evidence_changed {
                        self.browser.paging.reset();
                        requery |= needs_backend_filter;
                    }
                }
                let refresh = ui.button("Refresh from current root").clicked();
                if refresh {
                    self.browser.failed = false;
                    self.browser.discovery_cancelled = false;
                    self.browser.filter.clear();
                    self.browser.evidence_filter = None;
                    self.browser.paging.reset();
                }
                (filter, refresh)
            })
            .inner;
        if refresh {
            self.request_region(None);
            ui.ctx().request_repaint();
            return;
        }

        let filter_focused = filter_response.has_focus();
        let filter_submitted =
            filter_response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        let filter_escaped =
            filter_response.lost_focus() && ui.input(|i| i.key_pressed(Key::Escape));
        let wants_kb = ui.ctx().wants_keyboard_input();

        if !wants_kb_before
            && !filter_focused
            && !filter_escaped
            && ui.input(|i| {
                !i.modifiers.command
                    && !i.modifiers.ctrl
                    && !i.modifiers.alt
                    && (i.key_pressed(Key::Slash)
                        || i.events
                            .iter()
                            .any(|e| matches!(e, Event::Text(text) if text == "/")))
            })
        {
            filter_response.request_focus();
        }
        if !wants_kb_before
            && !wants_kb
            && !filter_focused
            && !filter_escaped
            && ui.input(|i| i.key_pressed(Key::Escape))
            && (!self.browser.filter.is_empty() || self.browser.evidence_filter.is_some())
        {
            let evidence_changed = self.browser.evidence_filter.take().is_some();
            self.browser.filter.clear();
            if evidence_changed {
                self.browser.paging.reset();
                requery |= needs_backend_filter;
            }
        }

        let go = {
            let catalog = self.browser.catalog.as_ref().unwrap();
            let evidence_counts = navigation::evidence_counts(catalog);
            if !evidence_counts.is_empty() || self.browser.evidence_filter.is_some() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("EVIDENCE", MUTED));
                    let all_active = self.browser.evidence_filter.is_none();
                    let all_count = catalog.total.max(catalog.rows.len());
                    if ui
                        .selectable_label(
                            all_active,
                            mono(
                                format!("All ({all_count})"),
                                if all_active { TEAL } else { PAPER },
                            ),
                        )
                        .on_hover_text("Show candidates with any evidence type")
                        .clicked()
                        && !all_active
                    {
                        self.browser.evidence_filter = None;
                        self.browser.paging.reset();
                        requery |= needs_backend_filter;
                    }
                    for item in &evidence_counts {
                        let selected =
                            self.browser.evidence_filter.as_deref() == Some(item.kind.as_str());
                        if ui
                            .selectable_label(
                                selected,
                                mono(
                                    format!("{} ({})", item.kind, item.count),
                                    if selected { TEAL } else { PAPER },
                                ),
                            )
                            .on_hover_text(format!(
                                "Filter by {} evidence (count on current page)",
                                item.kind
                            ))
                            .clicked()
                        {
                            self.browser.evidence_filter = if selected {
                                None
                            } else {
                                Some(item.kind.clone())
                            };
                            self.browser.paging.reset();
                            requery |= needs_backend_filter;
                        }
                    }
                    let active_missing = self
                        .browser
                        .evidence_filter
                        .as_deref()
                        .filter(|active| !evidence_counts.iter().any(|item| item.kind == *active))
                        .map(str::to_owned);
                    if let Some(kind) = active_missing
                        && ui
                            .selectable_label(true, mono(format!("{kind} (0)"), TEAL))
                            .clicked()
                    {
                        self.browser.evidence_filter = None;
                        self.browser.paging.reset();
                        requery |= needs_backend_filter;
                    }
                });
            }

            let rows = navigation::filter_rows(
                catalog,
                &self.browser.filter,
                self.browser.evidence_filter.as_deref(),
            );
            let summary = navigation::summarize(catalog, rows.len());
            let counts_label = if catalog.total > 0 && catalog.total != summary.total {
                format!("Showing {} / {} candidates", summary.visible, catalog.total)
            } else {
                summary.counts_label()
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(mono(counts_label, TEAL));
                ui.separator();
                if summary.truncated {
                    ui.colored_label(GOLD, "Truncated").on_hover_text(
                        "Discovery reached the catalog limit; additional functions may exist.",
                    );
                } else {
                    ui.colored_label(MUTED, "Complete")
                        .on_hover_text("All discovered candidates fit within the catalog limit.");
                }
                if catalog.duplicate_starts > 0 {
                    ui.separator();
                    ui.colored_label(MUTED, format!("Duplicates {}", catalog.duplicate_starts))
                        .on_hover_text(
                            "Duplicate start addresses observed across discovery sources and merged.",
                        );
                }
                if summary.rejected > 0 {
                    ui.separator();
                    ui.colored_label(GOLD, format!("Rejected {}", summary.rejected))
                        .on_hover_text("Candidate addresses that did not decode as valid code.");
                }
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(self.browser.paging.can_prev(), Button::new("Prev"))
                    .on_hover_text("Load the previous candidate page")
                    .clicked()
                    && self.browser.paging.go_prev()
                {
                    requery = true;
                }
                ui.label(mono(
                    format!("Page {}", self.browser.paging.page_number()),
                    PAPER,
                ));
                if ui
                    .add_enabled(catalog.next_after.is_some(), Button::new("Next"))
                    .on_hover_text("Load the next candidate page")
                    .clicked()
                    && self.browser.paging.go_next(catalog.next_after)
                {
                    requery = true;
                }
                ui.separator();
                for size in paging::PAGE_SIZES {
                    let active = self.browser.paging.page_size == size;
                    if ui
                        .selectable_label(
                            active,
                            mono(format!("{size}"), if active { TEAL } else { PAPER }),
                        )
                        .on_hover_text(format!("Show up to {size} candidates per page"))
                        .clicked()
                        && self.browser.paging.set_page_size(size)
                    {
                        requery = true;
                    }
                }
            });
            ui.colored_label(
                MUTED,
                "Keys: / filter  ·  Up/Down or PgUp/PgDn select  ·  Enter analyze  ·  Esc blur/clear  ·  F listing",
            );
            for message in &catalog.diagnostics {
                ui.colored_label(MUTED, message);
            }
            ui.separator();

            if rows.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(MUTED, "No matching candidates");
                    if (!self.browser.filter.is_empty() || self.browser.evidence_filter.is_some())
                        && ui.button("Clear filters").clicked()
                    {
                        let evidence_changed = self.browser.evidence_filter.take().is_some();
                        self.browser.filter.clear();
                        if evidence_changed {
                            self.browser.paging.reset();
                            requery |= needs_backend_filter;
                        }
                    }
                });
                self.browser.cursor = None;
                None
            } else {
                let mut index =
                    navigation::resolve_cursor(&rows, self.browser.cursor, current_root)
                        .unwrap_or(0);
                let list_nav = !wants_kb || filter_focused;
                let movement = if list_nav {
                    ui.input(|i| {
                        if i.key_pressed(Key::ArrowUp) {
                            Some(navigation::Move::Up)
                        } else if i.key_pressed(Key::ArrowDown) {
                            Some(navigation::Move::Down)
                        } else if i.key_pressed(Key::PageUp) {
                            Some(navigation::Move::PageUp(10))
                        } else if i.key_pressed(Key::PageDown) {
                            Some(navigation::Move::PageDown(10))
                        } else if !filter_focused && i.key_pressed(Key::Home) {
                            Some(navigation::Move::First)
                        } else if !filter_focused && i.key_pressed(Key::End) {
                            Some(navigation::Move::Last)
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                if let Some(action) = movement {
                    index = navigation::step_cursor(index, rows.len(), action);
                }
                let active = rows[index].va;
                self.browser.cursor = Some(active);
                let activate_key = filter_submitted
                    || (!wants_kb_before && !wants_kb && ui.input(|i| i.key_pressed(Key::Enter)));
                let mut go = activate_key.then_some(active);
                let moving = movement.is_some();
                ScrollArea::vertical()
                    .id_salt("candidates")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for row_item in &rows {
                            let va = row_item.va;
                            let is_cursor = active == va;
                            let is_current = current_root == va;
                            let is_initial = initial_root == Some(va);
                            let hover = row_hover_text(row_item, is_current, is_initial);
                            let row = ui.horizontal_wrapped(|ui| {
                                if ui
                                    .link(mono(format!("{va:#x}"), TEAL))
                                    .on_hover_text(hover.as_str())
                                    .clicked()
                                {
                                    go = Some(va);
                                }
                                if ui
                                    .selectable_label(
                                        is_cursor,
                                        mono(
                                            row_item.name.as_str(),
                                            if is_current { TEAL } else { PAPER },
                                        ),
                                    )
                                    .on_hover_text(hover.as_str())
                                    .clicked()
                                {
                                    go = Some(va);
                                }
                                if is_current {
                                    ui.label(mono("current", TEAL));
                                }
                                if is_initial {
                                    ui.label(mono("initial", MUTED));
                                }
                                if !row_item.evidence.is_empty() {
                                    ui.label(mono(row_item.evidence.as_str(), MUTED));
                                }
                            });
                            if moving && is_cursor {
                                row.response.scroll_to_me(None);
                            }
                        }
                    });
                go
            }
        };
        if requery {
            self.request_region(None);
            ui.ctx().request_repaint();
        } else if let Some(va) = go {
            self.request_region(Some(va));
            ui.ctx().request_repaint();
        }
    }
}

#[cfg(test)]
mod tests;
