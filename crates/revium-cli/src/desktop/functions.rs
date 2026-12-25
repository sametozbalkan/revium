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
        if va.is_some() {
            self.browser.ensure_initial(&self.view.id, self.graph.root);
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
            let cached = self.browser.cache.take(&key);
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
            self.editor
                == self
                    .log
                    .labels
                    .get(&self.selected)
                    .map_or("", String::as_str)
                && self.field
                    == self
                        .log
                        .fields
                        .get(&self.selected)
                        .map_or("", String::as_str)
                && self.type_target.is_empty()
                && self.type_spec.is_empty(),
            "Save or clear the draft before changing functions"
        );
        self.browser.ensure_initial(&self.view.id, self.graph.root);
        self.covered = report.covered();
        let pe = self.view.bytes.starts_with(b"MZ");
        self.frame = report.frame_analysis(pe);
        self.memory_rows = report.memory_accesses();
        self.base_flow = report.base_flow(&self.memory_rows);
        self.type_report = revium_analysis::Image::parse(&self.view.bytes)
            .map(|img| report.type_recovery_with_context(&img, None))
            .unwrap_or_else(|_| report.type_recovery_from(pe, &self.memory_rows, &self.base_flow));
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
mod tests {
    use super::super::support::preview;
    use super::*;
    use crate::render::render;
    use revium_analysis::{Image, functions::Candidate};
    use revium_project::Manifest;
    use std::time::Instant;

    fn render_region(bytes: &[u8], start: Option<u64>) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        render(
            Some(Query::Explain {
                local: false,
                start,
                json: true,
                effects: false,
                max_blocks: None,
                max_insns: None,
            }),
            bytes,
            &mut raw,
        )?;
        Ok(raw)
    }

    #[test]
    fn fresh_and_cached_reports_agree_at_both_roots_on_elf_and_pe() -> Result<()> {
        for pe in [false, true] {
            let bytes = preview::leaf(pe);
            let root = Image::parse(&bytes)?.entry().unwrap().0;
            let mut cache = Cache::default();
            // The initial query may omit an explicit root.
            let initial = render_region(&bytes, None)?;
            cache.insert(CacheKey::new("snapshot", root), initial.into_boxed_slice());
            for va in [root + 12, root, root + 12] {
                let key = CacheKey::new("snapshot", va);
                let cached = cache.take(&key);
                let hit = cached.is_some();
                let mut ran = false;
                let region = read_region(key, &bytes, cached, || {
                    ran = true;
                    render_region(&bytes, Some(va))
                })?;
                assert_eq!(ran, !hit);
                assert_eq!(region.report.graph.root, va);
                assert_eq!(&*region.raw, render_region(&bytes, Some(va))?);
                assert_eq!(serde_json::to_vec(&region.report)?, &*region.raw);
                cache.insert(region.key, region.raw);
            }
        }
        Ok(())
    }

    #[test]
    fn cached_joins_replace_the_previous_regions_base_evidence() -> Result<()> {
        for pe in [false, true] {
            for conflict in [false, true] {
                let bytes = preview::base_flow(pe, conflict);
                let image = Image::parse(&bytes)?;
                let root = image.entry().unwrap().0;
                let site = root + 12;
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("join.revium");
                let mut wire = Vec::new();
                render(None, &bytes, &mut wire)?;
                Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
                let db = Project::open(&path)?;
                let view = db.load(None)?;
                let log = db.journal(&view)?;
                let mut app = Workbench::new("Join".into(), db, view, log, image.explain(None)?);
                let initial = app.base_flow.clone();
                assert_eq!(initial[&site].stop.is_some(), conflict);
                let key = CacheKey::new(&app.view.id, root);
                app.browser
                    .cache
                    .insert(key.clone(), render_region(&bytes, None)?.into_boxed_slice());
                // With a new selection starting at the load, r8 is an entry value.
                app.apply_region(image.explain(Some(revium_core::Va(site)))?)?;
                assert_eq!(app.base_flow[&site].origin.as_deref(), Some("r8"));
                assert!(app.base_flow[&site].copies.is_empty());
                let cached = app.browser.cache.take(&key);
                let hit = read_region(key, &bytes, cached, || anyhow::bail!("cache miss"))?;
                app.apply_region(hit.report)?;
                assert_eq!(app.base_flow, initial);
            }
        }
        Ok(())
    }

    #[test]
    fn contextual_results_replay_identically_with_a_verified_cache_hit() -> Result<()> {
        for pe in [false, true] {
            for bytes in [preview::blend(pe), preview::weights(pe)] {
                let root = Image::parse(&bytes)?.entry().unwrap().0;
                let fresh = render_region(&bytes, Some(root))?;
                let key = CacheKey::new("fixture", root);
                let mut cache = Cache::default();
                cache.insert(key.clone(), fresh.clone().into_boxed_slice());
                let raw = cache.take(&key);
                let hit = read_region(key, &bytes, raw, || {
                    anyhow::bail!("unexpected recomputation")
                })?;
                assert_eq!(&*hit.raw, fresh);
                assert_eq!(render_region(&bytes, None)?, fresh);
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_cached_replies_run_fresh_and_invalid_fresh_replies_fail() -> Result<()> {
        let bytes = preview::leaf(false);
        let root = Image::parse(&bytes)?.entry().unwrap().0;
        let raw = render_region(&bytes, Some(root))?;
        let wrong_root = render_region(&bytes, Some(root + 12))?;
        let mut changed = bytes.clone();
        let report: Report = serde_json::from_slice(&raw)?;
        let offset = usize::try_from(report.graph.lines[&root].file)?;
        changed[offset + 2] ^= 1;
        let changed_raw = render_region(&changed, Some(root))?;
        assert_ne!(raw, changed_raw);
        for invalid in [vec![b'{'], wrong_root, raw] {
            let key = CacheKey::new("changed snapshot", root);
            let region = read_region(
                key,
                &changed,
                Some(invalid.clone().into_boxed_slice()),
                || Ok(changed_raw.clone()),
            )?;
            assert_eq!(&*region.raw, changed_raw);
            let key = CacheKey::new("changed snapshot", root);
            assert!(read_region(key, &changed, None, || Ok(invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn workbench_reaffirms_hits_and_preserves_the_draft_guard() -> Result<()> {
        let bytes = preview::leaf(false);
        let image = Image::parse(&bytes)?;
        let root = image.entry().unwrap().0;
        let other = root + 12;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.revium");
        let mut wire = Vec::new();
        render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let mut app = Workbench::new("Cache".into(), db, view, log, image.explain(None)?);
        app.browser.catalog = Some(image.functions(None)?);
        app.browser
            .remember_initial(&app.view.id, root, render_region(&bytes, None)?);
        app.browser.cache.insert(
            CacheKey::new(&app.view.id, other),
            render_region(&bytes, Some(other))?.into_boxed_slice(),
        );

        let ctx = Context::default();
        let finish = |app: &mut Workbench| {
            let start = Instant::now();
            while app.browser.pending.is_some() {
                assert!(start.elapsed() < Duration::from_secs(5));
                app.poll_browser(&ctx);
                thread::sleep(Duration::from_millis(1));
            }
        };
        let switch = |app: &mut Workbench, va| {
            app.request_region(Some(va));
            finish(app);
        };
        app.editor = "pending".into();
        switch(&mut app, other);
        assert_eq!(app.graph.root, root);
        assert_eq!(app.editor, "pending");
        assert!(app.error.contains("draft"));
        app.editor.clear();
        app.save(Action::Rename("Initial label".into()));
        assert!(app.log.revision > 0);
        switch(&mut app, other);
        assert_eq!(app.graph.root, other);
        assert!(app.error.is_empty(), "{}", app.error);
        switch(&mut app, root);
        assert_eq!(app.graph.root, root);
        assert_eq!(app.editor, "Initial label");

        // An appended byte outside the observed spans changes the immutable
        // input identity even though the previous report's spans still match.
        let mut changed = bytes;
        changed.push(0);
        wire.clear();
        render(None, &changed, &mut wire)?;
        let new_id = Project::import(&path, &changed, &Manifest::decode(&wire, &changed)?)?;
        assert_ne!(app.view.id, new_id);
        app.request_region(Some(other));
        app.view = app.db.load(Some(&new_id))?;
        finish(&mut app);
        assert_eq!(app.graph.root, root);
        assert!(app.error.contains("snapshot changed"));
        Ok(())
    }

    #[test]
    fn paged_discovery_advances_and_returns_beyond_512_candidates() -> Result<()> {
        let mut catalog = Catalog::default();
        for i in 0..560usize {
            let va = 0x401000 + (i as u64) * 16;
            catalog.rows.insert(
                va,
                Candidate {
                    entry: i == 0,
                    elf_unwind: true,
                    unwind_end: Some(va + 12),
                    ..Default::default()
                },
            );
        }
        catalog.total = 560;
        catalog.duplicate_starts = 2;

        let mut paging = paging::PageState::default();
        let p1 = catalog.paginate(&revium_analysis::functions::PageQuery {
            after: paging.current_after(),
            limit: Some(paging.page_size),
            evidence: None,
        })?;
        assert_eq!(p1.rows.len(), 250);
        assert_eq!(p1.total, 560);
        assert!(p1.next_after.is_some());
        assert_eq!(paging.page_number(), 1);

        assert!(paging.go_next(p1.next_after));
        let p2 = catalog.paginate(&revium_analysis::functions::PageQuery {
            after: paging.current_after(),
            limit: Some(paging.page_size),
            evidence: None,
        })?;
        assert_eq!(p2.rows.len(), 250);
        assert_eq!(paging.page_number(), 2);
        assert!(p2.rows.keys().all(|va| *va > p1.next_after.unwrap()));

        assert!(paging.go_next(p2.next_after));
        let p3 = catalog.paginate(&revium_analysis::functions::PageQuery {
            after: paging.current_after(),
            limit: Some(paging.page_size),
            evidence: None,
        })?;
        assert_eq!(p3.rows.len(), 60);
        assert_eq!(p3.next_after, None);
        assert_eq!(paging.page_number(), 3);

        assert!(paging.go_prev());
        assert!(paging.go_prev());
        let p1_again = catalog.paginate(&revium_analysis::functions::PageQuery {
            after: paging.current_after(),
            limit: Some(paging.page_size),
            evidence: None,
        })?;
        assert_eq!(
            p1_again.rows.keys().copied().collect::<Vec<_>>(),
            p1.rows.keys().copied().collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn cancel_pending_and_stale_reply_preserve_state_and_draft() -> Result<()> {
        let bytes = preview::leaf(false);
        let image = Image::parse(&bytes)?;
        let root = image.entry().unwrap().0;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cancel.revium");
        let mut wire = Vec::new();
        render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let mut app = Workbench::new("Cancel".into(), db, view, log, image.explain(None)?);

        let initial_catalog = image.functions(None)?;
        app.browser.catalog = Some(initial_catalog.clone());
        app.selected = root;
        app.editor = "unsaved_name".into();
        app.field = "unsaved_note".into();
        app.back = vec![root];
        app.forward = vec![root + 12];

        let cancel_flag = Arc::new(AtomicBool::new(false));
        app.browser.request_id = 1;
        app.browser.pending_id = 1;
        app.browser.cancel = Some(cancel_flag.clone());
        let snap = app.view.id.clone();
        app.browser.pending = Some(thread::spawn(move || {
            Ok((
                1,
                Reply::Index {
                    snapshot: snap,
                    evidence: None,
                    catalog: Catalog::default(),
                },
            ))
        }));

        app.cancel_pending();
        assert!(cancel_flag.load(Ordering::Acquire));
        assert!(app.browser.pending.is_none());
        assert_eq!(app.selected, root);
        assert_eq!(app.editor, "unsaved_name");
        assert_eq!(app.field, "unsaved_note");
        assert_eq!(app.back, vec![root]);
        assert_eq!(app.forward, vec![root + 12]);
        assert_eq!(
            app.browser.catalog.as_ref().unwrap().rows.len(),
            initial_catalog.rows.len()
        );

        // Simulate a stale reply arriving after a newer request ID was issued.
        let mut stale = Catalog::default();
        stale.rows.insert(0xdeadbeef, Candidate::default());
        app.browser.request_id = 2;
        app.browser.pending_id = 2;
        let snap2 = app.view.id.clone();
        app.browser.pending = Some(thread::spawn(move || {
            Ok((
                1,
                Reply::Index {
                    snapshot: snap2,
                    evidence: None,
                    catalog: stale,
                },
            ))
        }));
        let ctx = Context::default();
        let start = Instant::now();
        while app.browser.pending.is_some() {
            assert!(start.elapsed() < Duration::from_secs(5));
            app.poll_browser(&ctx);
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !app.browser
                .catalog
                .as_ref()
                .unwrap()
                .rows
                .contains_key(&0xdeadbeef)
        );
        assert_eq!(app.selected, root);
        assert_eq!(app.editor, "unsaved_name");
        assert_eq!(app.field, "unsaved_note");
        assert_eq!(app.back, vec![root]);
        assert_eq!(app.forward, vec![root + 12]);
        assert!(app.error.is_empty());
        Ok(())
    }

    #[test]
    fn hover_text_includes_unwind_end_and_narrow_panel_renders_cleanly() -> Result<()> {
        let candidate = Candidate {
            elf_unwind: true,
            unwind_end: Some(0x401040),
            ..Default::default()
        };
        let row = navigation::Row {
            va: 0x401000,
            candidate: &candidate,
            name: "sub_401000".into(),
            evidence: candidate.evidence(),
        };
        let hover = row_hover_text(&row, false, false);
        assert!(
            hover.contains("ELF unwind range to 0x401040"),
            "missing unwind_end in hover: {hover}"
        );

        let bytes = preview::leaf(false);
        let image = Image::parse(&bytes)?;
        let root = image.entry().unwrap().0;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("narrow.revium");
        let mut wire = Vec::new();
        render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let mut app = Workbench::new("Narrow".into(), db, view, log, image.explain(None)?);
        let mut catalog = Catalog::default();
        catalog.rows.insert(root, candidate);
        catalog.total = 600;
        catalog.duplicate_starts = 3;
        catalog.next_after = Some(root);
        app.browser.catalog = Some(catalog);
        app.mode = Mode::Functions;

        let ctx = Context::default();
        theme(&ctx);
        let narrow = |app: &mut Workbench| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(260., 480.))),
                ..Default::default()
            };
            ctx.run(input, |ctx| {
                CentralPanel::default().show(ctx, |ui| app.functions(ui));
            })
        };
        let out = narrow(&mut app);
        let text: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(text.iter().any(|t| t == "Prev"));
        assert!(text.iter().any(|t| t == "Next"));
        assert!(text.iter().any(|t| t == "Duplicates 3"));

        // Narrow render while pending shows Cancel button without panicking.
        let flag = Arc::new(AtomicBool::new(false));
        app.browser.cancel = Some(flag);
        let snap3 = app.view.id.clone();
        app.browser.pending = Some(thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            Ok((
                99,
                Reply::Index {
                    snapshot: snap3,
                    evidence: None,
                    catalog: Catalog::default(),
                },
            ))
        }));
        let pending_out = narrow(&mut app);
        assert!(pending_out.shapes.iter().any(|s| match &s.shape {
            Shape::Text(t) => t.galley.text() == "Cancel",
            _ => false,
        }));
        app.cancel_pending();
        Ok(())
    }

    #[test]
    fn clearing_single_row_server_filtered_evidence_triggers_backend_requery() -> Result<()> {
        let bytes = preview::leaf(false);
        let image = Image::parse(&bytes)?;
        let root = image.entry().unwrap().0;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("filter_clear.revium");
        let mut wire = Vec::new();
        render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let mut app = Workbench::new("FilterClear".into(), db, view, log, image.explain(None)?);

        // Simulate a 1-row server-filtered catalog (e.g. `entry (1)` from a 700-function binary).
        let mut filtered = Catalog::default();
        filtered.rows.insert(
            root,
            Candidate {
                entry: true,
                ..Default::default()
            },
        );
        filtered.total = 1;
        filtered.next_after = None;
        app.browser.catalog = Some(filtered);
        app.browser.evidence_filter = Some("entry".into());
        app.browser.catalog_evidence = Some("entry".into());
        app.mode = Mode::Functions;

        let ctx = Context::default();
        theme(&ctx);
        // Pressing Escape clears the evidence filter; because catalog_evidence was Some("entry"),
        // this MUST trigger a backend requery even though rows.len() == total == 1 and next_after == None.
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(640., 480.))),
            ..Default::default()
        };
        input.events.push(Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| {
            CentralPanel::default().show(ctx, |ui| app.functions(ui));
        });
        assert!(app.browser.evidence_filter.is_none());
        assert!(
            app.browser.pending.is_some(),
            "clearing a server-filtered 1-row catalog must requery the backend"
        );
        app.cancel_pending();
        Ok(())
    }

    #[test]
    fn keyboard_selection_filter_and_recent_return_to_initial() -> Result<()> {
        let bytes = preview::leaf(false);
        let image = Image::parse(&bytes)?;
        let root = image.entry().unwrap().0;
        let other = root + 12;
        let extra = other + 0x100;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("browse.revium");
        let mut wire = Vec::new();
        render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let mut app = Workbench::new("Browse".into(), db, view, log, image.explain(None)?);

        let mut catalog = Catalog::default();
        catalog.rows.insert(
            root,
            Candidate {
                entry: true,
                selected: true,
                names: vec!["origin_fn".into(), "start_alias".into()],
                elf: true,
                ..Default::default()
            },
        );
        catalog.rows.insert(
            other,
            Candidate {
                calls: vec![root],
                names: vec!["leaf_helper".into()],
                elf: true,
                ..Default::default()
            },
        );
        catalog.rows.insert(
            extra,
            Candidate {
                names: vec!["exported_calc".into()],
                export: true,
                runtime_end: Some(extra + 0x40),
                ..Default::default()
            },
        );
        catalog.truncated = true;
        app.browser.catalog = Some(catalog);
        app.browser
            .remember_initial(&app.view.id, root, render_region(&bytes, None)?);
        app.browser.cache.insert(
            CacheKey::new(&app.view.id, other),
            render_region(&bytes, Some(other))?.into_boxed_slice(),
        );

        let ctx = Context::default();
        theme(&ctx);
        let run_frame = |app: &mut Workbench, events: Vec<Event>| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1250., 780.))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| app.draw(ctx))
        };
        let press = |app: &mut Workbench, key: Key| {
            let events = [true, false]
                .into_iter()
                .map(|pressed| Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                })
                .collect();
            run_frame(app, events)
        };
        let finish = |app: &mut Workbench| {
            let start = Instant::now();
            while app.browser.pending.is_some() {
                assert!(start.elapsed() < Duration::from_secs(5));
                app.poll_browser(&ctx);
                thread::sleep(Duration::from_millis(1));
            }
        };

        run_frame(&mut app, vec![]);
        press(&mut app, Key::F);
        assert_eq!(app.mode, Mode::Functions);
        assert_eq!(app.browser.cursor, Some(root));

        press(&mut app, Key::ArrowDown);
        assert_eq!(app.browser.cursor, Some(other));
        press(&mut app, Key::ArrowDown);
        assert_eq!(app.browser.cursor, Some(extra));

        // Evidence filter narrows to direct calls and snaps selection to the visible match.
        app.browser.evidence_filter = Some("direct calls".into());
        run_frame(&mut app, vec![]);
        assert_eq!(app.browser.cursor, Some(other));

        // Enter switches to the selected candidate.
        press(&mut app, Key::Enter);
        finish(&mut app);
        assert_eq!(app.graph.root, other);
        assert!(app.error.is_empty(), "{}", app.error);

        // Click the initial function tab in Recent to return to the original function.
        let frame = run_frame(&mut app, vec![]);
        let pos = frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t) if t.galley.text() == "origin_fn (initial)" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .expect("missing initial function in Recent");
        run_frame(&mut app, vec![Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            run_frame(
                &mut app,
                vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                }],
            );
        }
        finish(&mut app);
        assert_eq!(app.graph.root, root);
        assert!(app.error.is_empty(), "{}", app.error);

        // Even after cache eviction, Recent still keeps the initial function reachable.
        assert!(
            app.browser
                .cache
                .take(&CacheKey::new(&app.view.id, root))
                .is_some()
        );
        let recent = navigation::recent_roots(
            &app.browser.cache.roots(&app.view.id),
            other,
            app.browser.initial_root(&app.view.id),
        );
        assert_eq!(recent, vec![root, other]);
        Ok(())
    }

    #[test]
    #[ignore = "local release timing on owned fixtures"]
    fn measure_region_reuse() -> Result<()> {
        const RUNS: usize = 101;
        let mut inputs = vec![
            ("ELF leaf", preview::leaf(false)),
            ("PE leaf", preview::leaf(true)),
            ("ELF 63 choices", preview::wide_specimen(63)),
        ];
        if let Some(path) = std::env::var_os("REVIUM_TIMING_IMAGE") {
            inputs.push(("Local reference image", std::fs::read(path)?));
        }
        for (name, bytes) in inputs {
            let root = Image::parse(&bytes)?.entry().unwrap().0;
            let key = || CacheKey::new("measurement snapshot", root);
            let mut cache = Cache::default();
            cache.insert(key(), render_region(&bytes, Some(root))?.into_boxed_slice());
            let mut cold = Vec::with_capacity(RUNS);
            let mut warm = Vec::with_capacity(RUNS);
            for _ in 0..RUNS {
                let start = Instant::now();
                let fresh = read_region(key(), &bytes, None, || render_region(&bytes, Some(root)))?;
                cold.push(start.elapsed());

                let start = Instant::now();
                let cached = read_region(key(), &bytes, cache.take(&key()), || {
                    anyhow::bail!("reused analysis should skip rendering")
                })?;
                warm.push(start.elapsed());
                assert_eq!(cached.raw, fresh.raw);
                cache.insert(cached.key, cached.raw);
            }
            cold.sort_unstable();
            warm.sort_unstable();
            println!(
                "{name}: {} serialized bytes, median fresh {} ns, median reused {} ns, fresh/reused p95 {}/{} ns, worst {}/{} ns ({RUNS} pairs, in-process renderer)",
                cache.take(&key()).unwrap().len(),
                cold[RUNS / 2].as_nanos(),
                warm[RUNS / 2].as_nanos(),
                cold[95].as_nanos(),
                warm[95].as_nanos(),
                cold[RUNS - 1].as_nanos(),
                warm[RUNS - 1].as_nanos(),
            );
        }
        Ok(())
    }
}
