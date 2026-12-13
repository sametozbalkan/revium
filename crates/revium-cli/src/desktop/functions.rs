//! Explicit local reanalysis. Never enlarge an already approved projection.
use super::*;
use revium_analysis::functions::Catalog;
use std::{thread, time::Duration};

#[derive(Default)]
pub(super) struct Browser {
    pub catalog: Option<Catalog>,
    filter: String,
    pub cursor: Option<u64>,
    pending: Option<thread::JoinHandle<Result<Reply>>>,
    failed: bool,
}
enum Reply {
    Index(Catalog),
    Region(Box<Report>),
}

pub(super) fn discover(bytes: &[u8], start: Option<u64>) -> Result<Catalog> {
    let raw = worker::run(bytes, Some(Query::Functions { start, json: true }), false)?;
    Ok(serde_json::from_slice(&raw)?)
}

impl Workbench {
    fn request_region(&mut self, va: Option<u64>) {
        if self.browser.pending.is_some() {
            return;
        }
        let data = self.view.bytes.clone();
        let root = self.graph.root;
        self.error.clear();
        self.browser.failed = false;
        self.browser.pending = Some(thread::spawn(move || {
            let Some(va) = va else {
                return Ok(Reply::Index(discover(&data, Some(root))?));
            };
            let raw = worker::run(
                &data,
                Some(Query::Explain {
                    start: Some(va),
                    json: true,
                    effects: false,
                }),
                false,
            )?;
            let report: Report = serde_json::from_slice(&raw)?;
            anyhow::ensure!(report.graph.root == va, "reader returned a different root");
            report.verify_sources(&data)?;
            Ok(Reply::Region(Box::new(report)))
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
                        .map_or("", String::as_str),
            "Save or clear the draft before changing functions"
        );
        self.covered = report.covered();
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
        self.graph = report.graph;
        self.traces = report.traces;
        self.flow = report.flow;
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
        let result = self
            .browser
            .pending
            .take()
            .unwrap()
            .join()
            .map_err(|_| anyhow::anyhow!("Function worker stopped"))
            .and_then(|r| r)
            .and_then(|reply| match reply {
                Reply::Index(c) => {
                    self.browser.catalog = Some(c);
                    self.browser.cursor = Some(self.graph.root);
                    Ok(())
                }
                Reply::Region(r) => self.apply_region(*r),
            });
        if let Err(e) = result {
            self.browser.failed = true;
            self.error = e.to_string()
        }
    }
    pub(super) fn functions(&mut self, ui: &mut Ui) {
        if self.browser.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading the selected snapshot…");
            });
            return;
        }
        let Some(catalog) = &self.browser.catalog else {
            if !self.browser.failed || ui.button("Retry discovery").clicked() {
                self.request_region(None);
                ui.ctx().request_repaint();
            }
            return;
        };
        let refresh = ui
            .horizontal_wrapped(|ui| {
                ui.label(mono(format!("Candidates {}", catalog.rows.len()), TEAL));
                ui.separator();
                ui.add(
                    TextEdit::singleline(&mut self.browser.filter)
                        .hint_text("Name, address or evidence")
                        .desired_width(240.),
                );
                if ui.button("Refresh from current root").clicked() {
                    self.browser.failed = false;
                    self.browser.filter.clear();
                    return true;
                }
                false
            })
            .inner;
        if refresh {
            self.request_region(None);
            ui.ctx().request_repaint();
            return;
        }
        ui.colored_label(MUTED,"Select a candidate to analyze its region. The current graph stays available until the new analysis succeeds.");
        if catalog.truncated || catalog.rejected > 0 {
            ui.colored_label(
                GOLD,
                format!(
                    "Rejected {}    Truncated {}",
                    catalog.rejected, catalog.truncated
                ),
            );
        }
        for message in &catalog.diagnostics {
            ui.colored_label(MUTED, message);
        }
        ui.separator();
        let needle = self.browser.filter.to_lowercase();
        let rows: Vec<_> = catalog
            .rows
            .iter()
            .filter_map(|(&va, c)| {
                let name = c.label(va);
                let evidence = c.evidence();
                format!("{va:#x} {name} {} {evidence}", c.names.join(" "))
                    .to_lowercase()
                    .contains(&needle)
                    .then_some((va, c, name, evidence))
            })
            .collect();
        if rows.is_empty() {
            ui.label("No matching candidates");
            self.browser.cursor = None;
            return;
        }
        let old = self.browser.cursor.or(Some(self.graph.root));
        let mut index = rows.iter().position(|r| Some(r.0) == old).unwrap_or(0);
        let key = |k| !ui.ctx().wants_keyboard_input() && ui.input(|i| i.key_pressed(k));
        let moving = key(Key::ArrowUp) || key(Key::ArrowDown);
        if key(Key::ArrowUp) {
            index = index.saturating_sub(1);
        }
        if key(Key::ArrowDown) {
            index = (index + 1).min(rows.len() - 1);
        }
        let active = rows[index].0;
        self.browser.cursor = Some(active);
        let mut go = key(Key::Enter).then_some(active);
        ScrollArea::vertical().id_salt("candidates").show(ui, |ui| {
            for (va, c, name, evidence) in rows {
                let row = ui.horizontal_wrapped(|ui| {
                    if ui.link(mono(format!("{va:#x}"), TEAL)).clicked() {
                        go = Some(va)
                    }
                    if ui
                        .selectable_label(active == va, mono(&name, PAPER))
                        .on_hover_text(c.names.join("\n"))
                        .clicked()
                    {
                        go = Some(va)
                    }
                    ui.label(mono(evidence, MUTED));
                });
                if moving && active == va {
                    row.response.scroll_to_me(None);
                }
            }
        });
        if let Some(va) = go {
            self.request_region(Some(va));
            ui.ctx().request_repaint()
        }
    }
}
