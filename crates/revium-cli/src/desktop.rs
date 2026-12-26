//! Native project viewer. Only the initial projection crosses the worker boundary.
use super::{Query, worker};
use anyhow::Result;
use eframe::egui::*;
use revium_analysis::semantics::{Flow, FlowDiagnostics, Op, PartialPseudocode, Report, Trace};
use revium_project::WordType;
mod calls;
mod decompiler;
mod functions;
mod highlight;
mod memory;
mod program;
#[cfg(feature = "extensions")]
mod review;
mod symbols;
mod types;
#[cfg(feature = "extensions")]
pub use review::review;
use std::collections::BTreeMap;
mod behavior;
use revium_analysis::structure::{Kind, Line, Structure};
use revium_core::Va;
use revium_project::{Action, Journal, Project, Snapshot};
use std::path::Path;

const INK: Color32 = Color32::from_rgb(16, 25, 37);
const PANEL: Color32 = Color32::from_rgb(23, 36, 52);
const ACTIVE: Color32 = Color32::from_rgb(32, 61, 78);
const TEAL: Color32 = Color32::from_rgb(72, 216, 197);
const GOLD: Color32 = Color32::from_rgb(239, 184, 102);
const PAPER: Color32 = Color32::from_rgb(223, 235, 245);
const MUTED: Color32 = Color32::from_rgb(140, 166, 189);

fn mono(s: impl Into<String>, color: Color32) -> RichText {
    RichText::new(s).monospace().color(color)
}
fn caption(ui: &mut Ui, s: impl Into<String>) {
    ui.add_space(8.);
    ui.label(RichText::new(s).size(11.).strong().color(MUTED));
    ui.add_space(3.);
}
fn frame(color: Color32) -> Frame {
    Frame::new()
        .fill(color)
        .inner_margin(Margin::symmetric(16, 12))
}

pub fn open(
    path: &Path,
    start: Option<u64>,
    stats: bool,
    diagram: bool,
    explain: bool,
    (pseudocode, data_flow, c_like): (bool, bool, bool),
    (functions, calls, memory, types, local): (bool, bool, bool, bool, bool),
) -> Result<()> {
    let db = Project::open(path)?;
    let view = db.load(None)?;
    let log = db.journal(&view)?;
    let mut catalog = None;
    let mut start = start;
    if functions {
        let items = functions::discover(&view.bytes, start)?;
        start = start
            .or_else(|| items.rows.iter().find(|(_, c)| c.entry).map(|(&va, _)| va))
            .or_else(|| items.rows.keys().next().copied());
        catalog = Some(items);
    }
    let raw = worker::run(
        &view.bytes,
        Some(Query::Explain {
            local,
            start,
            json: true,
            effects: false,
            max_blocks: None,
            max_insns: None,
        }),
        stats,
    )?;
    let report: Report = serde_json::from_slice(&raw)?;
    report.verify_sources(&view.bytes)?;
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut app = Workbench::new(name, db, view, log, report);
    app.browser
        .remember_initial(&app.view.id, app.graph.root, raw);
    app.browser.catalog = catalog;
    app.browser.local = local;
    app.data_flow = data_flow;
    app.decompiler.active = c_like;
    if data_flow
        && app.log.selection.is_none()
        && let Flow::Ready(p) = &app.flow
        && let Some(site) = p.return_site()
    {
        app.selected = site.va;
        app.refresh();
    }
    app.mode = if types {
        Mode::Types
    } else if memory {
        Mode::Memory
    } else if calls {
        Mode::Calls
    } else if functions {
        Mode::Functions
    } else if pseudocode || data_flow || c_like {
        Mode::Program
    } else if explain {
        Mode::Behavior
    } else if diagram {
        Mode::Graph
    } else {
        Mode::Listing
    };
    let icon =
        eframe::icon_data::from_png_bytes(include_bytes!("../../../docs/assets/revium.png"))?;
    let native = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_inner_size(if c_like { [1480., 850.] } else { [1250., 780.] })
            .with_min_inner_size([980., 610.])
            .with_icon(icon),
        ..Default::default()
    };
    eframe::run_native(
        "Revium",
        native,
        Box::new(move |cc| {
            theme(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

fn theme(ctx: &Context) {
    let mut v = Visuals::dark();
    v.override_text_color = Some(PAPER);
    v.panel_fill = PANEL;
    v.extreme_bg_color = INK;
    v.selection.bg_fill = ACTIVE;
    v.hyperlink_color = TEAL;
    v.widgets.inactive.bg_fill = ACTIVE;
    v.widgets.inactive.weak_bg_fill = ACTIVE;
    v.widgets.hovered.bg_fill = ACTIVE;
    v.widgets.hovered.weak_bg_fill = ACTIVE;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, TEAL);
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, TEAL);
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = vec2(8., 5.);
        s.spacing.button_padding = vec2(9., 5.);
        s.text_styles
            .insert(TextStyle::Monospace, FontId::monospace(14.));
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.));
    });
}

#[derive(Debug)]
struct Route {
    from: usize,
    to: usize,
    slot: usize,
    kind: Kind,
}

fn routes(graph: &Structure) -> Vec<Route> {
    let mut result = vec![];
    for (from, block) in graph.blocks.iter().enumerate() {
        for (slot, e) in graph
            .outgoing(block.last)
            .filter(|e| e.kind != Kind::Data)
            .enumerate()
        {
            if let Some(to) =
                e.to.and_then(|v| graph.blocks.binary_search_by_key(&v, |b| b.start).ok())
            {
                result.push(Route {
                    from,
                    to,
                    slot,
                    kind: e.kind,
                });
            }
        }
    }
    result
}

fn visible_rows(top: f32, bottom: f32, total: usize) -> std::ops::Range<usize> {
    let first = ((top / 84.).floor() as usize).min(total);
    let end = ((bottom / 84.).ceil() as usize).clamp(first, total);
    first..end
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Calls,
    Memory,
    Types,
    Functions,
    Symbols,
    Listing,
    Graph,
    Behavior,
    Program,
}

struct Workbench {
    browser: functions::Browser,
    frame: revium_analysis::semantics::FrameAnalysis,
    memory_rows: Vec<revium_analysis::semantics::MemoryAccess>,
    base_flow: BTreeMap<u64, revium_analysis::semantics::BaseFlow>,
    stack_memory: Option<revium_analysis::semantics::StackMemoryReport>,
    type_report: revium_analysis::semantics::TypeReport,
    type_target: String,
    type_spec: String,
    call_rows: std::sync::OnceLock<Vec<revium_analysis::semantics::CallSite>>,
    interprocedural_report:
        std::sync::OnceLock<Option<revium_analysis::semantics::InterproceduralReport>>,
    symbols: symbols::Panel,
    decompiler: decompiler::Panel,
    traces: BTreeMap<u64, Trace>,
    covered: usize,
    show_effects: bool,
    flow: Flow,
    diagnostics: Option<FlowDiagnostics>,
    partial_pseudocode: Option<PartialPseudocode>,
    joined_ssa: bool,
    data_flow: bool,
    routes: Vec<Route>,
    unresolved: usize,
    name: String,
    db: Project,
    view: Snapshot,
    log: Journal,
    graph: Structure,
    selected: u64,
    back: Vec<u64>,
    forward: Vec<u64>,
    search: String,
    mode: Mode,
    scroll: bool,
    editor: String,
    field: String,
    error: String,
}

impl Workbench {
    fn new(name: String, db: Project, view: Snapshot, log: Journal, report: Report) -> Self {
        let covered = report.covered();
        let pe = view.bytes.starts_with(b"MZ");
        let frame = report.frame_analysis(pe);
        let memory_rows = report.memory_accesses();
        let base_flow = report.base_flow(&memory_rows);
        let type_report = worker::run(
            &view.bytes,
            Some(Query::Types {
                start: Some(report.graph.root),
                local: report.graph.local_only,
                json: true,
            }),
            false,
        )
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_else(|| report.type_recovery_from(pe, &memory_rows, &base_flow));
        let Report {
            graph,
            traces,
            flow,
            diagnostics,
            partial_pseudocode,
            stack_memory,
            ..
        } = report;
        let selected = log
            .selection
            .filter(|v| graph.lines.contains_key(v) || graph.data.contains_key(v))
            .unwrap_or(graph.root);
        let mut app = Self {
            browser: Default::default(),
            frame,
            memory_rows,
            base_flow,
            stack_memory,
            type_report,
            type_target: String::new(),
            type_spec: String::new(),
            call_rows: Default::default(),
            interprocedural_report: Default::default(),
            symbols: Default::default(),
            decompiler: Default::default(),
            routes: routes(&graph),
            unresolved: graph.edges.iter().filter(|e| graph.unresolved(e)).count(),
            name,
            db,
            view,
            log,
            graph,
            selected,
            back: vec![],
            forward: vec![],
            search: String::new(),
            mode: Mode::Listing,
            covered,
            traces,
            show_effects: false,
            flow,
            diagnostics,
            partial_pseudocode,
            joined_ssa: false,
            data_flow: false,
            scroll: true,
            editor: String::new(),
            field: String::new(),
            error: String::new(),
        };
        if app.log.selection.is_some_and(|v| v != selected) {
            app.error = "Saved address outside this view. Showing the start.".into();
        }
        app.refresh();
        app
    }
    fn has_unsaved_draft(&self) -> bool {
        self.editor
            != self
                .log
                .labels
                .get(&self.selected)
                .map_or("", String::as_str)
            || self.field
                != self
                    .log
                    .fields
                    .get(&self.selected)
                    .map_or("", String::as_str)
            || !self.type_target.is_empty()
            || !self.type_spec.is_empty()
    }
    fn refresh(&mut self) {
        if self.mode == Mode::Graph && !self.graph.lines.contains_key(&self.selected) {
            self.mode = Mode::Listing;
        }
        self.editor = self
            .log
            .labels
            .get(&self.selected)
            .cloned()
            .unwrap_or_default();
        self.field = self
            .log
            .fields
            .get(&self.selected)
            .cloned()
            .unwrap_or_default();
        self.scroll = true;
    }
    fn go(&mut self, va: u64) {
        if va != self.selected
            && (self.graph.lines.contains_key(&va) || self.graph.data.contains_key(&va))
        {
            self.back.push(self.selected);
            self.forward.clear();
            self.selected = va;
            self.refresh();
        }
    }
    fn history(&mut self, forward: bool) {
        let (src, dst) = if forward {
            (&mut self.forward, &mut self.back)
        } else {
            (&mut self.back, &mut self.forward)
        };
        if let Some(va) = src.pop() {
            dst.push(self.selected);
            self.selected = va;
            self.refresh();
        }
    }
    fn save(&mut self, action: Action) {
        self.save_at(self.selected, action);
    }
    fn save_at(&mut self, va: u64, action: Action) {
        match self
            .db
            .edit(&self.view.id, self.log.revision, Va(va), action)
            .and_then(|_| self.db.journal(&self.view))
        {
            Ok(log) => {
                self.log = log;
                self.error.clear();
                self.refresh();
            }
            Err(e) => self.error = e.to_string(),
        }
    }
    fn line(&self, va: u64) -> Option<&Line> {
        self.graph
            .lines
            .get(&va)
            .or_else(|| self.graph.data.get(&va))
    }
    fn name_at(&self, va: u64) -> String {
        self.log
            .labels
            .get(&va)
            .or_else(|| self.graph.functions.get(&va)?.first())
            .cloned()
            .unwrap_or_else(|| format!("sub_{va:x}"))
    }
    fn index(&self) -> Vec<(u64, String)> {
        let needle = self.search.trim().to_lowercase();
        self.graph
            .functions
            .keys()
            .map(|&va| (va, self.name_at(va)))
            .chain(
                self.graph.data.iter().map(|(&va, line)| {
                    (va, self.log.labels.get(&va).unwrap_or(&line.text).clone())
                }),
            )
            .filter(|(va, s)| {
                format!(
                    "{va:#x} {s} {} {}",
                    self.line(*va).map_or("", |l| l.text.as_str()),
                    self.log.fields.get(va).map_or("", String::as_str)
                )
                .to_lowercase()
                .contains(&needle)
            })
            .collect()
    }
    fn keys(&mut self, ctx: &Context) {
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::P)) {
            ctx.memory_mut(|m| m.request_focus(Id::new("search")));
            return;
        }
        if ctx.wants_keyboard_input() {
            return;
        }
        let hit = |k| ctx.input(|i| i.key_pressed(k));
        if hit(Key::T) && !ctx.input(|i| i.modifiers.any()) {
            self.mode = if self.mode == Mode::Types {
                Mode::Listing
            } else {
                Mode::Types
            };
            return;
        }
        if hit(Key::M) && !ctx.input(|i| i.modifiers.any()) {
            self.mode = if self.mode == Mode::Memory {
                Mode::Listing
            } else {
                Mode::Memory
            };
        }
        if hit(Key::K) && !ctx.input(|i| i.modifiers.any()) {
            self.mode = if self.mode == Mode::Calls {
                Mode::Listing
            } else {
                Mode::Calls
            };
            return;
        }
        if hit(Key::F) {
            self.mode = if self.mode == Mode::Functions {
                Mode::Listing
            } else {
                Mode::Functions
            };
        }
        if hit(Key::S) && !ctx.input(|i| i.modifiers.any()) {
            self.mode = if self.mode == Mode::Symbols {
                Mode::Listing
            } else {
                Mode::Symbols
            };
            return;
        }
        if self.mode == Mode::Functions
            && (hit(Key::ArrowDown) || hit(Key::ArrowUp) || hit(Key::Enter))
        {
            return; // The browser navigates the filtered candidates independently.
        }
        if hit(Key::ArrowLeft) {
            self.history(false)
        }
        if hit(Key::ArrowRight) {
            self.history(true)
        }
        if hit(Key::G) {
            self.mode = if self.mode == Mode::Graph {
                Mode::Listing
            } else {
                Mode::Graph
            };
            self.scroll = true;
        }
        if hit(Key::D) && matches!(self.flow, Flow::Ready(_)) {
            self.data_flow = self.mode != Mode::Program || !self.data_flow;
            self.mode = Mode::Program;
            self.scroll = true;
        }
        if hit(Key::C) && !ctx.input(|i| i.modifiers.any()) {
            self.mode = Mode::Program;
            self.decompiler.active = true;
            self.data_flow = false;
            self.scroll = true;
        }
        if hit(Key::P) {
            let simplified = self.decompiler.active;
            self.decompiler.active = false;
            self.data_flow = false;
            self.mode = if self.mode == Mode::Program && !simplified {
                Mode::Listing
            } else {
                Mode::Program
            };
            self.scroll = true;
        }
        if hit(Key::B) {
            self.mode = if self.mode == Mode::Behavior {
                Mode::Listing
            } else {
                Mode::Behavior
            };
            self.scroll = true;
        }
        if hit(Key::ArrowDown) || hit(Key::ArrowUp) {
            let order = self
                .graph
                .lines
                .keys()
                .chain(self.graph.data.keys())
                .copied();
            let mut order = order.collect::<std::collections::BTreeSet<_>>().into_iter();
            let next = if hit(Key::ArrowDown) {
                order.find(|&v| v > self.selected)
            } else {
                order.rev().find(|&v| v < self.selected)
            };
            if let Some(va) = next {
                self.go(va)
            }
        }
        if hit(Key::Enter) || hit(Key::X) {
            let va = if hit(Key::X) {
                self.graph
                    .incoming(self.selected)
                    .min_by_key(|e| e.kind == Kind::Next)
                    .map(|e| e.from)
            } else {
                self.graph
                    .outgoing(self.selected)
                    .find(|e| !self.graph.unresolved(e))
                    .and_then(|e| e.to)
            };
            if let Some(va) = va {
                self.go(va)
            }
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::Z)) && self.log.can_undo() {
            self.save(Action::Undo)
        }
    }

    fn outline(&mut self, ui: &mut Ui) {
        ui.heading("Outline");
        ui.add_space(6.);
        let response = ui.add(
            TextEdit::singleline(&mut self.search)
                .id(Id::new("search"))
                .hint_text("Find name or VA    Ctrl+P")
                .desired_width(f32::INFINITY),
        );
        let list = self.index();
        if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            let direct = u64::from_str_radix(self.search.trim().trim_start_matches("0x"), 16)
                .ok()
                .filter(|&v| self.line(v).is_some());
            if let Some(va) = direct.or_else(|| list.first().map(|v| v.0)) {
                self.go(va)
            }
        }
        ScrollArea::vertical().id_salt("index").show(ui, |ui| {
            for (is_fn, title) in [(true, "FUNCTION CANDIDATES"), (false, "REFERENCED DATA")] {
                caption(ui, title);
                let mut count = 0;
                for (va, label) in &list {
                    if self.graph.functions.contains_key(va) != is_fn {
                        continue;
                    }
                    count += 1;
                    let active = self.selected == *va;
                    let label = label.replace("  (unit unknown)", "");
                    let text = mono(&label, if active { TEAL } else { PAPER });
                    if ui
                        .add_sized(
                            [ui.available_width(), 27.],
                            Button::selectable(active, text).truncate(),
                        )
                        .on_hover_text(format!("{va:#x}   {label}"))
                        .clicked()
                    {
                        self.go(*va)
                    }
                }
                if count == 0 {
                    ui.colored_label(MUTED, "No matches");
                }
            }
            ui.add_space(16.);
            ui.separator();
            caption(ui, "COVERAGE");
            ui.label(format!(
                "Blocks {}   /   Instructions {}",
                self.graph.blocks.len(),
                self.graph.lines.len()
            ));
            ui.colored_label(
                MUTED,
                format!(
                    "{} / {} effects modeled",
                    self.covered,
                    self.graph.lines.len()
                ),
            );
            ui.colored_label(MUTED, &self.graph.symbols);
            ui.colored_label(MUTED, format!("Start  {:#x}", self.graph.root));
            for (addr, reason) in &self.graph.gaps {
                ui.colored_label(GOLD, format!("{addr:#x}  {reason}"));
            }
        });
    }

    fn evidence(&mut self, ui: &mut Ui) {
        ScrollArea::vertical().id_salt("evidence").show(ui, |ui| {
            let va = self.selected;
            ui.heading("Evidence");
            let line = self.line(va).unwrap();
            ui.add_space(6.);
            ui.label(mono(format!("VA    {va:#x}"), TEAL));
            ui.label(mono(format!("FILE  {:#x}", line.file), MUTED));
            ui.label(mono(&line.text, PAPER));
            if let Some(labels) = self.graph.functions.get(&va) {
                for s in labels {
                    ui.label(format!("Symbol   {s}"));
                }
            }
            for (text, color) in self.symbol_provenance_lines(va) {
                ui.label(mono(text, color));
            }
            let mut jump = None;
            if !line.owners.is_empty() {
                caption(
                    ui,
                    if line.owners.len() > 1 {
                        "SHARED BY"
                    } else {
                        "OWNER"
                    },
                );
                for &owner in &line.owners {
                    if ui.link(self.name_at(owner)).clicked() {
                        jump = Some(owner)
                    }
                }
            }
            for incoming in [true, false] {
                caption(ui, if incoming { "INCOMING" } else { "OUTGOING" });
                let mut any = false;
                for e in self.graph.edges.references(va, incoming) {
                    any = true;
                    let other = if incoming { Some(e.from) } else { e.to };
                    let text = format!(
                        "{:<7} {}",
                        format!("{:?}", e.kind),
                        other.map_or("?".into(), |v| format!("{v:#x}"))
                    );
                    if self.graph.unresolved(e) {
                        ui.label(mono(format!("{text}  unresolved"), GOLD));
                    } else if ui.link(mono(text, TEAL)).clicked() {
                        jump = other
                    }
                }
                if !any {
                    ui.colored_label(MUTED, "None in this view");
                }
            }
            if let Some(va) = jump {
                self.go(va)
            }
            ui.add_space(8.);
            ui.separator();
            self.type_choices(ui);
            caption(ui, "DISPLAY NAME");
            ui.add(
                TextEdit::singleline(&mut self.editor)
                    .hint_text("Local label")
                    .desired_width(f32::INFINITY),
            );
            if ui
                .add_enabled(!self.editor.trim().is_empty(), Button::new("Rename"))
                .clicked()
            {
                self.save(Action::Rename(self.editor.clone()))
            }
            caption(ui, "FIELD ANNOTATION");
            ui.add(
                TextEdit::singleline(&mut self.field)
                    .hint_text("Record an observation")
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.field.trim().is_empty(), Button::new("Annotate"))
                    .clicked()
                {
                    self.save(Action::Annotate(self.field.clone()))
                }
                if ui
                    .add_enabled(self.log.can_undo(), Button::new("Undo last"))
                    .clicked()
                {
                    self.save(Action::Undo)
                }
            });
        });
    }

    fn listing(&mut self, ui: &mut Ui) {
        let mut jump = None;
        let lines: Vec<_> = self
            .graph
            .lines
            .values()
            .chain(self.graph.data.values())
            .collect();
        let mut scroll = ScrollArea::both()
            .id_salt("listing")
            .auto_shrink([false, false]);
        if self.scroll
            && let Some(i) = lines.iter().position(|l| l.va == self.selected)
        {
            let limit = (lines.len() as f32 * 32. - ui.available_height()).max(0.);
            scroll = scroll.vertical_scroll_offset(
                (i as f32 * 32. - ui.available_height() / 2.).clamp(0., limit),
            );
        }
        let width = ui.available_width().max(645.);
        scroll.show_rows(ui, 27., lines.len(), |ui, range| {
            for &line in &lines[range] {
                let va = line.va;
                let active = va == self.selected;
                let (rect, r) = ui.allocate_exact_size(vec2(width, 27.), Sense::click());
                let p = ui.painter();
                if active || r.hovered() {
                    p.rect_filled(rect, 3., if active { ACTIVE } else { PANEL });
                }
                let draw = |x, t: &str, color| {
                    p.text(
                        rect.left_center() + vec2(x, 0.),
                        Align2::LEFT_CENTER,
                        t,
                        FontId::monospace(14.),
                        color,
                    );
                };
                let unresolved = self.graph.outgoing(va).any(|e| self.graph.unresolved(e));
                let color = if line.owners.len() > 1 {
                    GOLD
                } else if self.graph.functions.contains_key(&va) || line.owners.is_empty() {
                    TEAL
                } else {
                    MUTED
                };
                p.line_segment(
                    [
                        rect.left_top() + vec2(2., 2.),
                        rect.left_bottom() + vec2(2., -2.),
                    ],
                    Stroke::new(if active { 4.0_f32 } else { 2.0_f32 }, color),
                );
                draw(
                    14.,
                    &format!("{va:010x}"),
                    if active { TEAL } else { MUTED },
                );
                draw(120., &line.text, PAPER);
                let label = if unresolved {
                    "? unresolved".into()
                } else if self.graph.functions.contains_key(&va) {
                    self.name_at(va)
                } else if let Some(v) = self
                    .graph
                    .outgoing(va)
                    .find(|e| e.kind == Kind::Data)
                    .and_then(|e| self.graph.data.get(&e.to?))
                {
                    v.text.clone()
                } else {
                    self.log.fields.get(&va).cloned().unwrap_or_default()
                };
                if !label.is_empty() {
                    draw(
                        (width - 240.).max(130. + line.text.len() as f32 * 8.5),
                        &label,
                        if unresolved { GOLD } else { TEAL },
                    );
                }
                if r.clicked() {
                    jump = Some(va)
                }
            }
        });
        if let Some(va) = jump {
            self.go(va)
        }
    }

    fn diagram(&mut self, ui: &mut Ui) {
        // Each route connects the terminating instruction to a block leader.
        let mut jump = None;
        let blocks = &self.graph.blocks;
        let mut scroll = ScrollArea::both()
            .id_salt("graph")
            .auto_shrink([false, false]);
        if self.scroll
            && let Some(i) = blocks
                .iter()
                .position(|b| (b.start..=b.last).contains(&self.selected))
        {
            let limit = (blocks.len() as f32 * 84. - ui.available_height()).max(0.);
            scroll = scroll.vertical_scroll_offset(
                (i as f32 * 84. - ui.available_height() / 2.).clamp(0., limit),
            );
        }
        scroll.show(ui, |ui| {
            let origin = ui.cursor().min;
            let w = ui.available_width().max(465.);
            ui.set_min_size(vec2(w, blocks.len() as f32 * 84.));
            let node = |i: usize| {
                Rect::from_min_size(origin + vec2(6., i as f32 * 84. + 4.), vec2(w - 127., 66.))
            };
            let clip = ui.clip_rect();
            let rows = visible_rows(
                clip.top() - origin.y,
                clip.bottom() - origin.y,
                blocks.len(),
            );
            for i in rows.clone() {
                let b = &blocks[i];
                let rect = node(i);
                let active = (b.start..=b.last).contains(&self.selected);
                let r = ui.interact(rect, ui.id().with(i), Sense::click());
                if r.clicked() {
                    jump = Some(b.start)
                }
                let p = ui.painter();
                let end = &self.graph.lines[&b.last];
                let incomplete = self
                    .graph
                    .outgoing(b.last)
                    .any(|e| self.graph.unresolved(e));
                let color = if incomplete {
                    GOLD
                } else if active {
                    TEAL
                } else {
                    MUTED
                };
                p.rect_filled(rect, 5., if active || r.hovered() { ACTIVE } else { PANEL });
                p.rect_stroke(rect, 5., Stroke::new(1.0_f32, color), StrokeKind::Inside);
                let label = b
                    .owners
                    .iter()
                    .map(|&v| self.name_at(v))
                    .collect::<Vec<_>>()
                    .join(" + ");
                let inside = p.with_clip_rect(p.clip_rect().intersect(rect.shrink(4.)));
                let desc = format!("{:#x}   {}", b.start, label);
                inside.text(
                    rect.left_top() + vec2(12., 9.),
                    Align2::LEFT_TOP,
                    &desc,
                    FontId::monospace(14.),
                    color,
                );
                inside.text(
                    rect.left_top() + vec2(12., 35.),
                    Align2::LEFT_TOP,
                    format!(
                        "{}   {}",
                        end.text,
                        if incomplete { "? unresolved" } else { "" }
                    ),
                    FontId::monospace(14.),
                    PAPER,
                );
                r.on_hover_text(desc);
            }
            // Clip nodes independently of routes. Incoming links from above
            // or below the viewport must still reach their visible destinations.
            let p = ui.painter();
            for e in &self.routes {
                let (i, j, dst) = (e.from, e.slot, e.to);
                if i.min(dst) >= rows.end || i.max(dst) < rows.start {
                    continue;
                }
                let rect = node(i);
                let a = rect.right_center() + vec2(0., -16. + j as f32 * 16.);
                let z = node(dst).right_center() + vec2(0., 21.);
                let x = a.x + 61. + ((i * 2 + j) % 5) as f32 * 10.;
                let c = if e.kind == Kind::Next { MUTED } else { TEAL };
                let stroke = Stroke::new(1.5_f32, c);
                p.line_segment([a, pos2(x, a.y)], stroke);
                p.line_segment([pos2(x, a.y), pos2(x, z.y)], stroke);
                p.arrow(pos2(x, z.y), z - pos2(x, z.y), stroke);
                p.text(
                    a + vec2(5., -2.),
                    Align2::LEFT_BOTTOM,
                    format!("{:?}", e.kind),
                    FontId::monospace(11.),
                    c,
                );
                if rows.contains(&i) && !rows.contains(&dst) {
                    let side = if dst < i { "above" } else { "below" };
                    let hit = ui.interact(
                        Rect::from_min_size(a - vec2(0., 14.), vec2(58., 16.)),
                        ui.id().with(("link", i, j)),
                        Sense::click(),
                    );
                    if hit
                        .on_hover_text(format!("Open {:#x} ({side})", blocks[dst].start))
                        .clicked()
                    {
                        jump = Some(blocks[dst].start);
                    }
                    p.circle_filled(a, 3., TEAL);
                }
            }
        });
        if let Some(va) = jump {
            self.go(va)
        }
    }
}

impl eframe::App for Workbench {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.draw(ctx);
    }
}

impl Workbench {
    fn draw(&mut self, ctx: &Context) {
        self.poll_browser(ctx);
        self.keys(ctx);
        TopBottomPanel::top("title")
            .frame(frame(INK))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Revium").strong().size(23.).color(TEAL));
                    ui.separator();
                    ui.label(&self.name);
                    ui.label(mono(
                        if self.view.bytes.starts_with(b"MZ") {
                            "PE32+  /  x86-64"
                        } else {
                            "ELF64  /  x86-64"
                        },
                        MUTED,
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(mono(format!("{} unresolved", self.unresolved), GOLD));
                        ui.separator();
                        ui.label(mono("OFFLINE", TEAL));
                    });
                });
            });
        TopBottomPanel::bottom("status").frame(frame(ACTIVE)).show(ctx,|ui|{
            ui.horizontal(|ui|{
                ui.label(mono(format!("{}   rev {}",&self.view.id[..12],self.log.revision),TEAL));
                if self.error.is_empty(){
                    ui.label(if self.mode==Mode::Symbols { "S  Listing     F  Functions     K  Calls     P  Pseudocode     Ctrl+Z  Undo" } else if self.mode==Mode::Types { "T  Listing     M  Memory     F  Functions     P  Pseudocode     Ctrl+Z  Undo" } else if self.mode==Mode::Memory { "M  Listing     T  Types     F  Functions     K  Calls     P  Pseudocode     Left / Right  History" } else if self.mode==Mode::Calls { "K  Listing     F  Functions     P  Pseudocode     Left / Right  History" } else if self.mode == Mode::Functions {
                        "Up / Down  Select candidate      Enter  Analyze      F  Listing      P  Pseudocode"
                    } else {
                        "Up / Down  Move    Left / Right  History    Enter  Follow    X  Incoming    F  Functions    S  Symbols    K  Calls    M  Memory    T  Types    G  Graph    B  Behavior    P  Pseudocode    C  C-like    D  Data flow"
                    });
                }else{ui.colored_label(GOLD,&self.error);}
            });
        });
        SidePanel::left("outline")
            .default_width(222.)
            .width_range(170.0..=320.)
            .frame(frame(PANEL))
            .show(ctx, |ui| self.outline(ui));
        SidePanel::right("details")
            .default_width(278.)
            .width_range(230.0..=380.)
            .frame(frame(PANEL))
            .show(ctx, |ui| self.evidence(ui));
        CentralPanel::default().frame(frame(INK)).show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.;
                for (mode, title) in [
                    (Mode::Listing, "Listing"),
                    (Mode::Graph, "Flow graph"),
                    (Mode::Behavior, "Behavior"),
                    (Mode::Program, "Pseudocode"),
                    (Mode::Functions, "Functions"),
                    (Mode::Symbols, "Symbols"),
                    (Mode::Calls, "Calls"),
                    (Mode::Memory, "Memory"),
                    (Mode::Types, "Types"),
                ] {
                    if ui.selectable_value(&mut self.mode, mode, title).clicked() {
                        self.scroll = true;
                    }
                }
                if ui
                    .add_enabled(!self.back.is_empty(), Button::new("Back"))
                    .clicked()
                {
                    self.history(false)
                }
                if ui
                    .add_enabled(!self.forward.is_empty(), Button::new("Forward"))
                    .clicked()
                {
                    self.history(true)
                }
                if ui
                    .button("Save VA")
                    .on_hover_text("Save the selected address in this project")
                    .clicked()
                {
                    self.save(Action::Select)
                }
            });
            ui.add_space(7.);
            ui.separator();
            self.function_tabs(ui);
            let height = (ui.available_height() - 120.).max(100.);
            ui.allocate_ui(vec2(ui.available_width(), height), |ui| {
                ui.set_max_height(height);
                match self.mode {
                    Mode::Listing => self.listing(ui),
                    Mode::Graph => self.diagram(ui),
                    Mode::Behavior => self.behavior(ui),
                    Mode::Program => self.program(ui),
                    Mode::Functions => self.functions(ui),
                    Mode::Symbols => self.symbols_panel(ui),
                    Mode::Calls => self.calls_panel(ui),
                    Mode::Memory => self.memory_panel(ui),
                    Mode::Types => self.types_panel(ui),
                }
            });
            self.scroll = false;
            ui.separator();
            let line = self.line(self.selected).unwrap();
            // A string preview can be longer than the actual read at that VA.
            let len = if self.mode == Mode::Behavior
                && line.owners.is_empty()
                && self.traces.values().any(|t| {
                    t.steps
                        .iter()
                        .any(|s| matches!(s.raw,Op::ReadLe32{span,..} if span.va==line.va))
                }) {
                4
            } else {
                line.bytes.len()
            };
            caption(
                ui,
                format!("FILE  {:#x}      /      {} SELECTED BYTES", line.file, len),
            );
            let file = line.file as usize;
            let begin = file
                .saturating_sub(6)
                .min(self.view.bytes.len().saturating_sub(32));
            let end = (begin + 32).min(self.view.bytes.len());
            let selected = file..file + len;
            for (row, bytes) in self.view.bytes[begin..end].chunks(16).enumerate() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.;
                    let addr = begin + row * 16;
                    ui.label(mono(format!("{addr:06x}  "), MUTED));
                    for (i, b) in bytes.iter().enumerate() {
                        let active = selected.contains(&(addr + i));
                        let t = mono(format!(" {b:02X}"), if active { TEAL } else { MUTED });
                        ui.label(if active {
                            t.background_color(ACTIVE)
                        } else {
                            t
                        });
                    }
                    if ui.available_width() > 145. {
                        let ascii: String = bytes
                            .iter()
                            .map(|&v| {
                                if v.is_ascii_graphic() {
                                    v as char
                                } else {
                                    '·'
                                }
                            })
                            .collect();
                        ui.label(mono(format!("  {ascii}"), PAPER));
                    }
                });
            }
        });
    }
}
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../revium-analysis/tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::*;
    use revium_analysis::Image;
    use revium_project::{Load, Manifest};

    #[test]
    fn wide_graph_keeps_incoming_routes_when_scrolled() {
        let bytes = support::preview::wide_specimen(1023);
        let graph = Image::parse(&bytes).unwrap().structure(None).unwrap();
        let edges = routes(&graph);
        assert_eq!(edges.len(), 3069);
        let shown = visible_rows(84000., 84168., graph.blocks.len());
        assert_eq!(shown, 1000..1002);
        assert_eq!(
            edges
                .iter()
                .filter(|e| shown.contains(&e.to) && !shown.contains(&e.from))
                .count(),
            2
        );
        assert_eq!(
            edges
                .iter()
                .filter(|e| shown.contains(&e.from) && !shown.contains(&e.to))
                .count(),
            2
        );
        assert_eq!(visible_rows(-2., 83., 5), 0..1);
        assert_eq!(visible_rows(401., 600., 5), 4..5);
    }

    fn frame_input(ctx: &Context, app: &mut Workbench, events: Vec<Event>) {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1250., 780.))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| app.draw(ctx));
    }
    fn key(ctx: &Context, app: &mut Workbench, key: Key) {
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
        frame_input(ctx, app, events);
    }
    fn click_text(ctx: &Context, app: &mut Workbench, prefix: &str) {
        let frame = ctx.run(RawInput::default(), |ctx| app.draw(ctx));
        let pos = frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t) if t.galley.text().starts_with(prefix) => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing link {prefix}"));
        frame_input(ctx, app, vec![Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            frame_input(
                ctx,
                app,
                vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                }],
            );
        }
    }

    #[test]
    fn data_flow_follows_a_leaf_producer_and_back() -> Result<()> {
        for pe in [false, true] {
            let bytes = support::preview::leaf(pe);
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("call.revium");
            let mut wire = vec![];
            super::super::render::render(None, &bytes, &mut wire)?;
            Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
            let db = Project::open(&path)?;
            let view = db.load(None)?;
            let mut app = Workbench::new(
                "Call".into(),
                db,
                view,
                Journal::default(),
                Image::parse(&bytes)?.explain(None)?,
            );
            let root = app.graph.root;
            app.go(root + 11);
            let ctx = Context::default();
            theme(&ctx);
            frame_input(&ctx, &mut app, vec![]);
            key(&ctx, &mut app, Key::D);
            assert!(app.data_flow);
            click_text(&ctx, &mut app, &format!("{:#x}", root + 17));
            assert_eq!(app.selected, root + 17);
            key(&ctx, &mut app, Key::ArrowLeft);
            assert_eq!(app.selected, root + 11);
            assert!(app.data_flow);
            key(&ctx, &mut app, Key::C);
            assert!(app.decompiler.active && !app.data_flow);
            click_text(&ctx, &mut app, &format!("{:#x}   xor", root + 17));
            assert_eq!(app.selected, root + 17);
            click_text(&ctx, &mut app, "return (value3");
            assert_eq!(app.selected, root + 11);
            key(&ctx, &mut app, Key::ArrowLeft);
            assert_eq!(app.selected, root + 17);
            key(&ctx, &mut app, Key::P);
            assert!(!app.decompiler.active);
            assert_eq!(app.mode, Mode::Program);
        }
        Ok(())
    }

    #[test]
    fn input_link_selects_the_loop_test_and_keeps_history() -> Result<()> {
        for pe in [false, true] {
            let bytes = support::preview::countdown(pe);
            let image = Image::parse(&bytes)?;
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("counter.revium");
            let mut wire = vec![];
            super::super::render::render(None, &bytes, &mut wire)?;
            Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
            let db = Project::open(&path)?;
            let view = db.load(None)?;
            let mut app = Workbench::new(
                "Countdown".into(),
                db,
                view,
                Journal::default(),
                image.explain(None)?,
            );
            let root = app.graph.root;
            let ctx = Context::default();
            theme(&ctx);
            frame_input(&ctx, &mut app, vec![]);
            key(&ctx, &mut app, Key::P);
            click_text(&ctx, &mut app, if pe { "#2 rdx" } else { "#2 rsi" });
            assert_eq!(app.selected, root + 2);
            app.history(false);
            assert_eq!(app.selected, root);
        }
        Ok(())
    }

    #[test]
    fn switching_function_guards_drafts_and_resets_region_history() -> Result<()> {
        let mut bytes = support::preview::elf_specimen();
        bytes[0x1100] = 0xc3;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("detached.revium");
        let image = Image::parse(&bytes)?;
        let mut wire = vec![];
        super::super::render::render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let mut app = Workbench::new(
            "Detached".into(),
            db,
            view,
            Journal::default(),
            image.explain(None)?,
        );
        app.browser.catalog = Some(image.functions(None)?);
        let ctx = Context::default();
        theme(&ctx);
        frame_input(&ctx, &mut app, vec![]);
        key(&ctx, &mut app, Key::F);
        assert_eq!(app.mode, Mode::Functions);
        key(&ctx, &mut app, Key::ArrowDown);
        assert_eq!(app.browser.cursor, Some(0x3ff110));
        assert_eq!(app.selected, 0x3ff100);
        app.editor = "pending".into();
        app.back.push(app.selected);
        let next = Some(revium_core::Va(0x3ff110));
        assert!(app.apply_region(image.explain(next)?).is_err());
        assert_eq!(app.editor, "pending");
        assert_eq!(app.graph.root, 0x3ff100);
        app.editor.clear();
        app.apply_region(image.explain(next)?)?;
        assert_eq!(app.selected, 0x3ff110);
        assert_eq!(app.graph.root, app.selected);
        assert!(app.back.is_empty() && app.forward.is_empty());
        frame_input(&ctx, &mut app, vec![]);
        Ok(())
    }
    #[test]
    fn pseudocode_and_joined_view_share_a_selection() -> Result<()> {
        let bytes = support::preview::diamond(false);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("diamond.revium");
        let image = Image::parse(&bytes)?;
        let mut wire = vec![];
        super::super::render::render(None, &bytes, &mut wire)?;
        let manifest = Manifest::decode(&wire, &bytes)?;
        Project::import(&path, &bytes, &manifest)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let mut app = Workbench::new(
            "Math".into(),
            db,
            view,
            Journal::default(),
            image.explain(None)?,
        );
        let ctx = Context::default();
        theme(&ctx);
        frame_input(&ctx, &mut app, vec![]);
        key(&ctx, &mut app, Key::P);
        assert_eq!(app.mode, Mode::Program);
        app.go(0x200c);
        frame_input(&ctx, &mut app, vec![]);
        key(&ctx, &mut app, Key::D);
        assert!(app.data_flow);
        assert_eq!(app.selected, 0x200c);
        key(&ctx, &mut app, Key::D);
        assert!(!app.data_flow);
        app.joined_ssa = true;
        frame_input(&ctx, &mut app, vec![]);
        assert_eq!(app.selected, 0x200c);
        key(&ctx, &mut app, Key::G);
        assert_eq!(app.mode, Mode::Graph);
        assert_eq!(app.selected, 0x200c);
        Ok(())
    }

    #[test]
    fn keyboard_trace_history_graph_and_saved_selection() -> Result<()> {
        for bytes in [
            support::preview::pe_specimen(),
            support::preview::elf_specimen(),
        ] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("preview.revium");
            let image = Image::parse(&bytes)?;
            let graph = image.structure(None)?;
            let base = graph.root;
            let loads = image
                .segments()
                .iter()
                .map(|s| Load {
                    offset: s.mapping.file_start().0,
                    va: s.mapping.va_start().0,
                    stored: s.mapping.file_size(),
                    mapped: s.mapping.memory_size(),
                    executable: s.executable,
                })
                .collect();
            let manifest = Manifest::new(&bytes, Some(base), loads);
            Project::import(&path, &bytes, &manifest)?;
            let db = Project::open(&path)?;
            let view = db.load(None)?;
            let mut app = Workbench::new(
                "Preview".into(),
                db,
                view,
                Journal::default(),
                image.explain(None)?,
            );
            let ctx = Context::default();
            theme(&ctx);
            frame_input(&ctx, &mut app, vec![]);
            app.search = "preview".into();
            let index = app.index();
            assert_eq!(index.len(), 1);
            app.go(index[0].0);
            key(&ctx, &mut app, Key::X);
            assert_eq!(app.selected, base + 16);
            key(&ctx, &mut app, Key::X);
            assert_eq!(app.selected, base);
            key(&ctx, &mut app, Key::ArrowLeft);
            assert_eq!(app.selected, base + 16);
            key(&ctx, &mut app, Key::ArrowRight);
            key(&ctx, &mut app, Key::Enter);
            assert_eq!(app.selected, base + 16);
            key(&ctx, &mut app, Key::G);
            assert_eq!(app.mode, Mode::Graph);
            key(&ctx, &mut app, Key::B);
            assert_eq!(app.mode, Mode::Behavior);
            key(&ctx, &mut app, Key::ArrowDown);
            assert_eq!(app.selected, base + 23);
            key(&ctx, &mut app, Key::Enter);
            assert_eq!(app.selected, base + 4104);
            assert_eq!(app.mode, Mode::Behavior);
            app.save(Action::Propose {
                source: "test".into(),
                ty: WordType::U32,
            });
            app.save(Action::Choose(WordType::I32));
            assert!(app.log.types[&app.selected].conflict());
            key(&ctx, &mut app, Key::P);
            assert_eq!(app.mode, Mode::Program);
            key(&ctx, &mut app, Key::P);
            assert_eq!(app.mode, Mode::Listing);
            app.go(base + 16);
            app.save(Action::Rename("draw_preview".into()));
            app.go(base + 4104);
            app.save(Action::Annotate("unknown units".into()));
            app.save(Action::Undo);
            assert!(app.error.is_empty());
            assert_eq!(app.graph, image.structure(None)?);
            drop(app);
            let db = Project::open(&path)?;
            let view = db.load(None)?;
            let log = db.journal(&view)?;
            let restored = Workbench::new("Preview".into(), db, view, log, image.explain(None)?);
            assert_eq!(restored.selected, base + 4104);
            assert_eq!(restored.name_at(base + 16), "draw_preview");
            assert!(restored.field.is_empty());
        }
        Ok(())
    }
}
