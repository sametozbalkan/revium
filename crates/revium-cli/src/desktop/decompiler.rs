//! Linked local projections. The session cache holds only the current text.
use super::*;
use highlight::{IdentHit, IdentRole};
use revium_analysis::semantics::SourceRow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Occurrence {
    row: usize,
    start: usize,
    end: usize,
    char_start: usize,
    char_end: usize,
    role: IdentRole,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RowIdent {
    name: String,
    occ: Occurrence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowRole {
    Def,
    Use,
    DefAndUse,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct VarSummary {
    occurrences: Vec<Occurrence>,
    defs: usize,
    uses: usize,
}

impl VarSummary {
    fn total(&self) -> usize {
        self.occurrences.len()
    }

    fn row_role(&self, row: usize) -> Option<RowRole> {
        let mut has_def = false;
        let mut has_use = false;
        for occ in &self.occurrences {
            if occ.row == row {
                match occ.role {
                    IdentRole::Def => has_def = true,
                    IdentRole::Use => has_use = true,
                }
            }
        }
        match (has_def, has_use) {
            (true, true) => Some(RowRole::DefAndUse),
            (true, false) => Some(RowRole::Def),
            (false, true) => Some(RowRole::Use),
            (false, false) => None,
        }
    }

    fn lines_for(&self, role: IdentRole, limit: usize) -> String {
        let mut lines = Vec::new();
        for occ in &self.occurrences {
            if occ.role != role {
                continue;
            }
            let line = occ.row + 1;
            if lines.last().copied() != Some(line) {
                lines.push(line);
            }
        }
        format_line_list(&lines, limit)
    }

    fn next_def_index(&self, after: usize) -> Option<usize> {
        let total = self.occurrences.len();
        if total == 0 {
            return None;
        }
        (1..=total)
            .map(|offset| (after + offset) % total)
            .find(|&idx| self.occurrences[idx].role == IdentRole::Def)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct VarIndex {
    by_name: BTreeMap<String, VarSummary>,
    row_hits: Vec<Vec<RowIdent>>,
}

impl VarIndex {
    fn build(rows: &[SourceRow]) -> Self {
        let mut by_name: BTreeMap<String, VarSummary> = BTreeMap::new();
        let mut row_hits = Vec::with_capacity(rows.len());
        for (row_idx, row) in rows.iter().enumerate() {
            let hits = highlight::ident_hits(&row.text);
            let mut entries = Vec::with_capacity(hits.len());
            for IdentHit {
                name,
                start,
                end,
                char_start,
                char_end,
                role,
            } in hits
            {
                let occ = Occurrence {
                    row: row_idx,
                    start,
                    end,
                    char_start,
                    char_end,
                    role,
                };
                let summary = by_name.entry(name.to_owned()).or_default();
                summary.occurrences.push(occ);
                match role {
                    IdentRole::Def => summary.defs += 1,
                    IdentRole::Use => summary.uses += 1,
                }
                entries.push(RowIdent {
                    name: name.to_owned(),
                    occ,
                });
            }
            row_hits.push(entries);
        }
        Self { by_name, row_hits }
    }

    fn get(&self, name: &str) -> Option<&VarSummary> {
        self.by_name.get(name)
    }

    fn hits_for_row(&self, row: usize) -> &[RowIdent] {
        self.row_hits.get(row).map_or(&[], Vec::as_slice)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SelectedVar {
    name: String,
    occurrence: usize,
}

#[derive(Default)]
pub(super) struct Panel {
    pub active: bool,
    hidden: bool,
    rows: Option<Vec<SourceRow>>,
    index: VarIndex,
    selected_var: Option<SelectedVar>,
    scroll_to_row: Option<usize>,
}

impl Panel {
    pub(super) fn clear(&mut self) {
        self.rows = None;
        self.index = VarIndex::default();
        self.selected_var = None;
        self.scroll_to_row = None;
    }

    fn load_rows(&mut self, rows: Vec<SourceRow>) {
        self.index = VarIndex::build(&rows);
        self.rows = Some(rows);
        if let Some(sel) = &self.selected_var
            && self.index.get(&sel.name).is_none()
        {
            self.selected_var = None;
        }
    }

    fn select_ident(&mut self, name: &str, row: usize, start: usize) {
        let Some(summary) = self.index.get(name) else {
            return;
        };
        let occ_idx = summary
            .occurrences
            .iter()
            .position(|o| o.row == row && o.start == start)
            .or_else(|| summary.occurrences.iter().position(|o| o.row == row))
            .unwrap_or(0);
        if let Some(current) = &self.selected_var
            && current.name == name
            && current.occurrence == occ_idx
        {
            self.selected_var = None;
            return;
        }
        self.selected_var = Some(SelectedVar {
            name: name.to_owned(),
            occurrence: occ_idx,
        });
    }

    fn step_occurrence(&mut self, delta: isize) -> Option<u64> {
        let sel = self.selected_var.as_mut()?;
        let summary = self.index.get(&sel.name)?;
        let total = summary.total();
        if total == 0 {
            self.selected_var = None;
            return None;
        }
        let next = (sel.occurrence as isize + delta).rem_euclid(total as isize) as usize;
        sel.occurrence = next;
        let row_idx = summary.occurrences[next].row;
        self.scroll_to_row = Some(row_idx);
        self.rows
            .as_deref()
            .and_then(|rows| rows.get(row_idx))
            .and_then(|row| row.origins.first())
            .map(|site| site.va)
    }

    fn jump_to_definition(&mut self) -> Option<u64> {
        let sel = self.selected_var.as_mut()?;
        let summary = self.index.get(&sel.name)?;
        let def_idx = summary.next_def_index(sel.occurrence)?;
        sel.occurrence = def_idx;
        let row_idx = summary.occurrences[def_idx].row;
        self.scroll_to_row = Some(row_idx);
        self.rows
            .as_deref()
            .and_then(|rows| rows.get(row_idx))
            .and_then(|row| row.origins.first())
            .map(|site| site.va)
    }
}

fn format_count(count: usize, singular: &str, plural: &str) -> String {
    format!("{count} {}", if count == 1 { singular } else { plural })
}

fn format_line_list(lines: &[usize], limit: usize) -> String {
    if lines.is_empty() {
        return "none".into();
    }
    let shown = lines
        .iter()
        .take(limit)
        .map(|l| format!("L{l}"))
        .collect::<Vec<_>>()
        .join(", ");
    if lines.len() > limit {
        format!("{shown}, …")
    } else {
        shown
    }
}

fn role_label(role: IdentRole) -> &'static str {
    match role {
        IdentRole::Def => "def",
        IdentRole::Use => "use",
    }
}

fn hit_ident_at_pos<'a>(
    galley: &Galley,
    local_pos: Pos2,
    hits: &'a [RowIdent],
) -> Option<&'a RowIdent> {
    if hits.is_empty() {
        return None;
    }
    let cursor_idx = galley.cursor_from_pos(local_pos.to_vec2()).index;
    for hit in hits {
        let occ = hit.occ;
        if cursor_idx < occ.char_start || cursor_idx > occ.char_end {
            continue;
        }
        let start_rect = galley.pos_from_cursor(text::CCursor::new(occ.char_start));
        let end_rect = galley.pos_from_cursor(text::CCursor::new(occ.char_end));
        if (start_rect.top() - end_rect.top()).abs() < 1.0 {
            let bounds = Rect::from_min_max(start_rect.min, end_rect.max).expand2(vec2(1.0, 1.0));
            if bounds.contains(local_pos) {
                return Some(hit);
            }
        } else if cursor_idx < occ.char_end {
            return Some(hit);
        }
    }
    None
}

enum BarAction {
    None,
    Step(isize),
    JumpDef,
    Clear,
}

fn selection_bar(ui: &mut Ui, sel: &SelectedVar, summary: &VarSummary) -> BarAction {
    let mut action = BarAction::None;
    let occ_idx = sel.occurrence.min(summary.total().saturating_sub(1));
    let current = summary.occurrences.get(occ_idx);
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, ACTIVE))
        .inner_margin(Margin::symmetric(10, 6))
        .corner_radius(4.)
        .show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 2.).max(120.));
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("VAR").size(11.).strong().color(MUTED));
                ui.label(RichText::new(&sel.name).monospace().strong().color(PAPER));
                ui.label(mono("·", MUTED));
                let def_text = format_count(summary.defs, "def", "defs");
                if summary.defs > 0 {
                    if ui
                        .add(Button::new(mono(def_text, GOLD)))
                        .on_hover_text(format!(
                            "Jump to definition ({})",
                            summary.lines_for(IdentRole::Def, 8)
                        ))
                        .clicked()
                    {
                        action = BarAction::JumpDef;
                    }
                } else {
                    ui.label(mono(def_text, MUTED));
                }
                ui.label(mono("·", MUTED));
                ui.label(mono(
                    format_count(summary.uses, "use", "uses"),
                    if summary.uses > 0 { TEAL } else { MUTED },
                ))
                .on_hover_text(format!("Uses: {}", summary.lines_for(IdentRole::Use, 12)));
                if let Some(occ) = current {
                    ui.label(mono("·", MUTED));
                    ui.label(mono(
                        format!(
                            "{} / {} ({} L{})",
                            occ_idx + 1,
                            summary.total(),
                            role_label(occ.role),
                            occ.row + 1
                        ),
                        MUTED,
                    ));
                }
                if summary.total() > 1 {
                    if ui
                        .button("Prev")
                        .on_hover_text("Previous definition or use")
                        .clicked()
                    {
                        action = BarAction::Step(-1);
                    }
                    if ui
                        .button("Next")
                        .on_hover_text("Next definition or use")
                        .clicked()
                    {
                        action = BarAction::Step(1);
                    }
                }
                if ui
                    .button("Clear")
                    .on_hover_text("Clear variable highlight (Esc)")
                    .clicked()
                {
                    action = BarAction::Clear;
                }
            });
        });
    action
}

struct CodeInteraction {
    jump: Option<u64>,
    clicked_ident: Option<(String, usize, usize)>,
    bar_action: BarAction,
}

fn code_rows(
    ui: &mut Ui,
    rows: &[SourceRow],
    index: &VarIndex,
    selected_va: u64,
    selected_var: Option<&SelectedVar>,
    scroll_va: bool,
    scroll_to_row: Option<usize>,
) -> CodeInteraction {
    let mut out = CodeInteraction {
        jump: None,
        clicked_ident: None,
        bar_action: BarAction::None,
    };
    let active_summary = selected_var.and_then(|sel| index.get(&sel.name).map(|s| (sel, s)));
    let focused_row = active_summary.and_then(|(sel, summary)| {
        summary
            .occurrences
            .get(sel.occurrence.min(summary.total().saturating_sub(1)))
            .map(|o| o.row)
    });

    ui.add_space(4.);
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new("  C-LIKE   /   INFERRED")
                .size(11.)
                .strong()
                .color(MUTED),
        );
        if active_summary.is_none() {
            ui.label(
                RichText::new("Click a variable to highlight defs and uses.")
                    .size(11.)
                    .color(MUTED),
            );
        }
    });
    ui.add_space(3.);

    if let Some((sel, summary)) = active_summary {
        out.bar_action = selection_bar(ui, sel, summary);
        ui.add_space(4.);
    }

    let width = ui.available_width();
    let mut aligned = false;
    let selected_name = active_summary.map(|(sel, _)| sel.name.as_str());
    ScrollArea::both()
        .id_salt("c-like-rows")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 3.;
            for (i, row) in rows.iter().enumerate() {
                let active = row.origins.iter().any(|s| s.va == selected_va);
                let var_role = active_summary.and_then(|(_, summary)| summary.row_role(i));
                let is_focused = focused_row == Some(i);
                let border = if is_focused {
                    match var_role {
                        Some(RowRole::Def | RowRole::DefAndUse) => Stroke::new(1.0_f32, GOLD),
                        Some(RowRole::Use) => Stroke::new(1.0_f32, TEAL),
                        None => Stroke::NONE,
                    }
                } else {
                    Stroke::NONE
                };
                let frame = Frame::new()
                    .fill(if active { ACTIVE } else { INK })
                    .stroke(border)
                    .inner_margin(5.)
                    .corner_radius(3.)
                    .show(ui, |ui| {
                        ui.set_min_width((width - 14.).max(120.));
                        ui.horizontal(|ui| {
                            ui.label(mono(
                                format!("{:>3}", i + 1),
                                if active {
                                    TEAL
                                } else if matches!(
                                    var_role,
                                    Some(RowRole::Def | RowRole::DefAndUse)
                                ) {
                                    GOLD
                                } else if matches!(var_role, Some(RowRole::Use)) {
                                    TEAL
                                } else {
                                    MUTED
                                },
                            ));
                            let gutter = ui.cursor().min.x;
                            let sites = row.origins.len();
                            if sites > 1 {
                                ui.menu_button(mono(format!("×{sites}"), TEAL), |ui| {
                                    ScrollArea::vertical().max_height(210.).show(ui, |ui| {
                                        for s in &row.origins {
                                            if ui
                                                .button(mono(format!("{:#x}", s.va), PAPER))
                                                .clicked()
                                            {
                                                out.jump = Some(s.va);
                                                ui.close();
                                            }
                                        }
                                    });
                                });
                            }
                            ui.add_space(
                                (gutter + 44. - ui.cursor().min.x).max(0.) + row.depth as f32 * 16.,
                            );
                            let mut job = highlight::code_with_selection(&row.text, selected_name);
                            job.wrap.max_width =
                                (width - (ui.cursor().min.x - gutter) - 54.).max(140.);
                            let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
                            let (rect, response) =
                                ui.allocate_exact_size(galley.size(), Sense::click());
                            ui.painter().galley(rect.min, galley.clone(), PAPER);
                            let hits = index.hits_for_row(i);
                            if response.clicked() {
                                if let Some(pos) = response.interact_pointer_pos()
                                    && let Some(hit) =
                                        hit_ident_at_pos(&galley, (pos - rect.min).to_pos2(), hits)
                                {
                                    out.clicked_ident = Some((hit.name.clone(), i, hit.occ.start));
                                }
                                if let Some(origin) = row.origins.first() {
                                    out.jump = Some(origin.va);
                                }
                            }
                            if let Some(pos) = response.hover_pos() {
                                let hovered =
                                    hit_ident_at_pos(&galley, (pos - rect.min).to_pos2(), hits);
                                response
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .on_hover_ui(|ui| {
                                        if let Some(hit) = hovered
                                            && let Some(summary) = index.get(&hit.name)
                                        {
                                            let role_color = match hit.occ.role {
                                                IdentRole::Def => GOLD,
                                                IdentRole::Use => TEAL,
                                            };
                                            ui.label(mono(
                                                format!(
                                                    "{}   /   {}   ·   {}, {}",
                                                    hit.name,
                                                    role_label(hit.occ.role),
                                                    format_count(summary.defs, "def", "defs"),
                                                    format_count(summary.uses, "use", "uses"),
                                                ),
                                                role_color,
                                            ));
                                            ui.label(mono(
                                                format!(
                                                    "Defs: {}   /   Uses: {}",
                                                    summary.lines_for(IdentRole::Def, 8),
                                                    summary.lines_for(IdentRole::Use, 12),
                                                ),
                                                MUTED,
                                            ));
                                        }
                                        if let Some(origin) = row.origins.first() {
                                            ui.label(format!(
                                                "Go to {:#x}   /   {}",
                                                origin.va,
                                                format_count(sites, "source site", "source sites")
                                            ));
                                        }
                                    });
                            }
                        });
                    });

                if let Some(role) = var_role {
                    let accent = match role {
                        RowRole::Def | RowRole::DefAndUse => GOLD,
                        RowRole::Use => TEAL,
                    };
                    let r = frame.response.rect;
                    ui.painter().line_segment(
                        [
                            r.left_top() + vec2(1.5, 2.0),
                            r.left_bottom() + vec2(1.5, -2.0),
                        ],
                        Stroke::new(3.0_f32, accent),
                    );
                }

                let want_scroll = if let Some(target_row) = scroll_to_row {
                    target_row == i
                } else {
                    active && scroll_va && !aligned && !(i == 0 && rows.len() > 2)
                };
                if want_scroll {
                    frame.response.scroll_to_me(Some(Align::Center));
                    aligned = true;
                }
            }
        });
    out
}

impl Workbench {
    pub(super) fn c_panel(&mut self, ui: &mut Ui) {
        let Flow::Ready(p) = &self.flow else {
            return;
        };
        if self.decompiler.rows.is_none() {
            match p.c_like(self.view.bytes.starts_with(b"MZ")) {
                Ok(rows) => self.decompiler.load_rows(rows),
                Err(e) => {
                    ui.colored_label(GOLD, e.to_string());
                    return;
                }
            }
        }
        if self.decompiler.selected_var.is_some()
            && !ui.ctx().wants_keyboard_input()
            && ui.input(|i| i.key_pressed(Key::Escape))
        {
            self.decompiler.selected_var = None;
        }
        let mut jump = None;
        let mut assembly = !self.decompiler.hidden;
        ui.horizontal_wrapped(|ui| {
            if ui.toggle_value(&mut assembly, "Assembly").changed() {
                self.decompiler.hidden = !assembly;
                self.scroll = true;
            }
            ui.label(mono(
                if self.view.bytes.starts_with(b"MZ") {
                    "Windows x64"
                } else {
                    "System V"
                },
                TEAL,
            ));
            ui.colored_label(
                MUTED,
                if p.has_loop() {
                    "Termination unknown. Merges update together."
                } else {
                    "Select an expression or instruction to follow its source."
                },
            );
        });
        ui.separator();
        let available = ui.available_width();
        let selected = self.selected;
        let rows = self.decompiler.rows.as_deref().unwrap();
        let linked = rows
            .iter()
            .filter(|r| r.origins.iter().any(|s| s.va == selected))
            .flat_map(|r| r.origins.iter().map(|s| s.va))
            .collect::<std::collections::BTreeSet<_>>();
        if assembly && available >= 440. {
            SidePanel::left("assembly-split")
                .resizable(true)
                .default_width((available * 0.38).min(370.))
                .width_range(155.0..=available * 0.55)
                .frame(Frame::new().inner_margin(Margin::same(4)))
                .show_inside(ui, |ui| {
                    caption(ui, "ASSEMBLY");
                    ScrollArea::both()
                        .id_salt("c-assembly")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for (&va, line) in &self.graph.lines {
                                let active = va == selected;
                                let color = if linked.contains(&va) { TEAL } else { PAPER };
                                let label = format!("{va:#x}   {}", line.text);
                                let hit = ui.add(
                                    Button::selectable(active, mono(label, color))
                                        .wrap_mode(TextWrapMode::Extend),
                                );
                                if active && self.scroll {
                                    hit.scroll_to_me(Some(Align::Center));
                                }
                                if hit.clicked() {
                                    jump = Some(va);
                                }
                            }
                        });
                });
        }
        let scroll_to_row = self.decompiler.scroll_to_row.take();
        let interaction = code_rows(
            ui,
            rows,
            &self.decompiler.index,
            selected,
            self.decompiler.selected_var.as_ref(),
            self.scroll,
            scroll_to_row,
        );
        if interaction.jump.is_some() {
            jump = interaction.jump;
        }
        if let Some((name, row, start)) = interaction.clicked_ident {
            self.decompiler.select_ident(&name, row, start);
        }
        match interaction.bar_action {
            BarAction::None => {}
            BarAction::Step(delta) => {
                if let Some(va) = self.decompiler.step_occurrence(delta) {
                    jump = Some(va);
                }
            }
            BarAction::JumpDef => {
                if let Some(va) = self.decompiler.jump_to_definition() {
                    jump = Some(va);
                }
            }
            BarAction::Clear => {
                self.decompiler.selected_var = None;
            }
        }
        if let Some(va) = jump {
            self.go(va);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use revium_analysis::Image;
    use revium_analysis::semantics::Span;
    use revium_project::Manifest;

    fn span(va: u64) -> Span {
        Span {
            va,
            file: 0,
            len: 2,
        }
    }

    fn synthetic_row(depth: usize, va: u64, text: &str) -> SourceRow {
        SourceRow {
            depth,
            origins: vec![span(va)],
            text: text.into(),
        }
    }

    fn open_workbench(bytes: &[u8]) -> Result<(tempfile::TempDir, Workbench)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("decompiler.revium");
        let mut wire = vec![];
        super::super::super::render::render(None, bytes, &mut wire)?;
        Project::import(&path, bytes, &Manifest::decode(&wire, bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let app = Workbench::new(
            "Decompiler".into(),
            db,
            view,
            Journal::default(),
            Image::parse(bytes)?.explain(None)?,
        );
        Ok((dir, app))
    }

    fn run_frame(ctx: &Context, app: &mut Workbench, size: Vec2, events: Vec<Event>) -> FullOutput {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| app.draw(ctx))
    }

    fn click_pos(ctx: &Context, app: &mut Workbench, size: Vec2, pos: Pos2) -> FullOutput {
        let _ = run_frame(ctx, app, size, vec![Event::PointerMoved(pos)]);
        let _ = run_frame(
            ctx,
            app,
            size,
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
        );
        let _ = run_frame(
            ctx,
            app,
            size,
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );
        run_frame(ctx, app, size, vec![])
    }

    fn press_key(ctx: &Context, app: &mut Workbench, size: Vec2, key: Key) -> FullOutput {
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
        let _ = run_frame(ctx, app, size, events);
        run_frame(ctx, app, size, vec![])
    }

    fn token_center(frame: &FullOutput, row_contains: &str, token: &str) -> Pos2 {
        frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t) if t.galley.text().contains(row_contains) => {
                    let text = t.galley.text();
                    let byte_start = text.find(token)?;
                    let char_start = text[..byte_start].chars().count();
                    let char_end = char_start + token.chars().count();
                    let a = t.galley.pos_from_cursor(text::CCursor::new(char_start));
                    let b = t.galley.pos_from_cursor(text::CCursor::new(char_end));
                    let rect = Rect::from_min_max(a.min, b.max).translate(t.pos.to_vec2());
                    Some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing token {token:?} in row {row_contains:?}"))
    }

    fn exact_text_center(frame: &FullOutput, exact: &str) -> Option<Pos2> {
        frame.shapes.iter().find_map(|shape| match &shape.shape {
            Shape::Text(t) if t.galley.text() == exact => Some(t.visual_bounding_rect().center()),
            _ => None,
        })
    }

    fn prefix_text_center(frame: &FullOutput, prefix: &str) -> Option<Pos2> {
        frame.shapes.iter().find_map(|shape| match &shape.shape {
            Shape::Text(t) if t.galley.text().starts_with(prefix) => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
    }

    #[test]
    fn var_index_counts_definitions_uses_and_ignores_casts_and_comments() {
        let rows = vec![
            synthetic_row(
                0,
                0x1000,
                "uint32_t sub_1000(uint32_t parcel_count, uint32_t limit) {",
            ),
            synthetic_row(1, 0x1004, "uint32_t total = 0u; // total starts zero"),
            synthetic_row(1, 0x1008, "if (((int32_t)parcel_count < (int32_t)limit)) {"),
            synthetic_row(2, 0x100c, "total = (total + parcel_count);"),
            synthetic_row(1, 0x1010, "}"),
            synthetic_row(1, 0x1014, "return total;"),
            synthetic_row(0, 0x1018, "}"),
        ];

        let mut panel = Panel::default();
        panel.load_rows(rows);

        assert!(panel.index.get("int32_t").is_none());
        assert!(panel.index.get("sub_1000").is_none());
        assert!(panel.index.get("uint32_t").is_none());

        let parcel = panel.index.get("parcel_count").unwrap();
        assert_eq!(parcel.defs, 1);
        assert_eq!(parcel.uses, 2);
        assert_eq!(parcel.row_role(0), Some(RowRole::Def));
        assert_eq!(parcel.row_role(2), Some(RowRole::Use));
        assert_eq!(parcel.row_role(3), Some(RowRole::Use));
        let parcel_use_start = parcel.occurrences[1].start;

        let total = panel.index.get("total").unwrap();
        assert_eq!(total.defs, 2);
        assert_eq!(total.uses, 2);
        assert_eq!(total.row_role(1), Some(RowRole::Def));
        assert_eq!(total.row_role(3), Some(RowRole::DefAndUse));
        assert_eq!(total.row_role(5), Some(RowRole::Use));
        assert_eq!(total.lines_for(IdentRole::Def, 8), "L2, L4");
        assert_eq!(total.lines_for(IdentRole::Use, 8), "L4, L6");

        // Selecting, stepping, cycling defs, toggling off same occurrence, and clearing.
        let first_start = total.occurrences[0].start;
        panel.select_ident("total", 1, first_start);
        assert_eq!(
            panel.selected_var,
            Some(SelectedVar {
                name: "total".into(),
                occurrence: 0,
            })
        );
        assert_eq!(panel.step_occurrence(1), Some(0x100c));
        assert_eq!(panel.scroll_to_row, Some(3));
        assert_eq!(panel.jump_to_definition(), Some(0x1004));
        assert_eq!(panel.jump_to_definition(), Some(0x100c));
        assert_eq!(panel.step_occurrence(-1), Some(0x1004));
        // Clicking the same currently focused occurrence toggles selection off.
        panel.select_ident("total", 1, first_start);
        assert!(panel.selected_var.is_none());

        panel.select_ident("parcel_count", 2, parcel_use_start);
        assert!(panel.selected_var.is_some());
        panel.clear();
        assert!(panel.rows.is_none());
        assert!(panel.selected_var.is_none());
        assert!(panel.index.by_name.is_empty());
    }

    #[test]
    fn clicking_identifier_highlights_defs_and_uses_and_preserves_assembly_navigation() -> Result<()>
    {
        let size = vec2(1400., 820.);
        for pe in [false, true] {
            let (_dir, mut app) = open_workbench(&support::preview::range(pe))?;
            app.mode = Mode::Program;
            app.decompiler.active = true;
            let root = app.graph.root;

            let ctx = Context::default();
            theme(&ctx);
            let frame = run_frame(&ctx, &mut app, size, vec![]);

            // Signed range fixture renders `(int32_t)` casts in C-like output.
            let cast_row_idx = app
                .decompiler
                .rows
                .as_ref()
                .unwrap()
                .iter()
                .position(|r| r.text.contains("(int32_t)"))
                .expect("expected (int32_t) cast row in range fixture");
            let cast_row = &app.decompiler.rows.as_ref().unwrap()[cast_row_idx];
            let cast_va = cast_row.origins[0].va;
            let expected_summary = app.decompiler.index.get("arg1").unwrap().clone();
            assert_eq!(expected_summary.defs, 1);
            assert!(expected_summary.uses >= 1);

            // Clicking `int32_t` navigates assembly but never selects a type as a variable.
            let cast_type_pos = token_center(&frame, "(int32_t)", "int32_t");
            let _ = click_pos(&ctx, &mut app, size, cast_type_pos);
            assert!(app.decompiler.selected_var.is_none());
            assert_eq!(app.selected, cast_va);

            // Clicking `arg1` selects it, highlights defs & uses, shows obvious counts, and jumps VA.
            app.go(root);
            let frame = run_frame(&ctx, &mut app, size, vec![]);
            let arg1_pos = token_center(&frame, "(int32_t)", "arg1");
            let frame = click_pos(&ctx, &mut app, size, arg1_pos);
            assert_eq!(
                app.decompiler
                    .selected_var
                    .as_ref()
                    .map(|s| s.name.as_str()),
                Some("arg1")
            );
            assert_eq!(app.selected, cast_va);
            assert!(exact_text_center(&frame, "arg1").is_some());
            assert!(exact_text_center(&frame, "1 def").is_some());
            let use_badge = format_count(expected_summary.uses, "use", "uses");
            assert!(
                exact_text_center(&frame, &use_badge).is_some(),
                "expected visible use count badge {use_badge:?}"
            );

            // Rendered galleys include distinct background highlights for both Def and Use.
            let mut saw_def_highlight = false;
            let mut saw_use_highlight = false;
            for shape in &frame.shapes {
                if let Shape::Text(t) = &shape.shape {
                    for section in &t.galley.job.sections {
                        if &t.galley.job.text[section.byte_range.clone()] == "arg1"
                            && section.format.background != Color32::TRANSPARENT
                        {
                            if section.format.underline != Stroke::NONE {
                                saw_def_highlight = true;
                            } else {
                                saw_use_highlight = true;
                            }
                        }
                    }
                }
            }
            assert!(
                saw_def_highlight,
                "expected highlighted definition for arg1"
            );
            assert!(saw_use_highlight, "expected highlighted use for arg1");

            // Stepping via Def / Next updates focused occurrence and assembly selection.
            let def_btn = exact_text_center(&frame, "1 def").expect("missing 1 def button");
            let frame = click_pos(&ctx, &mut app, size, def_btn);
            assert_eq!(app.decompiler.selected_var.as_ref().unwrap().occurrence, 0);
            assert_eq!(app.selected, root);

            // Bidirectional assembly click still updates selection while preserving variable highlight.
            let asm_target = format!("{cast_va:#x}   ");
            let asm_pos = prefix_text_center(&frame, &asm_target)
                .unwrap_or_else(|| panic!("missing assembly line {asm_target:?}"));
            let frame = click_pos(&ctx, &mut app, size, asm_pos);
            assert_eq!(app.selected, cast_va);
            assert_eq!(
                app.decompiler
                    .selected_var
                    .as_ref()
                    .map(|s| s.name.as_str()),
                Some("arg1")
            );

            // Clear button (and Escape) cleanly dismiss variable highlighting.
            let clear_pos = exact_text_center(&frame, "Clear").expect("missing Clear button");
            let frame = click_pos(&ctx, &mut app, size, clear_pos);
            assert!(app.decompiler.selected_var.is_none());
            assert!(exact_text_center(&frame, "Clear").is_none());

            let arg1_pos = token_center(&frame, "(int32_t)", "arg1");
            let _ = click_pos(&ctx, &mut app, size, arg1_pos);
            assert!(app.decompiler.selected_var.is_some());
            let _ = press_key(&ctx, &mut app, size, Key::Escape);
            assert!(app.decompiler.selected_var.is_none());
        }
        Ok(())
    }

    #[test]
    fn narrow_viewport_and_loop_redefinitions_stay_responsive() -> Result<()> {
        let (_dir, mut app) = open_workbench(&support::preview::countdown(false))?;
        app.mode = Mode::Program;
        app.decompiler.active = true;
        let ctx = Context::default();
        theme(&ctx);

        // Render at a narrow viewport where the assembly split collapses (< 440px central width).
        let narrow = vec2(820., 640.);
        let _ = run_frame(&ctx, &mut app, narrow, vec![]);
        let (loop_var, summary) = app
            .decompiler
            .index
            .by_name
            .iter()
            .find(|(_, s)| s.defs >= 2 && s.uses >= 1)
            .map(|(k, v)| (k.clone(), v.clone()))
            .expect("expected countdown loop variable with multiple definitions and uses");
        let first = summary.occurrences[0];
        app.decompiler
            .select_ident(&loop_var, first.row, first.start);

        let frame = run_frame(&ctx, &mut app, narrow, vec![]);
        assert!(exact_text_center(&frame, &loop_var).is_some());
        assert!(exact_text_center(&frame, &format_count(summary.defs, "def", "defs")).is_some());
        assert!(exact_text_center(&frame, &format_count(summary.uses, "use", "uses")).is_some());

        let next_pos = exact_text_center(&frame, "Next").expect("missing Next button");
        let _ = click_pos(&ctx, &mut app, narrow, next_pos);
        assert_eq!(app.decompiler.selected_var.as_ref().unwrap().occurrence, 1);
        Ok(())
    }
}
