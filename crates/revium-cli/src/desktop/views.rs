use super::*;

impl Workbench {
    pub(super) fn outline(&mut self, ui: &mut Ui) {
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

    pub(super) fn evidence(&mut self, ui: &mut Ui) {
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

    pub(super) fn listing(&mut self, ui: &mut Ui) {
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

    pub(super) fn diagram(&mut self, ui: &mut Ui) {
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
            // Clip nodes independently of routes. Incoming and crossing links from
            // above or below the viewport must still render their vertical segments.
            let p = ui.painter();
            for idx in self.routes.visible_indices(rows.clone()) {
                let e = &self.routes[idx];
                let (i, j, dst) = (e.from, e.slot, e.to);
                let rect = node(i);
                let a = rect.right_center() + vec2(0., -16. + j as f32 * 16.);
                let z = node(dst).right_center() + vec2(0., 21.);
                let x = a.x + 61. + ((i * 2 + j) % 5) as f32 * 10.;
                let c = if e.kind == Kind::Next { MUTED } else { TEAL };
                let stroke = Stroke::new(1.5_f32, c);
                p.line_segment([a, pos2(x, a.y)], stroke);
                p.line_segment([pos2(x, a.y), pos2(x, z.y)], stroke);
                p.arrow(pos2(x, z.y), z - pos2(x, z.y), stroke);
                if rows.contains(&i) {
                    p.text(
                        a + vec2(5., -2.),
                        Align2::LEFT_BOTTOM,
                        format!("{:?}", e.kind),
                        FontId::monospace(11.),
                        c,
                    );
                    if !rows.contains(&dst) {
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
            }
        });
        if let Some(va) = jump {
            self.go(va)
        }
    }
}
