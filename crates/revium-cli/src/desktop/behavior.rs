use super::*;

impl Workbench {
    pub(super) fn behavior(&mut self, ui: &mut Ui) {
        let selected = self.selected;
        let block = if self.graph.lines.contains_key(&selected) {
            self.graph
                .blocks
                .iter()
                .find(|b| (b.start..=b.last).contains(&selected))
                .map(|b| b.start)
        } else {
            let mut sources = self.traces.iter().filter_map(|(&start, t)| {
                t.steps
                    .iter()
                    .any(|s| matches!(s.raw,Op::ReadLe32{span,..} if span.va==selected))
                    .then_some(start)
            });
            let first = sources.next();
            if sources.next().is_some() {
                caption(ui, "MULTIPLE BLOCKS READ THIS ADDRESS");
                ui.label("Choose an incoming reference in Evidence to inspect a specific block.");
                return;
            }
            first
        };
        let Some(start) = block else {
            caption(ui, "NO MODELED READ FOR THIS ADDRESS");
            ui.label("Choose an incoming reference in Evidence to inspect its block.");
            return;
        };
        let trace = &self.traces[&start];
        ui.horizontal_wrapped(|ui| {
            ui.label(mono(format!("Block {start:#x}"), TEAL));
            ui.separator();
            ui.selectable_value(&mut self.show_effects, false, "SSA");
            ui.selectable_value(&mut self.show_effects, true, "Register effects");
            if trace
                .steps
                .iter()
                .any(|s| matches!(s.raw, Op::ReadLe32 { .. }))
            {
                ui.checkbox(&mut self.signed, "View file values as i32")
                    .on_hover_text("Display only. Clear to restore unsigned values.");
            }
        });
        ui.colored_label(
            MUTED,
            "Inputs start fresh at this block. Arithmetic wraps at 32 bits.",
        );
        let mut jump = None;
        let width = ui.available_width();
        ScrollArea::both()
            .id_salt(("behavior", start))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for step in &trace.steps {
                    let line = &self.graph.lines[&step.source.va];
                    let active = selected == line.va
                        || matches!(step.raw,Op::ReadLe32{span,..} if span.va==selected);
                    let opaque = matches!(step.raw, Op::Opaque(_));
                    let text = if self.show_effects {
                        step.effect()
                    } else {
                        step.pseudocode()
                    };
                    let output = Frame::new()
                        .fill(if active { ACTIVE } else { PANEL })
                        .inner_margin(10.)
                        .corner_radius(4.)
                        .show(ui, |ui| {
                            ui.set_min_width((width - 24.).max(380.));
                            ui.horizontal(|ui| {
                                if ui.link(mono(format!("{:#x}", line.va), TEAL)).clicked() {
                                    jump = Some(line.va)
                                }
                                ui.label(mono(&line.text, MUTED));
                            });
                            ui.label(mono(text, if opaque { GOLD } else { PAPER }));
                            if let Op::ReadLe32 { span, .. } = step.raw
                                && let Some(obs) = step.observation(self.signed)
                            {
                                if ui
                                    .link(mono(obs, TEAL))
                                    .on_hover_text("Select the observed file bytes")
                                    .clicked()
                                {
                                    jump = Some(span.va)
                                }
                            } else if step.raw.flags_unknown() && !self.show_effects {
                                ui.colored_label(GOLD, "Flag values unknown");
                            }
                            if opaque {
                                ui.colored_label(
                                    GOLD,
                                    "No values are propagated past this operation.",
                                );
                            }
                        });
                    if self.scroll && active {
                        output.response.scroll_to_me(Some(Align::Center));
                    }
                }
                if trace.skipped > 0 {
                    ui.colored_label(
                        GOLD,
                        format!(
                            "{} later instruction(s) skipped. Open Listing to inspect them.",
                            trace.skipped
                        ),
                    );
                }
            });
        if let Some(va) = jump {
            self.go(va)
        }
    }
}
