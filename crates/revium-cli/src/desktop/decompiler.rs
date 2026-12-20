//! Linked local projections. The session cache holds only the current text.
use super::*;
use revium_analysis::semantics::SourceRow;

#[derive(Default)]
pub(super) struct Panel {
    pub active: bool,
    hidden: bool,
    rows: Option<Vec<SourceRow>>,
}
impl Panel {
    pub(super) fn clear(&mut self) {
        self.rows = None;
    }
}

fn identifier(text: &str, index: usize) -> Option<&str> {
    if !text.is_ascii() || index >= text.len() {
        return None;
    }
    let valid = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !valid(text.as_bytes()[index]) {
        return None;
    }
    let start = text[..index]
        .rfind(|c: char| !valid(c as u8))
        .map_or(0, |i| i + 1);
    let end = text[index..]
        .find(|c: char| !valid(c as u8))
        .map_or(text.len(), |i| i + index);
    let token = &text[start..end];
    [
        "value", "wide", "test", "address", "saved", "arg", "next", "in_",
    ]
    .iter()
    .any(|pre| token.starts_with(pre))
    .then_some(token)
}

fn code_rows(ui: &mut Ui, rows: &[SourceRow], selected: u64, scroll: bool, jump: &mut Option<u64>) {
    ui.add_space(4.);
    caption(ui, "  C-LIKE   /   INFERRED");
    let width = ui.available_width();
    let mut aligned = false;
    ScrollArea::both()
        .id_salt("c-like-rows")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 3.;
            for (i, row) in rows.iter().enumerate() {
                let active = row.origins.iter().any(|s| s.va == selected);
                let frame = Frame::new()
                    .fill(if active { ACTIVE } else { INK })
                    .inner_margin(5.)
                    .corner_radius(3.)
                    .show(ui, |ui| {
                        ui.set_min_width((width - 14.).max(120.));
                        ui.horizontal(|ui| {
                            ui.label(mono(
                                format!("{:>3}", i + 1),
                                if active { TEAL } else { MUTED },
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
                                                *jump = Some(s.va);
                                                ui.close();
                                            }
                                        }
                                    });
                                });
                            }
                            ui.add_space(
                                (gutter + 44. - ui.cursor().min.x).max(0.) + row.depth as f32 * 16.,
                            );
                            let mut job = highlight::code(&row.text);
                            job.wrap.max_width =
                                (width - (ui.cursor().min.x - gutter) - 54.).max(140.);
                            let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
                            let (rect, response) =
                                ui.allocate_exact_size(galley.size(), Sense::click());
                            ui.painter().galley(rect.min, galley.clone(), PAPER);
                            if response.clicked() {
                                *jump = Some(row.origins[0].va);
                            }
                            if let Some(pos) = response.hover_pos() {
                                let index = galley.cursor_from_pos(pos - rect.min).index;
                                response
                                    .on_hover_cursor(CursorIcon::PointingHand)
                                    .on_hover_ui(|ui| {
                                        if let Some(token) = identifier(&row.text, index) {
                                            let lines = rows
                                                .iter()
                                                .enumerate()
                                                .filter(|(_, r)| {
                                                    r.text
                                                        .split(|ch: char| {
                                                            !ch.is_ascii_alphanumeric() && ch != '_'
                                                        })
                                                        .any(|t| t == token)
                                                })
                                                .map(|(i, _)| (i + 1).to_string())
                                                .take(16)
                                                .collect::<Vec<_>>();
                                            ui.label(mono(
                                                format!("{token}   /   lines {}", lines.join(", ")),
                                                TEAL,
                                            ));
                                        }
                                        ui.label(format!(
                                            "Go to {:#x}   /   {} source sites",
                                            row.origins[0].va, sites
                                        ));
                                    });
                            }
                        });
                    });
                if active && scroll && !aligned && !(i == 0 && rows.len() > 2) {
                    frame.response.scroll_to_me(Some(Align::Center));
                    aligned = true;
                }
            }
        });
}

impl Workbench {
    pub(super) fn c_panel(&mut self, ui: &mut Ui) {
        let Flow::Ready(p) = &self.flow else {
            return;
        };
        if self.decompiler.rows.is_none() {
            match p.c_like(self.view.bytes.starts_with(b"MZ")) {
                Ok(rows) => self.decompiler.rows = Some(rows),
                Err(e) => {
                    ui.colored_label(GOLD, e.to_string());
                    return;
                }
            }
        }
        let rows = self.decompiler.rows.as_deref().unwrap();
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
        code_rows(ui, rows, selected, self.scroll, &mut jump);
        if let Some(va) = jump {
            self.go(va);
        }
    }
}
