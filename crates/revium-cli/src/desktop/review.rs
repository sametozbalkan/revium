//! A separate read-only window. No server or plugin can start from here.
use super::*;
use revium_view::View;

struct Review {
    view: View,
    digest: String,
    selected: usize,
    search: String,
    proposals: bool,
    jump: bool,
}
pub fn review(view: View, digest: String) -> Result<()> {
    let selected = view.records.len().saturating_sub(1);
    let app = Review {
        view,
        digest,
        selected,
        search: String::new(),
        proposals: false,
        jump: true,
    };
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_inner_size([1200., 856.])
            .with_min_inner_size([920., 580.]),
        ..Default::default()
    };
    eframe::run_native(
        "Revium · Review projection",
        options,
        Box::new(move |cc| {
            theme(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

impl eframe::App for Review {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        let records = &self.view.records;
        TopBottomPanel::top("title")
            .frame(frame(INK))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Revium").size(23.).strong().color(TEAL));
                    ui.separator();
                    ui.heading("Review shared data");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(mono("LOCAL PREVIEW", TEAL));
                        ui.separator();
                        ui.label(mono(
                            format!(
                                "Snapshot {}   rev {}",
                                &self.view.snapshot[..12],
                                self.view.revision
                            ),
                            MUTED,
                        ))
                        .on_hover_text(&self.view.snapshot);
                    });
                });
            });
        TopBottomPanel::bottom("grant").exact_height(92.).frame(frame(ACTIVE)).show(ctx,|ui|{
            ui.horizontal_wrapped(|ui|{
                ui.label(mono("SHA-256",TEAL));
                ui.label(mono(&self.digest,PAPER));
                if ui.button("Copy digest").clicked(){ctx.copy_text(self.digest.clone())}
            });
            ui.label("A grant covers every row, including filtered rows. Clients may forward these records. Copying the digest starts no server.");
        });
        SidePanel::right("evidence")
            .resizable(true)
            .default_width(270.)
            .frame(frame(PANEL))
            .show(ctx, |ui| {
                ScrollArea::vertical().show(ui, |ui| {
                    ui.heading("Evidence");
                    if let Some(r) = records.get(self.selected) {
                        caption(ui, "RECORD");
                        ui.label(mono(&r.id, TEAL));
                        ui.label(&r.text);
                        if let Some(t) = &r.target {
                            ui.label(mono(format!("Target  {t}"), PAPER));
                        }
                        if let Some(s) = &r.span {
                            ui.label(mono(format!("File {}   {} bytes", s.file, s.length), PAPER));
                        }
                        caption(ui, "PRODUCER");
                        let (name, hash) = r.producer.split_once('#').unwrap_or((&r.producer, ""));
                        ui.label(mono(name, PAPER)).on_hover_text(hash);
                        caption(ui, "SOURCE RECORDS");
                        if r.parents.is_empty() {
                            ui.colored_label(MUTED, "Direct observation");
                        }
                        for parent in &r.parents {
                            if ui.link(mono(parent, TEAL)).clicked()
                                && let Some(i) = records.iter().position(|e| e.id == *parent)
                            {
                                self.selected = i;
                                self.search.clear();
                                self.proposals = false;
                                self.jump = true;
                            }
                        }
                    }
                    ui.add_space(12.);
                    ui.separator();
                    caption(ui, "INCLUDED PROVIDERS");
                    if self.view.providers.is_empty() {
                        ui.colored_label(MUTED, "None");
                    }
                    let groups = self.view.groups();
                    for item in &self.view.providers {
                        ui.label(mono(item.split('#').next().unwrap_or_default(), PAPER))
                            .on_hover_text(item);
                        if let Some(counts) = groups.get(item.as_str()) {
                            for (label, count) in counts {
                                ui.colored_label(GOLD, format!("{count}  ·  {label}"));
                            }
                        } else {
                            ui.colored_label(MUTED, "No proposals");
                        }
                    }
                    caption(ui, "EXCLUDED");
                    ui.label("Raw bytes, notes, edit history and local paths");
                    caption(ui, "ANALYSIS COVERAGE");
                    ui.label(&self.view.coverage);
                });
            });
        CentralPanel::default().frame(frame(INK)).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.proposals,
                    false,
                    format!("All records  {}", records.len()),
                );
                ui.selectable_value(&mut self.proposals, true, "Provider proposals");
                ui.separator();
                ui.add(
                    TextEdit::singleline(&mut self.search)
                        .hint_text("Filter by name, address or kind")
                        .desired_width(240.),
                );
                if !self.search.is_empty() && ui.button("Clear").clicked() {
                    self.search.clear()
                }
            });
            ui.add_space(10.);
            ui.label(mono(
                format!("{:<17}{:<16}{}", "ADDRESS", "KIND", "VALUE"),
                MUTED,
            ));
            ui.separator();
            let query = self.search.to_lowercase();
            let indices: Vec<_> = records
                .iter()
                .enumerate()
                .filter_map(|(i, r)| {
                    ((!self.proposals || r.kind == "proposal")
                        && (query.is_empty()
                            || [&r.kind, &r.va, &r.text, &r.id]
                                .iter()
                                .any(|s| s.to_lowercase().contains(&query))))
                    .then_some(i)
                })
                .collect();
            if indices.is_empty() {
                ui.colored_label(MUTED, "No matching records");
            }
            let mut area = ScrollArea::vertical();
            if self.jump
                && let Some(pos) = indices.iter().position(|&i| i == self.selected)
            {
                area = area.vertical_scroll_offset(
                    ((pos + 1) as f32 * (22. + ui.spacing().item_spacing.y)
                        - ui.available_height())
                    .max(0.),
                );
            }
            self.jump = false;
            area.show_rows(ui, 22., indices.len(), |ui, range| {
                for &i in &indices[range] {
                    let r = &records[i];
                    let color = if r.kind == "proposal" {
                        GOLD
                    } else if r.kind == "reference" {
                        MUTED
                    } else {
                        PAPER
                    };
                    let label = format!("{:<17}{:<16}{}", r.va, r.kind, r.text);
                    let (rect, response) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 22.), Sense::click());
                    let paint = ui.painter_at(rect);
                    if self.selected == i || response.hovered() {
                        paint.rect_filled(
                            rect,
                            3.,
                            if self.selected == i { ACTIVE } else { PANEL },
                        );
                    }
                    paint.text(
                        rect.left_center(),
                        Align2::LEFT_CENTER,
                        label,
                        FontId::monospace(14.),
                        color,
                    );
                    if response.on_hover_text(&r.text).clicked() {
                        self.selected = i;
                    }
                }
            });
        });
    }
}
