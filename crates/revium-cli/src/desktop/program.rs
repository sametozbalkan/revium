use super::*;

impl Workbench {
    pub(super) fn program(&mut self, ui: &mut Ui) {
        let p = match &self.flow {
            Flow::Ready(p) => p,
            Flow::Partial(why) => {
                caption(ui, "PARTIAL ANALYSIS");
                ui.colored_label(GOLD, why);
                ui.label("Cross-block interpretation stopped. Inspect the supported steps or return to the original listing.");
                ui.horizontal(|ui| {
                    if ui.button("Local effects").clicked() {
                        self.mode = Mode::Behavior;
                    }
                    if ui.button("Listing").clicked() {
                        self.mode = Mode::Listing;
                        self.scroll = true;
                    }
                });
                return;
            }
        };
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.joined_ssa, false, "Pseudocode");
            ui.selectable_value(&mut self.joined_ssa, true, "Joined SSA");
            ui.separator();
            ui.label(mono(
                format!(
                    "Blocks {}  /  Merges {}",
                    p.nodes.len(),
                    p.nodes.iter().filter(|n| !n.phis.is_empty()).count()
                ),
                MUTED,
            ));
        });
        let mut jump = None;
        let pe = self.view.bytes.starts_with(b"MZ");
        let hints = p.input_hints(pe);
        if !hints.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(if pe {
                        "Windows x64  ·  Possible inputs"
                    } else {
                        "System V  ·  Possible inputs"
                    })
                    .color(MUTED),
                )
                .on_hover_text(
                    "Assumes the platform integer calling convention. The signature is unknown.",
                );
                for h in hints {
                    // Keep branch-heavy functions from crowding out the listing.
                    if h.sites.len() > 1 {
                        ui.menu_button(
                            mono(
                                format!(
                                    "#{} {}  ·  {} sites",
                                    h.position,
                                    h.register,
                                    h.sites.len()
                                ),
                                TEAL,
                            ),
                            |ui| {
                                ScrollArea::vertical().max_height(200.).show(ui, |ui| {
                                    for site in &h.sites {
                                        if ui
                                            .button(mono(format!("{:#x}", site.va), PAPER))
                                            .clicked()
                                        {
                                            jump = Some(site.va);
                                            ui.close();
                                        }
                                    }
                                });
                            },
                        );
                        continue;
                    }
                    for site in h.sites {
                        if ui
                            .link(mono(
                                format!("#{} {}  {:#x}", h.position, h.register, site.va),
                                TEAL,
                            ))
                            .on_hover_text(
                                "Inspect the first use or incoming merge edge on this path",
                            )
                            .clicked()
                        {
                            jump = Some(site.va);
                        }
                    }
                }
            });
        }
        if let Some(kind) = p.loop_kind() {
            ui.colored_label(
                MUTED,
                format!("{kind}. Updates are simultaneous. Termination is unknown."),
            );
        } else {
            ui.colored_label(
                MUTED,
                "Select a source address to inspect its bytes. Arithmetic wraps at 32 bits.",
            );
        }
        let rows = p.rows(!self.joined_ssa);
        let mut aligned = false;
        let width = ui.available_width();
        ScrollArea::both()
            .id_salt(("program", self.joined_ssa))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for r in rows {
                    let selected = r.origins.iter().any(|s| s.va == self.selected);
                    let color = if r.text.starts_with("if ")
                        || r.text.starts_with("loop ")
                        || r.text.starts_with('}')
                        || r.text.starts_with("return")
                    {
                        TEAL
                    } else {
                        PAPER
                    };
                    let frame = Frame::new()
                        .fill(if selected { ACTIVE } else { INK })
                        .inner_margin(4.)
                        .corner_radius(3.)
                        .show(ui, |ui| {
                            ui.set_min_width((width - 12.).max(330.));
                            ui.horizontal(|ui| {
                                ui.allocate_ui_with_layout(
                                    vec2(106., 20.),
                                    Layout::top_down(Align::Min),
                                    |ui| {
                                        ui.set_min_width(102.);
                                        for s in &r.origins {
                                            if ui
                                                .link(mono(
                                                    format!("{:#x}", s.va),
                                                    if s.va == self.selected {
                                                        TEAL
                                                    } else {
                                                        MUTED
                                                    },
                                                ))
                                                .on_hover_text(format!(
                                                    "File {:#x}   {} bytes",
                                                    s.file, s.len
                                                ))
                                                .clicked()
                                            {
                                                jump = Some(s.va);
                                            }
                                        }
                                    },
                                );
                                ui.separator();
                                ui.add_space(20. * r.depth as f32);
                                ui.label(mono(&r.text, color));
                            });
                        });
                    if self.scroll && selected && !aligned {
                        frame.response.scroll_to_me(Some(Align::Center));
                        aligned = true;
                    }
                }
            });
        if let Some(va) = jump {
            self.go(va)
        }
    }

    pub(super) fn type_choices(&mut self, ui: &mut Ui) {
        let va = self.selected;
        let read = self
            .traces
            .values()
            .flat_map(|t| &t.steps)
            .find_map(|step| match step.raw {
                Op::ReadLe32 { span, bytes } if span.va == va => Some(bytes),
                _ => None,
            });
        let history = self.log.types.get(&va);
        if read.is_none() && history.is_none() {
            return;
        }
        caption(ui, "FIELD TYPE");
        let chosen = history.and_then(|h| h.chosen.as_ref());
        if let Some(bytes) = read {
            ui.label(mono(format!("Observed  {:02x?}", bytes), MUTED));
            ui.label("Inferred   32-bit little-endian");
            ui.colored_label(MUTED, "Signedness and unit unknown");
            if let Some(ty) = chosen {
                let value = match ty {
                    WordType::U32 => u32::from_le_bytes(bytes).to_string(),
                    WordType::I32 => i32::from_le_bytes(bytes).to_string(),
                };
                ui.colored_label(TEAL, format!("Human choice   {ty}   {value}"));
            }
        } else {
            ui.label("No modeled read at this address.");
        }
        if let Some(h) = history {
            if h.conflict() {
                ui.colored_label(GOLD, "Conflicting type claims");
            }
            for (source, ty) in &h.proposals {
                ui.label(format!("{source} proposed {ty}"));
            }
        }
        let mut edit = None;
        ui.horizontal(|ui| {
            for ty in [WordType::U32, WordType::I32] {
                let active = chosen == Some(&ty);
                if ui.selectable_label(active, ty.to_string()).clicked() && !active {
                    edit = Some(Action::Choose(ty));
                }
            }
            if ui
                .add_enabled(chosen.is_some(), Button::new("Reset"))
                .clicked()
            {
                edit = Some(Action::ResetType);
            }
        });
        if let Some(change) = edit {
            self.save(change)
        }
        ui.separator();
    }
}
