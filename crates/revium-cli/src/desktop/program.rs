use super::*;

fn first_opaque_va(traces: &BTreeMap<u64, Trace>, lines: &BTreeMap<u64, Line>) -> Option<u64> {
    traces
        .values()
        .flat_map(|trace| &trace.steps)
        .filter_map(|step| matches!(step.raw, Op::Opaque(_)).then_some(step.source.va))
        .filter(|va| lines.contains_key(va))
        .min()
}

impl Workbench {
    pub(super) fn program(&mut self, ui: &mut Ui) {
        if let Flow::Partial(why) = &self.flow {
            caption(ui, "PARTIAL ANALYSIS");
            ui.colored_label(GOLD, why);
            ui.label("Cross-block interpretation stopped. Inspect the supported steps or return to the original listing.");
            let first_unknown = first_opaque_va(&self.traces, &self.graph.lines);
            let mut jump = None;
            ui.horizontal_wrapped(|ui| {
                if ui.button("Local effects").clicked() {
                    self.mode = Mode::Behavior;
                }
                if ui.button("Listing").clicked() {
                    self.mode = Mode::Listing;
                    self.scroll = true;
                }
                if let Some(va) = first_unknown
                    && ui
                        .button(mono(format!("First unknown instruction {va:#x}"), GOLD))
                        .on_hover_text("Jump to the earliest unmodeled instruction in the listing")
                        .clicked()
                {
                    jump = Some(va);
                }
            });
            if let Some(va) = jump {
                self.mode = Mode::Listing;
                self.go(va);
                self.scroll = true;
            }
            return;
        }
        let Flow::Ready(p) = &self.flow else {
            return;
        };
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.decompiler.active && !self.data_flow, "C-like")
                .on_hover_text("C  Follow expressions alongside assembly")
                .clicked()
            {
                self.decompiler.active = true;
                self.data_flow = false;
                self.scroll = true;
            }
            for (name, ssa) in [("Pseudocode", false), ("Joined SSA", true)] {
                if ui
                    .selectable_label(
                        !self.decompiler.active && !self.data_flow && self.joined_ssa == ssa,
                        name,
                    )
                    .clicked()
                {
                    self.decompiler.active = false;
                    self.joined_ssa = ssa;
                    self.data_flow = false;
                    self.scroll = true;
                }
            }
            if ui
                .selectable_label(self.data_flow, "Data flow")
                .on_hover_text("D  Follow contributing values")
                .clicked()
            {
                self.data_flow = true;
                self.scroll = true;
            }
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
        if self.decompiler.active && !self.data_flow {
            self.c_panel(ui);
            return;
        }
        let mut jump = None;
        let pe = self.view.bytes.starts_with(b"MZ");
        ui.horizontal_wrapped(|ui| {
            let signature = format!("Signature hint   {}", p.signature_hint(pe));
            ui.label(mono(signature, PAPER)).on_hover_text(
                "Observed register uses only. Source types and argument count are uncertain.",
            );
            let fields = p.field_hints();
            if fields.len() > 4 || fields.iter().any(|field| field.sites.len() > 1) {
                ui.menu_button(format!("{} possible fields", fields.len()), |ui| {
                    ScrollArea::vertical().max_height(200.).show(ui, |ui| {
                        for field in &fields {
                            for site in &field.sites {
                                let text = format!(
                                    "{} + {:#x}    read at {:#x}",
                                    field.register, field.offset, site.va
                                );
                                if ui.button(mono(text, PAPER)).clicked() {
                                    jump = Some(site.va);
                                    ui.close();
                                }
                            }
                        }
                    });
                });
            } else {
                for field in fields {
                    let label = format!("{} + {:#x}", field.register, field.offset);
                    if ui
                        .link(mono(label, TEAL))
                        .on_hover_text("Possible field. Inspect the word read.")
                        .clicked()
                    {
                        jump = Some(field.sites[0].va);
                    }
                }
            }
        });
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
        let rows = if self.data_flow {
            let sites = p.dependencies(self.selected);
            if sites.is_empty() {
                ui.colored_label(
                    GOLD,
                    "Choose an instruction in the listing to trace its inputs.",
                );
            } else {
                let count = sites.len();
                let summary = format!(
                    "Result at {:#x}   /   {count} linked instructions including selection   /   Left to go back",
                    self.selected
                );
                ui.colored_label(MUTED, summary);
            }
            sites
                .into_iter()
                .map(|site| revium_analysis::semantics::SourceRow {
                    depth: 0,
                    origins: vec![site],
                    text: self.graph.lines[&site.va].text.clone(),
                })
                .collect()
        } else {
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
            p.rows(!self.joined_ssa)
        };
        let mut aligned = false;
        let width = ui.available_width();
        ScrollArea::both()
            .id_salt(("program", self.joined_ssa, self.data_flow))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for r in rows {
                    let selected = r.origins.iter().any(|s| s.va == self.selected);
                    let color = if (self.data_flow && selected)
                        || r.text.starts_with("call ")
                        || r.text.starts_with("switch ")
                        || r.text.starts_with("if ")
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

#[cfg(test)]
mod tests {
    use super::super::support::preview;
    use super::*;
    use crate::render::render;
    use revium_analysis::Image;
    use revium_analysis::semantics::{Slot, Span, Step, Stop, Value};
    use revium_project::Manifest;
    use std::collections::BTreeSet;

    fn step(va: u64, raw: Op<Slot>, ssa: Op<Value>) -> Step {
        Step {
            source: Span {
                va,
                file: 0,
                len: 1,
            },
            destination: None,
            raw,
            ssa,
            definition: None,
        }
    }

    fn line(va: u64) -> Line {
        Line {
            va,
            file: 0,
            bytes: vec![0x90],
            text: "nop".into(),
            owners: BTreeSet::new(),
        }
    }

    fn frame_input(ctx: &Context, app: &mut Workbench, events: Vec<Event>) -> FullOutput {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1250., 780.))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| app.draw(ctx))
    }

    #[test]
    fn first_opaque_va_picks_earliest_modeled_stop_in_listing() {
        let mut traces = BTreeMap::new();
        let mut lines = BTreeMap::new();
        assert_eq!(first_opaque_va(&traces, &lines), None);

        traces.insert(
            0x2000,
            Trace {
                steps: vec![step(0x2000, Op::Return, Op::Return)],
                skipped: 0,
            },
        );
        lines.insert(0x2000, line(0x2000));
        assert_eq!(first_opaque_va(&traces, &lines), None);

        traces.insert(
            0x2020,
            Trace {
                steps: vec![step(
                    0x2024,
                    Op::Opaque(Stop::Unsupported),
                    Op::Opaque(Stop::Unsupported),
                )],
                skipped: 0,
            },
        );
        // Unlisted opaque VA is ignored until present in lines.
        assert_eq!(first_opaque_va(&traces, &lines), None);

        lines.insert(0x2024, line(0x2024));
        assert_eq!(first_opaque_va(&traces, &lines), Some(0x2024));

        traces.insert(
            0x2008,
            Trace {
                steps: vec![step(
                    0x200c,
                    Op::Opaque(Stop::UnknownFlags),
                    Op::Opaque(Stop::UnknownFlags),
                )],
                skipped: 0,
            },
        );
        lines.insert(0x200c, line(0x200c));
        assert_eq!(first_opaque_va(&traces, &lines), Some(0x200c));
    }

    #[test]
    fn partial_program_button_jumps_to_first_opaque_instruction_via_history() -> Result<()> {
        for bytes in [preview::elf_specimen(), preview::pe_specimen()] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("partial.revium");
            let mut wire = Vec::new();
            render(None, &bytes, &mut wire)?;
            Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
            let db = Project::open(&path)?;
            let view = db.load(None)?;
            let mut app = Workbench::new(
                "Partial".into(),
                db,
                view,
                Journal::default(),
                Image::parse(&bytes)?.explain(None)?,
            );
            assert!(matches!(app.flow, Flow::Partial(_)));
            let root = app.graph.root;
            let expected = first_opaque_va(&app.traces, &app.graph.lines)
                .expect("partial specimen should include an opaque instruction");
            assert_eq!(expected, root + 5);

            app.mode = Mode::Program;
            let ctx = Context::default();
            theme(&ctx);
            let _ = frame_input(&ctx, &mut app, vec![]);
            let frame = frame_input(&ctx, &mut app, vec![]);

            let button_text = format!("First unknown instruction {expected:#x}");
            let has_text = |text: &str| {
                frame.shapes.iter().any(|shape| match &shape.shape {
                    Shape::Text(t) => t.galley.text() == text,
                    _ => false,
                })
            };
            assert!(has_text("Local effects"));
            assert!(has_text("Listing"));

            let pos = frame
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    Shape::Text(t) if t.galley.text() == button_text => {
                        Some(t.visual_bounding_rect().center())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing button {button_text:?}"));

            let _ = frame_input(&ctx, &mut app, vec![Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                let _ = frame_input(
                    &ctx,
                    &mut app,
                    vec![Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::NONE,
                    }],
                );
            }

            assert_eq!(app.mode, Mode::Listing);
            assert_eq!(app.selected, expected);
            assert_eq!(app.back, vec![root]);
            assert!(app.forward.is_empty());

            app.history(false);
            assert_eq!(app.selected, root);
            app.history(true);
            assert_eq!(app.selected, expected);
        }
        Ok(())
    }
}
