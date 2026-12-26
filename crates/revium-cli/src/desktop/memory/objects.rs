use super::super::*;

fn stack_obj_status_info(
    status: revium_analysis::semantics::StackObjectStatus,
) -> (&'static str, Color32) {
    use revium_analysis::semantics::StackObjectStatus::*;
    match status {
        LocalPromoted => ("local promoted", TEAL),
        LocalTracked => ("local tracked", TEAL),
        Escaped => ("escaped", GOLD),
        Overlapping => ("overlapping", GOLD),
        BarrierInvalidated => ("invalidated", GOLD),
    }
}

fn barrier_kind_label(kind: revium_analysis::semantics::MemoryBarrierKind) -> &'static str {
    use revium_analysis::semantics::MemoryBarrierKind::*;
    match kind {
        EscapeLea => "escape_lea",
        EscapeSpCopy => "escape_sp_copy",
        UnknownIndex => "unknown_index",
        UnknownCall => "unknown_call",
        IndirectStore => "indirect_store",
        PartialOverlap => "partial_overlap",
        UnknownSp => "unknown_sp",
    }
}

impl Workbench {
    pub(super) fn stack_objects_panel(&mut self, ui: &mut Ui) {
        let Some(sm) = self.stack_memory.clone() else {
            ui.colored_label(MUTED, "No stack-object analysis available for this region.");
            return;
        };
        let phi_count = sm
            .versions
            .iter()
            .filter(|v| v.kind == revium_analysis::semantics::MemoryVersionKind::Phi)
            .count();
        let clobber_count = sm
            .versions
            .iter()
            .filter(|v| v.kind == revium_analysis::semantics::MemoryVersionKind::Clobber)
            .count();
        ui.horizontal_wrapped(|ui| {
            ui.label(mono(
                format!(
                    "{} objects · {} versions ({} phi, {} clobber) · {} barriers",
                    sm.objects.len(),
                    sm.versions.len(),
                    phi_count,
                    clobber_count,
                    sm.barriers.len()
                ),
                if sm.escaped_all || !sm.barriers.is_empty() {
                    GOLD
                } else {
                    TEAL
                },
            ));
            if sm.truncated {
                ui.label(mono("(truncated)", GOLD));
            }
        });
        if self.has_draft() {
            ui.colored_label(
                GOLD,
                format!(
                    "Unsaved draft at {:#x} in Evidence. Save or clear it before switching sites.",
                    self.selected
                ),
            );
        }
        ui.separator();
        if sm.objects.is_empty() && sm.barriers.is_empty() {
            ui.colored_label(MUTED, "No fixed-offset stack objects observed.");
            return;
        }
        let sel_id = Id::new(("stack-objects-sel", &self.view.id, self.graph.root));
        let mut selected_idx = ui
            .ctx()
            .data(|d| d.get_temp::<usize>(sel_id))
            .filter(|&i| i < sm.objects.len())
            .unwrap_or(0);
        let mut jump_listing: Option<u64> = None;

        let avail_w = ui.available_width().max(240.);
        let avail_h = ui.available_height().max(120.);
        let list_h = (avail_h * 0.42).max(64.);
        ui.allocate_ui(vec2(avail_w, list_h), |ui| {
            ui.set_max_height(list_h);
            ScrollArea::vertical()
                .id_salt(("stack-objects-list", &self.view.id, self.graph.root))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (idx, obj) in sm.objects.iter().enumerate() {
                        let (status_lbl, color) = stack_obj_status_info(obj.status);
                        let active = idx == selected_idx;
                        let summary = format!(
                            "{}  [{}, {})  {}-bit  {}{}",
                            obj.id,
                            obj.start,
                            obj.end,
                            obj.width_bits,
                            status_lbl,
                            if obj.survives_barriers {
                                " · survives"
                            } else {
                                ""
                            }
                        );
                        if ui
                            .add(Button::selectable(active, mono(summary, color)).truncate())
                            .clicked()
                        {
                            selected_idx = idx;
                        }
                    }
                    for b in &sm.barriers {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(mono(format!("barrier #{}", b.id), GOLD));
                            if ui
                                .link(mono(format!("{:#x}", b.site), TEAL))
                                .on_hover_text("Open barrier site in Listing")
                                .clicked()
                            {
                                jump_listing = Some(b.site);
                            }
                            ui.label(mono(barrier_kind_label(b.kind), GOLD));
                        });
                    }
                });
        });
        ui.ctx().data_mut(|d| d.insert_temp(sel_id, selected_idx));
        ui.separator();

        if let Some(obj) = sm.objects.get(selected_idx) {
            let (status_lbl, color) = stack_obj_status_info(obj.status);
            let obj_versions: Vec<_> = sm
                .versions
                .iter()
                .filter(|v| v.object_id == obj.id)
                .collect();
            let obj_phis = obj_versions
                .iter()
                .filter(|v| v.kind == revium_analysis::semantics::MemoryVersionKind::Phi)
                .count();
            ScrollArea::vertical()
                .id_salt((
                    "stack-object-detail",
                    &self.view.id,
                    self.graph.root,
                    &obj.id,
                ))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(mono(&obj.id, TEAL));
                        ui.label(mono(
                            format!("[{}, {}) {}-bit", obj.start, obj.end, obj.width_bits),
                            PAPER,
                        ));
                        ui.label(mono(status_lbl.to_uppercase(), color));
                        ui.label(mono(format!("provenance={}", obj.provenance), MUTED));
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(mono(
                            format!(
                                "SSA versions: {} ({} phi) · survives barriers: {}",
                                obj_versions.len(),
                                obj_phis,
                                obj.survives_barriers
                            ),
                            PAPER,
                        ));
                    });
                    let render_sites = |ui: &mut Ui,
                                        label: &str,
                                        sites: &[u64],
                                        jump: &mut Option<u64>,
                                        clr: Color32| {
                        if sites.is_empty() {
                            return;
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.label(mono(label, MUTED));
                            for &va in sites {
                                if ui
                                    .link(mono(format!("{va:#x}"), clr))
                                    .on_hover_text("Open site in Listing")
                                    .clicked()
                                {
                                    *jump = Some(va);
                                }
                            }
                        });
                    };
                    render_sites(ui, "DEFS", &obj.def_sites, &mut jump_listing, TEAL);
                    render_sites(ui, "READS", &obj.read_sites, &mut jump_listing, TEAL);
                    render_sites(ui, "ESCAPES", &obj.escape_sites, &mut jump_listing, GOLD);
                    for &bid in &obj.barrier_ids {
                        if let Some(b) = sm.barriers.iter().find(|x| x.id == bid) {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(mono(
                                    format!("BARRIER #{} {}", b.id, barrier_kind_label(b.kind)),
                                    GOLD,
                                ));
                                if ui
                                    .link(mono(format!("{:#x}", b.site), TEAL))
                                    .on_hover_text("Open barrier site in Listing")
                                    .clicked()
                                {
                                    jump_listing = Some(b.site);
                                }
                                if !b.surviving_objects.is_empty() {
                                    ui.label(mono(
                                        format!("surviving=[{}]", b.surviving_objects.join(",")),
                                        TEAL,
                                    ));
                                }
                                ui.label(RichText::new(&b.detail).color(MUTED));
                            });
                        }
                    }
                });
        }

        if let Some(va) = jump_listing {
            if va != self.selected && self.has_draft() {
                self.error = "Save or clear the draft before changing selection".into();
            } else {
                self.go(va);
                self.mode = Mode::Listing;
                self.scroll = true;
            }
        }
    }
}
