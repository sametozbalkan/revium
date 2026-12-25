//! Dedicated type-recovery view. Keeps inferred observations and conflicts
//! visible alongside persisted analyst type decisions.
use super::*;
use revium_analysis::semantics::{
    ExcludedSite, FieldProposal, GlobalProposal, ImportedCallSignature, LayoutKindProposal,
    LayoutProposal, ParameterProposal, StrideEvidence, StringProposal, SummaryPropagationStats,
    TypeConflict,
};
use std::collections::BTreeMap;

const TYPES_NOTE: &str =
    "Inferred observations and conflicts remain visible alongside analyst decisions.";

#[derive(Default)]
struct PendingActions {
    jump_listing: Option<u64>,
    accept: Option<(String, String)>,
    prefill: Option<(String, String)>,
    reset: Option<String>,
    undo: bool,
    save_form: bool,
    clear_form: bool,
}

fn flow_badge(verified: bool) -> (&'static str, Color32) {
    if verified {
        ("closed flow", TEAL)
    } else {
        ("unverified", GOLD)
    }
}

fn kind_decision_spec(proposal: &LayoutKindProposal) -> String {
    if proposal.kind == "array" {
        match (proposal.element_bits, proposal.stride_bytes) {
            (Some(bits), Some(stride)) => format!("array<word{bits}, stride={stride}>"),
            (Some(bits), None) => format!("array<word{bits}>"),
            _ => "array".into(),
        }
    } else {
        proposal.kind.clone()
    }
}

fn format_signed_offset(offset: i64) -> String {
    if offset < 0 {
        format!("-0x{:x}", offset.unsigned_abs())
    } else {
        format!("+0x{offset:x}")
    }
}

fn format_stride_expr(base: &str, st: &StrideEvidence) -> String {
    if st.displacement == 0 {
        format!("{base} + {}*{}", st.index_register, st.scale)
    } else {
        format!(
            "{base} + {}*{} {}",
            st.index_register,
            st.scale,
            format_signed_offset(st.displacement)
        )
    }
}

fn card_frame(border: Color32) -> Frame {
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(4.)
        .inner_margin(Margin::symmetric(10, 8))
}

fn conflict_frame() -> Frame {
    Frame::new()
        .fill(INK)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(138, 108, 56)))
        .corner_radius(3.)
        .inner_margin(Margin::symmetric(8, 5))
}

impl Workbench {
    fn render_type_site_link(&self, ui: &mut Ui, va: u64, jump_listing: &mut Option<u64>) {
        if let Some(line) = self.line(va) {
            if ui
                .link(mono(format!("{va:#x}"), TEAL))
                .on_hover_text(format!("Open in Listing\n{}", line.text))
                .clicked()
            {
                *jump_listing = Some(va);
            }
        } else {
            ui.label(mono(format!("{va:#x}"), MUTED));
        }
    }

    fn render_type_conflict(
        &self,
        ui: &mut Ui,
        conflict: &TypeConflict,
        jump_listing: &mut Option<u64>,
    ) {
        conflict_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono(&conflict.kind, GOLD));
                ui.label(RichText::new(&conflict.detail).color(GOLD));
            });
            if !conflict.sites.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("sites:", MUTED));
                    for &site in &conflict.sites {
                        self.render_type_site_link(ui, site, jump_listing);
                    }
                });
            }
        });
    }

    fn render_signature_section(&self, ui: &mut Ui, actions: &mut PendingActions) {
        let sig = &self.type_report.signature;
        caption(ui, "SIGNATURE");
        card_frame(ACTIVE).show(ui, |ui| {
            if sig.parameters.is_empty() {
                ui.colored_label(MUTED, "No ABI parameters inferred for this root.");
            } else {
                for param in &sig.parameters {
                    self.render_parameter_row(ui, param, &mut actions.jump_listing);
                }
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("return", MUTED));
                ui.label(mono(&sig.return_type, PAPER));
                if let Some(reason) = &sig.unknown_reason {
                    ui.label(RichText::new(format!("({reason})")).color(MUTED));
                }
            });
            if !sig.return_sites.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("return sites:", MUTED));
                    for &site in &sig.return_sites {
                        self.render_type_site_link(ui, site, &mut actions.jump_listing);
                    }
                });
            }
        });
    }

    fn render_parameter_row(
        &self,
        ui: &mut Ui,
        param: &ParameterProposal,
        jump_listing: &mut Option<u64>,
    ) {
        ui.horizontal_wrapped(|ui| {
            ui.label(mono(format!("#{}", param.slot), TEAL));
            ui.label(mono(&param.register, PAPER));
            ui.label(mono(&param.proposed_type, PAPER));
            ui.label(mono(format!("({})", param.confidence), MUTED));
            if !param.alternatives.is_empty() {
                ui.label(mono(
                    format!("alt: {}", param.alternatives.join(", ")),
                    MUTED,
                ));
            }
        });
        if !param.evidence_sites.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(12.);
                ui.label(mono("evidence:", MUTED));
                for &site in &param.evidence_sites {
                    self.render_type_site_link(ui, site, jump_listing);
                }
            });
        }
        if !param.use_interpretations.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(12.);
                ui.label(mono("uses:", MUTED));
                for u in &param.use_interpretations {
                    let sign = if u.signed { "signed" } else { "unsigned" };
                    ui.label(mono(sign, MUTED)).on_hover_text(&u.detail);
                    self.render_type_site_link(ui, u.site, jump_listing);
                }
            });
        }
        for conflict in &param.conflicts {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(12.);
                ui.vertical(|ui| {
                    self.render_type_conflict(ui, conflict, jump_listing);
                });
            });
        }
    }

    fn render_layout_card(
        &self,
        ui: &mut Ui,
        layout: &LayoutProposal,
        saved: &BTreeMap<String, String>,
        actions: &mut PendingActions,
    ) {
        let layout_target = format!("layout:{}", layout.base_register);
        let border = if layout.conflicts.is_empty() {
            ACTIVE
        } else {
            Color32::from_rgb(138, 108, 56)
        };
        card_frame(border).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono(format!("base {}", layout.base_register), TEAL));
                if let Some(slot) = layout.abi_param_slot {
                    ui.label(mono(format!("param #{slot}"), PAPER));
                }
                if let Some(chosen) = saved.get(&layout_target) {
                    ui.label(mono(format!("decision: {chosen}"), TEAL));
                }
            });
            if !layout.copy_sites.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("Copy sites:", MUTED));
                    for &site in &layout.copy_sites {
                        self.render_type_site_link(ui, site, &mut actions.jump_listing);
                    }
                });
            }

            if !layout.kind_proposals.is_empty() {
                ui.add_space(4.);
                ui.label(mono("KIND PROPOSALS", MUTED));
                for kp in &layout.kind_proposals {
                    let spec = kind_decision_spec(kp);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(mono(&kp.kind, PAPER));
                        if let Some(bits) = kp.element_bits {
                            ui.label(mono(format!("{bits}-bit"), MUTED));
                        }
                        if let Some(stride) = kp.stride_bytes {
                            ui.label(mono(format!("stride={stride}B"), MUTED));
                        }
                        if let Some(off) = kp.base_offset {
                            ui.label(mono(format!("base{}", format_signed_offset(off)), MUTED));
                        }
                        let count_label = match kp.element_count {
                            Some(n) => format!("count={n}"),
                            None => "count=unknown".into(),
                        };
                        ui.label(mono(count_label, MUTED));
                        if kp.ambiguous {
                            ui.label(mono("ambiguous", GOLD));
                        }
                        if ui
                            .button(format!("Accept {}", kp.kind))
                            .on_hover_text(format!("Save decision {layout_target} = {spec}"))
                            .clicked()
                        {
                            actions.accept = Some((layout_target.clone(), spec.clone()));
                        }
                    });
                    if !kp.note.is_empty() {
                        ui.label(RichText::new(&kp.note).size(12.).color(MUTED));
                    }
                }
            }

            if !layout.fields.is_empty() {
                ui.add_space(4.);
                ui.label(mono("FIELDS", MUTED));
                for field in &layout.fields {
                    self.render_field_row(ui, &layout.base_register, field, saved, actions);
                }
            }

            if !layout.strides.is_empty() {
                ui.add_space(4.);
                ui.label(mono("STRIDES", MUTED));
                for st in &layout.strides {
                    self.render_stride_row(
                        ui,
                        &layout.base_register,
                        st,
                        &mut actions.jump_listing,
                    );
                }
            }

            if !layout.conflicts.is_empty() {
                ui.add_space(4.);
                ui.label(mono("CONFLICTS", GOLD));
                for conflict in &layout.conflicts {
                    self.render_type_conflict(ui, conflict, &mut actions.jump_listing);
                }
            }
        });
    }

    fn render_field_row(
        &self,
        ui: &mut Ui,
        base_register: &str,
        field: &FieldProposal,
        saved: &BTreeMap<String, String>,
        actions: &mut PendingActions,
    ) {
        let (badge, badge_color) = flow_badge(field.verified_flow);
        let off_fmt = format_signed_offset(field.offset);
        let field_target = format!("field:{base_register}:{off_fmt}");
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label(mono(off_fmt, TEAL));
            ui.label(mono(format!("{}-bit", field.bits), PAPER));
            ui.label(mono(&field.action, PAPER));
            ui.label(mono(&field.proposed_type, PAPER));
            ui.label(mono(
                format!("[{badge}, {}]", field.provenance),
                badge_color,
            ));
            if let Some(chosen) = saved.get(&field_target) {
                ui.label(mono(format!("decision: {chosen}"), TEAL));
            }
            if ui
                .small_button("Edit")
                .on_hover_text(format!("Prefill decision form for {field_target}"))
                .clicked()
            {
                actions.prefill = Some((field_target, field.proposed_type.clone()));
            }
        });
        if !field.signedness_uses.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(12.);
                ui.label(mono("signedness:", MUTED));
                for u in &field.signedness_uses {
                    let sign = if u.signed { "signed" } else { "unsigned" };
                    ui.label(mono(sign, if u.signed { GOLD } else { PAPER }))
                        .on_hover_text(&u.detail);
                    self.render_type_site_link(ui, u.site, &mut actions.jump_listing);
                }
            });
        }
        if !field.supporting_sites.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.add_space(12.);
                ui.label(mono("sites:", MUTED));
                for &site in &field.supporting_sites {
                    self.render_type_site_link(ui, site, &mut actions.jump_listing);
                }
            });
        }
    }

    fn render_stride_row(
        &self,
        ui: &mut Ui,
        base_register: &str,
        st: &StrideEvidence,
        jump_listing: &mut Option<u64>,
    ) {
        let (badge, badge_color) = flow_badge(st.verified_flow);
        let bounds = if st.bounds_known {
            "bounds known"
        } else {
            "bounds unknown"
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(mono(format_stride_expr(base_register, st), PAPER));
            ui.label(mono(format!("{}-bit {}", st.bits, st.action), MUTED));
            ui.label(mono(bounds, GOLD));
            ui.label(mono(format!("[{badge}]"), badge_color));
            self.render_type_site_link(ui, st.site, jump_listing);
        });
    }

    fn render_strings_section(
        &self,
        ui: &mut Ui,
        strings: &[StringProposal],
        jump_listing: &mut Option<u64>,
    ) {
        caption(ui, "STRINGS");
        card_frame(ACTIVE).show(ui, |ui| {
            for s in strings {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono(format!("{:#x}", s.target_va), TEAL));
                    ui.label(mono(&s.proposed_type, PAPER));
                    ui.label(mono(format!("{:?}", s.value), PAPER));
                    ui.label(mono(
                        format!(
                            "(len={}, {}, {}, {})",
                            s.byte_len,
                            s.backing,
                            if s.read_only { "ro" } else { "rw" },
                            s.provenance
                        ),
                        MUTED,
                    ));
                });
                if !s.referring_sites.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(12.);
                        ui.label(mono("sites:", MUTED));
                        for &site in &s.referring_sites {
                            self.render_type_site_link(ui, site, jump_listing);
                        }
                    });
                }
            }
        });
    }

    fn render_globals_section(
        &self,
        ui: &mut Ui,
        globals: &[GlobalProposal],
        jump_listing: &mut Option<u64>,
    ) {
        caption(ui, "GLOBALS");
        card_frame(ACTIVE).show(ui, |ui| {
            for g in globals {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono(format!("{:#x}", g.target_va), TEAL));
                    ui.label(mono(&g.proposed_type, PAPER));
                    ui.label(mono(
                        format!(
                            "{} {} {}-bit [{}] ({})",
                            g.backing,
                            if g.read_only { "ro" } else { "rw" },
                            g.bits,
                            g.actions.join(", "),
                            g.provenance
                        ),
                        MUTED,
                    ));
                    if let Some(preview) = &g.value_preview {
                        ui.label(mono(format!("preview={preview}"), PAPER));
                    }
                });
                if !g.referring_sites.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(12.);
                        ui.label(mono("sites:", MUTED));
                        for &site in &g.referring_sites {
                            self.render_type_site_link(ui, site, jump_listing);
                        }
                    });
                }
                for conflict in &g.conflicts {
                    self.render_type_conflict(ui, conflict, jump_listing);
                }
            }
        });
    }

    fn render_imported_signatures_section(
        &self,
        ui: &mut Ui,
        sigs: &[ImportedCallSignature],
        jump_listing: &mut Option<u64>,
    ) {
        caption(ui, "IMPORTED SIGNATURES");
        card_frame(ACTIVE).show(ui, |ui| {
            for sig in sigs {
                let lib = sig.library.as_deref().unwrap_or("unknown");
                let params = sig
                    .parameters
                    .iter()
                    .map(|p| format!("#{} {}: {}", p.slot, p.register, p.declared_type))
                    .collect::<Vec<_>>()
                    .join(", ");
                ui.horizontal_wrapped(|ui| {
                    self.render_type_site_link(ui, sig.call_site, jump_listing);
                    ui.label(mono("->", MUTED));
                    ui.label(mono(format!("{:#x}", sig.target_va), MUTED));
                    ui.label(mono(&sig.import_name, TEAL));
                    ui.label(mono(
                        format!(
                            "({lib}, {}, {}) fn({params}) -> {}",
                            sig.provenance, sig.abi, sig.return_type
                        ),
                        PAPER,
                    ));
                });
                for arg in &sig.observed_args {
                    let detail = if let Some(va) = arg.string_va {
                        format!(" str={va:#x}")
                    } else if let Some(va) = arg.global_va {
                        format!(" global={va:#x}")
                    } else if let Some(val) = arg.constant_value {
                        format!(" val={val}")
                    } else {
                        String::new()
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(12.);
                        ui.label(mono(
                            format!(
                                "observed #{} {}: {} ({}){detail}",
                                arg.slot, arg.register, arg.observed_type, arg.provenance
                            ),
                            MUTED,
                        ));
                    });
                }
                for conflict in &sig.conflicts {
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(12.);
                        ui.vertical(|ui| {
                            self.render_type_conflict(ui, conflict, jump_listing);
                        });
                    });
                }
            }
        });
    }

    fn render_summary_propagation_section(&self, ui: &mut Ui, sp: &SummaryPropagationStats) {
        caption(ui, "SUMMARY PROPAGATION");
        card_frame(ACTIVE).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono(format!("iterations={}", sp.iterations), PAPER));
                ui.label(mono(
                    format!("converged={}", sp.converged),
                    if sp.converged { TEAL } else { GOLD },
                ));
                ui.label(mono(
                    format!("summaries_applied={}", sp.summaries_applied),
                    MUTED,
                ));
                ui.label(mono(
                    format!("propagated_fields={}", sp.propagated_fields),
                    MUTED,
                ));
                ui.label(mono(
                    format!("preserved_origins={}", sp.preserved_origins_across_calls),
                    MUTED,
                ));
            });
        });
    }

    fn render_excluded_section(
        &self,
        ui: &mut Ui,
        excluded: &[ExcludedSite],
        jump_listing: &mut Option<u64>,
    ) {
        caption(ui, "EXCLUDED SITES");
        card_frame(Color32::from_rgb(138, 108, 56)).show(ui, |ui| {
            for ex in excluded {
                ui.horizontal_wrapped(|ui| {
                    self.render_type_site_link(ui, ex.site, jump_listing);
                    ui.label(RichText::new(&ex.reason).color(GOLD));
                    if let Some(stop) = ex.stop_site {
                        ui.label(mono("stop:", MUTED));
                        self.render_type_site_link(ui, stop, jump_listing);
                    }
                });
            }
        });
    }

    fn render_decisions_section(
        &mut self,
        ui: &mut Ui,
        decisions: &[(String, String)],
        actions: &mut PendingActions,
    ) {
        caption(ui, "ANALYST DECISIONS");
        card_frame(ACTIVE).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(self.log.can_undo(), Button::new("Undo"))
                    .on_hover_text("Undo the last saved project decision")
                    .clicked()
                {
                    actions.undo = true;
                }
                ui.label(mono(
                    format!("{} active", decisions.len()),
                    if decisions.is_empty() { MUTED } else { TEAL },
                ));
            });

            if decisions.is_empty() {
                ui.colored_label(MUTED, "No saved type decisions for this root.");
            } else {
                ui.add_space(3.);
                for (target, spec) in decisions {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(mono(target, TEAL));
                        ui.label(mono("=", MUTED));
                        ui.label(mono(spec, PAPER));
                        if ui
                            .small_button("Reset")
                            .on_hover_text(format!("Remove saved decision for {target}"))
                            .clicked()
                        {
                            actions.reset = Some(target.clone());
                        }
                    });
                }
            }

            ui.separator();
            let input_w = (ui.available_width() - 16.).clamp(140., 360.);
            ui.label(mono("Target", MUTED));
            ui.add(
                TextEdit::singleline(&mut self.type_target)
                    .id(Id::new(("type-target", &self.view.id, self.graph.root)))
                    .hint_text("target e.g. layout:rdi or field:rdi:+0x0")
                    .desired_width(input_w),
            );
            ui.label(mono("Type", MUTED));
            ui.add(
                TextEdit::singleline(&mut self.type_spec)
                    .id(Id::new(("type-spec", &self.view.id, self.graph.root)))
                    .hint_text("type e.g. struct, array<u32>, i32")
                    .desired_width(input_w),
            );
            let can_save = !self.type_target.trim().is_empty() && !self.type_spec.trim().is_empty();
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(can_save, Button::new("Save")).clicked() {
                    actions.save_form = true;
                }
                if ui.button("Clear").clicked() {
                    actions.clear_form = true;
                }
            });
        });
    }

    pub(super) fn types_panel(&mut self, ui: &mut Ui) {
        let root = self.graph.root;
        let decisions = self.log.decisions_for_root(root);
        let saved_map: BTreeMap<String, String> = decisions.iter().cloned().collect();
        let mut actions = PendingActions::default();

        ui.horizontal_wrapped(|ui| {
            ui.label(mono(
                format!("Root {root:#x}  {}", self.name_at(root)),
                TEAL,
            ));
            ui.separator();
            ui.label(mono(format!("ABI {}", self.type_report.abi), PAPER));
            ui.separator();
            let scope_color = if self.type_report.flow_scope == "closed_flow" {
                TEAL
            } else {
                GOLD
            };
            ui.label(mono(
                format!("scope {}", self.type_report.flow_scope),
                scope_color,
            ));
        });
        ui.colored_label(MUTED, TYPES_NOTE);
        ui.separator();

        let scroll_h = ui.available_height().max(80.);
        ui.allocate_ui(vec2(ui.available_width(), scroll_h), |ui| {
            ui.set_max_height(scroll_h);
            ScrollArea::vertical()
                .id_salt(("types-panel", &self.view.id, root))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    self.render_signature_section(ui, &mut actions);

                    caption(ui, "CANDIDATE LAYOUTS");
                    if self.type_report.layouts.is_empty() {
                        card_frame(ACTIVE).show(ui, |ui| {
                            ui.colored_label(
                                MUTED,
                                "No candidate object or array layouts recovered from proven bases.",
                            );
                        });
                    } else {
                        for (idx, layout) in self.type_report.layouts.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(6.);
                            }
                            self.render_layout_card(ui, layout, &saved_map, &mut actions);
                        }
                    }

                    if !self.type_report.strings.is_empty() {
                        self.render_strings_section(
                            ui,
                            &self.type_report.strings,
                            &mut actions.jump_listing,
                        );
                    }

                    if !self.type_report.globals.is_empty() {
                        self.render_globals_section(
                            ui,
                            &self.type_report.globals,
                            &mut actions.jump_listing,
                        );
                    }

                    if !self.type_report.imported_signatures.is_empty() {
                        self.render_imported_signatures_section(
                            ui,
                            &self.type_report.imported_signatures,
                            &mut actions.jump_listing,
                        );
                    }

                    if let Some(sp) = &self.type_report.summary_propagation {
                        self.render_summary_propagation_section(ui, sp);
                    }

                    if !self.type_report.excluded_sites.is_empty() {
                        self.render_excluded_section(
                            ui,
                            &self.type_report.excluded_sites,
                            &mut actions.jump_listing,
                        );
                    }

                    self.render_decisions_section(ui, &decisions, &mut actions);
                    ui.add_space(8.);
                });
        });

        if let Some((target, spec)) = actions.prefill {
            self.type_target = target;
            self.type_spec = spec;
        }
        if actions.clear_form {
            self.type_target.clear();
            self.type_spec.clear();
        }
        if actions.save_form {
            let target = self.type_target.trim().to_owned();
            let spec = self.type_spec.trim().to_owned();
            let prev_rev = self.log.revision;
            self.save_at(root, Action::SetTypeDecision { target, spec });
            if self.log.revision != prev_rev {
                self.type_target.clear();
                self.type_spec.clear();
            }
        }
        if let Some((target, spec)) = actions.accept {
            self.save_at(root, Action::SetTypeDecision { target, spec });
        }
        if let Some(target) = actions.reset {
            self.save_at(root, Action::ResetTypeDecision { target });
        }
        if actions.undo {
            self.save_at(root, Action::Undo);
        }
        if let Some(va) = actions.jump_listing {
            self.go(va);
            self.mode = Mode::Listing;
            self.scroll = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::support::preview;
    use super::*;
    use crate::render::render;
    use revium_analysis::Image;
    use revium_project::Manifest;

    fn collect_text(shape: &Shape, out: &mut Vec<String>) {
        match shape {
            Shape::Text(t) => out.push(t.galley.text().to_owned()),
            Shape::Vec(list) => list.iter().for_each(|item| collect_text(item, out)),
            _ => {}
        }
    }

    fn find_text_pos(shape: &Shape, exact: &str) -> Option<Pos2> {
        match shape {
            Shape::Text(t) if t.galley.text() == exact => Some(t.visual_bounding_rect().center()),
            Shape::Vec(list) => list.iter().find_map(|item| find_text_pos(item, exact)),
            _ => None,
        }
    }

    fn render_panel(
        ctx: &Context,
        app: &mut Workbench,
        size: Vec2,
        events: Vec<Event>,
    ) -> FullOutput {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| {
            CentralPanel::default()
                .frame(frame(INK))
                .show(ctx, |ui| app.types_panel(ui));
        })
    }

    fn render_all_scrolled_texts(app: &mut Workbench, size: Vec2) -> Vec<String> {
        let ctx = Context::default();
        theme(&ctx);
        let mut texts = Vec::new();
        for step in 0..8 {
            let events = if step == 0 {
                vec![]
            } else {
                vec![
                    Event::PointerMoved(Pos2::new(size.x * 0.5, size.y * 0.5)),
                    Event::MouseWheel {
                        unit: MouseWheelUnit::Point,
                        delta: vec2(0., -240.),
                        modifiers: Modifiers::NONE,
                    },
                ]
            };
            let out = render_panel(&ctx, app, size, events);
            if step > 0 {
                let settled = render_panel(&ctx, app, size, vec![]);
                for clipped in &settled.shapes {
                    collect_text(&clipped.shape, &mut texts);
                }
            } else {
                for clipped in &out.shapes {
                    collect_text(&clipped.shape, &mut texts);
                }
            }
        }
        texts
    }

    fn click_exact(ctx: &Context, app: &mut Workbench, size: Vec2, exact: &str) {
        let out = render_panel(ctx, app, size, vec![]);
        let pos = out
            .shapes
            .iter()
            .find_map(|clipped| find_text_pos(&clipped.shape, exact))
            .unwrap_or_else(|| panic!("missing text {exact}"));
        let _ = render_panel(ctx, app, size, vec![Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            let _ = render_panel(
                ctx,
                app,
                size,
                vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                }],
            );
        }
    }

    fn test_workbench(bytes: &[u8]) -> Result<(tempfile::TempDir, Workbench)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("types.revium");
        let image = Image::parse(bytes)?;
        let mut wire = Vec::new();
        render(None, bytes, &mut wire)?;
        Project::import(&path, bytes, &Manifest::decode(&wire, bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        Ok((
            dir,
            Workbench::new("Types".into(), db, view, log, image.explain(None)?),
        ))
    }

    fn ambiguous_fixture(pe: bool) -> Vec<u8> {
        let base = if pe { 1 } else { 7 };
        let code = [0x8b, base, 0x8b, 0x50 | base, 0x04, 0x01, 0xd0, 0xc3];
        preview::arithmetic(pe, &code)
    }

    fn conflicting_base_fixture(pe: bool) -> Vec<u8> {
        let (first, second) = if pe { (0xc8, 0xd0) } else { (0xf8, 0xf0) };
        let code = [
            0x85, 0xc0, 0x74, 0x05, 0x49, 0x89, first, 0xeb, 0x03, 0x49, 0x89, second, 0x41, 0x8b,
            0x40, 0x18, 0xc3,
        ];
        preview::arithmetic(pe, &code)
    }

    #[test]
    fn renders_ambiguous_and_conflicting_fixtures_at_normal_and_narrow_viewports() -> Result<()> {
        for pe in [false, true] {
            let (_dir, mut app) = test_workbench(&ambiguous_fixture(pe))?;
            app.mode = Mode::Types;
            assert_eq!(app.type_report.layouts.len(), 1);
            assert!(
                app.type_report.layouts[0]
                    .conflicts
                    .iter()
                    .any(|c| c.kind == "struct_or_array")
            );
            let abi = if pe { "win64" } else { "sysv_amd64" };
            for size in [vec2(900., 600.), vec2(260., 480.)] {
                let texts = render_all_scrolled_texts(&mut app, size);
                for expected in [
                    TYPES_NOTE,
                    "SIGNATURE",
                    "CANDIDATE LAYOUTS",
                    "struct",
                    "array",
                    "count=unknown",
                    "ambiguous",
                    "struct_or_array",
                    "ANALYST DECISIONS",
                ] {
                    assert!(
                        texts.iter().any(|t| t.contains(expected)),
                        "ambiguous(pe={pe}) at {size:?} missing {expected} in {texts:?}"
                    );
                }
                assert!(
                    texts.iter().any(|t| t.contains(abi)),
                    "ambiguous(pe={pe}) at {size:?} missing ABI {abi} in {texts:?}"
                );
            }

            let (_cdir, mut conflict_app) = test_workbench(&conflicting_base_fixture(pe))?;
            conflict_app.mode = Mode::Types;
            assert!(conflict_app.type_report.layouts.is_empty());
            assert!(!conflict_app.type_report.excluded_sites.is_empty());
            for size in [vec2(900., 600.), vec2(260., 480.)] {
                let texts = render_all_scrolled_texts(&mut conflict_app, size);
                for expected in [
                    TYPES_NOTE,
                    "SIGNATURE",
                    "CANDIDATE LAYOUTS",
                    "EXCLUDED SITES",
                    "Conflicting incoming bases",
                    "ANALYST DECISIONS",
                ] {
                    assert!(
                        texts.iter().any(|t| t.contains(expected)),
                        "conflict(pe={pe}) at {size:?} missing {expected} in {texts:?}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn accept_layout_persists_decision_while_retaining_conflict() -> Result<()> {
        let (_dir, mut app) = test_workbench(&ambiguous_fixture(false))?;
        let root = app.graph.root;
        app.mode = Mode::Types;
        let ctx = Context::default();
        theme(&ctx);
        let size = vec2(900., 900.);

        click_exact(&ctx, &mut app, size, "Accept struct");
        assert!(app.error.is_empty());
        assert_eq!(
            app.log.decisions_for_root(root),
            vec![("layout:rdi".into(), "struct".into())]
        );
        assert!(
            app.type_report.layouts[0]
                .conflicts
                .iter()
                .any(|c| c.kind == "struct_or_array"),
            "accepting a layout decision must not erase inferred conflicts"
        );

        // Prefill via Edit button and save via Save button.
        click_exact(&ctx, &mut app, size, "Edit");
        assert_eq!(app.type_target, "field:rdi:+0x0");
        assert_eq!(app.type_spec, "word32");
        click_exact(&ctx, &mut app, size, "Save");
        assert!(app.error.is_empty());
        assert!(app.type_target.is_empty());
        assert!(app.type_spec.is_empty());
        assert_eq!(
            app.log.decisions_for_root(root),
            vec![
                ("field:rdi:+0x0".into(), "word32".into()),
                ("layout:rdi".into(), "struct".into()),
            ]
        );

        // Clicking an evidence site link navigates to Listing.
        let site = app.type_report.layouts[0].fields[0].supporting_sites[0];
        click_exact(&ctx, &mut app, size, &format!("{site:#x}"));
        assert_eq!(app.selected, site);
        assert_eq!(app.mode, Mode::Listing);
        Ok(())
    }

    #[test]
    fn reset_and_undo_restore_previous_analyst_decision() -> Result<()> {
        let (_dir, mut app) = test_workbench(&ambiguous_fixture(false))?;
        let root = app.graph.root;
        app.mode = Mode::Types;
        let ctx = Context::default();
        theme(&ctx);
        let size = vec2(900., 900.);

        click_exact(&ctx, &mut app, size, "Accept struct");
        assert_eq!(
            app.log.decisions_for_root(root),
            vec![("layout:rdi".into(), "struct".into())]
        );

        click_exact(&ctx, &mut app, size, "Accept array");
        assert_eq!(
            app.log.decisions_for_root(root),
            vec![("layout:rdi".into(), "array<word32, stride=4>".into())]
        );

        click_exact(&ctx, &mut app, size, "Undo");
        assert_eq!(
            app.log.decisions_for_root(root),
            vec![("layout:rdi".into(), "struct".into())]
        );

        click_exact(&ctx, &mut app, size, "Reset");
        assert!(app.log.decisions_for_root(root).is_empty());

        click_exact(&ctx, &mut app, size, "Undo");
        assert_eq!(
            app.log.decisions_for_root(root),
            vec![("layout:rdi".into(), "struct".into())]
        );
        Ok(())
    }

    #[test]
    fn apply_region_clears_type_draft_and_recomputes_type_report() -> Result<()> {
        let mut bytes = preview::elf_specimen();
        bytes[0x1100] = 0xc3;
        let image = Image::parse(&bytes)?;
        let (_dir, mut app) = test_workbench(&bytes)?;
        let next = Some(revium_core::Va(0x3ff110));

        // Guard prevents switching when either type_target or type_spec draft is pending.
        app.type_target = "layout:rdi".into();
        app.type_spec = "struct".into();
        assert!(app.apply_region(image.explain(next)?).is_err());
        assert_eq!(app.type_spec, "struct");

        app.type_spec.clear();
        assert!(app.apply_region(image.explain(next)?).is_err());
        assert_eq!(app.type_target, "layout:rdi");

        // Clearing both draft fields allows switching and recomputes the type report.
        app.type_target.clear();
        app.apply_region(image.explain(next)?)?;
        assert!(app.type_target.is_empty());
        assert!(app.type_spec.is_empty());
        assert_eq!(app.graph.root, 0x3ff110);
        assert_eq!(app.type_report.root, 0x3ff110);
        Ok(())
    }
}
