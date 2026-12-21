//! Root-local frame analysis view embedded as a tab in Memory.
//! Keeps ABI assumptions and local frame evidence distinct from verified SSA.
use super::super::*;
use super::clip_text;
use revium_analysis::semantics::FrameEvent;

const ROW_H: f32 = 28.;
const COVERAGE_CAVEAT: &str = "Frame tracking runs separately from verified SSA. It does not prove preserved register values or callee effects.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FrameFilter {
    #[default]
    All,
    Saves,
    Stack,
    Access,
    Calls,
    Issues,
}

impl FrameFilter {
    const ALL: [Self; 6] = [
        Self::All,
        Self::Saves,
        Self::Stack,
        Self::Access,
        Self::Calls,
        Self::Issues,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Saves => "Saves",
            Self::Stack => "Stack",
            Self::Access => "Access",
            Self::Calls => "Calls / exits",
            Self::Issues => "Issues",
        }
    }

    fn matches(self, action: &str) -> bool {
        match self {
            Self::All => true,
            Self::Saves => action == "Save" || action == "Restore",
            Self::Stack => matches!(action, "Allocate" | "Release" | "Establish"),
            Self::Access => action == "Read" || action == "Write",
            Self::Calls => action == "Call" || action == "Return",
            Self::Issues => action == "Unknown",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FrameState {
    filter: FrameFilter,
    query: String,
    selected: Option<usize>,
}

fn fmt_offset(off: i64) -> String {
    if off == 0 {
        "0".into()
    } else {
        format!("{off:+}")
    }
}

fn fmt_opt_offset(off: Option<i64>) -> String {
    off.map_or_else(|| "unknown".into(), fmt_offset)
}

fn action_color(action: &str) -> Color32 {
    match action {
        "Unknown" => GOLD,
        "Save" | "Restore" | "Call" | "Return" => TEAL,
        "Allocate" | "Release" | "Establish" | "Read" | "Write" => PAPER,
        _ => MUTED,
    }
}

fn is_windows_abi(abi: &str) -> bool {
    abi.to_ascii_lowercase().contains("windows")
}

fn alignment_note(abi: &str) -> &'static str {
    if is_windows_abi(abi) {
        "Calls require 16-byte alignment and 32-byte outgoing shadow space."
    } else {
        "Calls require 16-byte alignment. The 128-byte red zone expires at calls."
    }
}

fn call_align_info(before: Option<i64>) -> Option<(&'static str, Color32)> {
    let sp = before?;
    let rem = (sp + 8).rem_euclid(16);
    if rem == 0 {
        Some(("16-byte aligned (mod 16 = 0)", TEAL))
    } else {
        Some(("misaligned at call (mod 16 != 0)", GOLD))
    }
}

fn filter_count(events: &[FrameEvent], filter: FrameFilter) -> usize {
    if filter == FrameFilter::All {
        events.len()
    } else {
        events.iter().filter(|e| filter.matches(&e.action)).count()
    }
}

fn filter_indices(
    events: &[FrameEvent],
    lines: &BTreeMap<u64, Line>,
    state: &FrameState,
) -> Vec<usize> {
    let needle = state.query.trim().to_lowercase();
    events
        .iter()
        .enumerate()
        .filter_map(|(i, ev)| {
            if !state.filter.matches(&ev.action) {
                return None;
            }
            if needle.is_empty() {
                return Some(i);
            }
            let slot = ev.slot.map_or_else(String::new, fmt_offset);
            let save = ev.save.map_or_else(String::new, |va| format!("{va:#x}"));
            let insn = lines.get(&ev.site).map_or("", |l| l.text.as_str());
            let hay = format!(
                "{:#x} {} {} {} {} {} {} {} {}",
                ev.site,
                ev.action,
                fmt_opt_offset(ev.before),
                fmt_opt_offset(ev.after),
                slot,
                ev.register.as_deref().unwrap_or(""),
                save,
                ev.detail,
                insn,
            );
            hay.to_lowercase().contains(&needle).then_some(i)
        })
        .collect()
}

fn resolve_selected(
    events: &[FrameEvent],
    visible: &[usize],
    stored: Option<usize>,
    workbench: u64,
    prefer_wb: bool,
) -> Option<usize> {
    let by_va = || {
        visible
            .iter()
            .copied()
            .find(|&i| events[i].site == workbench)
    };
    let kept = || stored.filter(|&i| visible.contains(&i));
    if prefer_wb {
        by_va().or_else(kept).or_else(|| visible.first().copied())
    } else {
        kept().or_else(by_va).or_else(|| visible.first().copied())
    }
}

fn row_summary(ev: &FrameEvent, wide: bool) -> String {
    let mut parts = Vec::new();
    if let Some(reg) = ev.register.as_deref()
        && (!wide || !ev.detail.starts_with(reg) || ev.save.is_some())
    {
        parts.push(reg.to_owned());
    }
    if let Some(slot) = ev.slot {
        parts.push(format!("slot {}", fmt_offset(slot)));
    }
    if let Some(save) = ev.save {
        parts.push(format!("from {save:#x}"));
    }
    if wide && !ev.detail.is_empty() && ev.save.is_none() {
        parts.push(ev.detail.clone());
    } else if parts.is_empty() && !ev.detail.is_empty() {
        parts.push(clip_text(&ev.detail, 40));
    }
    parts.join(" · ")
}

fn rsp_badge(ev: &FrameEvent) -> String {
    match (ev.before, ev.after) {
        (Some(b), Some(a)) if b != a => format!("rsp {}→{}", fmt_offset(b), fmt_offset(a)),
        (Some(b), _) => format!("rsp {}", fmt_offset(b)),
        (None, Some(a)) => format!("rsp ?→{}", fmt_offset(a)),
        (None, None) => "rsp ?".into(),
    }
}

fn balance_badge(balanced: bool, issues: usize) -> (&'static str, Color32) {
    if issues > 0 {
        ("incomplete", GOLD)
    } else if balanced {
        ("balanced", TEAL)
    } else {
        ("unverified balance", GOLD)
    }
}

fn event_caveat(ev: &FrameEvent, abi: &str) -> (&'static str, Color32) {
    match ev.action.as_str() {
        "Unknown" => (
            "Proof failure at this site. Affected outgoing paths stay unknown. No register or stack value is assumed.",
            GOLD,
        ),
        "Call" if is_windows_abi(abi) => (
            "Calls require 16-byte alignment and 32-byte outgoing shadow space. Callee effects are not proven.",
            MUTED,
        ),
        "Call" => (
            "Calls require 16-byte alignment. The red zone expires at calls. Callee effects are not proven.",
            MUTED,
        ),
        "Save" => (
            "Only confirmed restores appear here. Other paths may remain unresolved.",
            MUTED,
        ),
        "Restore" => (
            "The restore matches a saved slot under the displayed ABI assumptions.",
            MUTED,
        ),
        "Return" => (
            "All modeled frame obligations matched at this return under ABI assumptions.",
            MUTED,
        ),
        _ => (
            "Offsets are relative to the stack pointer at function entry.",
            MUTED,
        ),
    }
}

impl Workbench {
    fn frame_detail(
        &self,
        ui: &mut Ui,
        ev: &FrameEvent,
        jump_listing: &mut Option<u64>,
        select_evidence: &mut Option<u64>,
        select_row: &mut Option<usize>,
    ) {
        let color = action_color(&ev.action);
        ui.horizontal_wrapped(|ui| {
            ui.label(mono("FRAME EVENT", MUTED));
            ui.separator();
            if self.line(ev.site).is_some() {
                if ui
                    .link(mono(format!("{:#x}", ev.site), TEAL))
                    .on_hover_text("Open this instruction in Listing")
                    .clicked()
                {
                    *jump_listing = Some(ev.site);
                }
            } else {
                ui.label(mono(format!("{:#x} (outside graph)", ev.site), GOLD));
            }
            if let Some(line) = self.graph.lines.get(&ev.site) {
                ui.label(mono(line.text.as_str(), PAPER));
            }
            ui.separator();
            ui.label(mono(ev.action.to_uppercase(), color));
        });

        ui.horizontal_wrapped(|ui| {
            ui.label(mono("RSP BEFORE", MUTED));
            ui.label(mono(
                fmt_opt_offset(ev.before),
                if ev.before.is_some() { PAPER } else { GOLD },
            ));
            ui.separator();
            ui.label(mono("RSP AFTER", MUTED));
            ui.label(mono(
                fmt_opt_offset(ev.after),
                if ev.after.is_some() { PAPER } else { GOLD },
            ));
            if let (Some(b), Some(a)) = (ev.before, ev.after)
                && a != b
            {
                ui.separator();
                ui.label(mono("DELTA", MUTED));
                ui.label(mono(format!("{:+} B", a - b), PAPER));
            }
            if let Some(slot) = ev.slot {
                ui.separator();
                ui.label(mono("SLOT", MUTED));
                ui.label(mono(format!("{} (entry rsp)", fmt_offset(slot)), TEAL));
            }
            if let Some(reg) = ev.register.as_deref() {
                ui.separator();
                ui.label(mono("REGISTER", MUTED));
                ui.label(mono(reg, PAPER));
            }
        });

        if ev.action == "Call" {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("CALL ALIGN", MUTED));
                if let Some((label, align_color)) = call_align_info(ev.before) {
                    ui.label(mono(label, align_color));
                } else {
                    ui.label(mono("unknown (entry RSP offset unavailable)", GOLD));
                }
                if is_windows_abi(&self.frame.abi) {
                    ui.separator();
                    ui.label(mono("SHADOW", MUTED));
                    let shadow_ok = ev.before.is_some_and(|sp| sp <= -32);
                    ui.label(mono(
                        if shadow_ok {
                            "32 B reserved (ABI check)"
                        } else {
                            "unverified or missing"
                        },
                        if shadow_ok { TEAL } else { GOLD },
                    ));
                }
            });
        }

        if let Some(save_va) = ev.save {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("SAVE SOURCE", MUTED));
                if self.line(save_va).is_some() {
                    if ui
                        .link(mono(format!("{save_va:#x}"), TEAL))
                        .on_hover_text("Open matching save instruction in Listing")
                        .clicked()
                    {
                        *jump_listing = Some(save_va);
                    }
                } else {
                    ui.label(mono(format!("{save_va:#x} (outside graph)"), GOLD));
                }
                if let Some(line) = self.graph.lines.get(&save_va) {
                    ui.label(mono(line.text.as_str(), PAPER));
                }
                if let Some(save_idx) = self
                    .frame
                    .events
                    .iter()
                    .position(|other| other.site == save_va && other.action == "Save")
                    && ui
                        .button(mono("Show save row", TEAL))
                        .on_hover_text("Select the matching save event in the Frame list")
                        .clicked()
                {
                    *select_row = Some(save_idx);
                }
            });
        } else if ev.action == "Save" {
            let restores: Vec<(usize, u64)> = self
                .frame
                .events
                .iter()
                .enumerate()
                .filter_map(|(i, other)| {
                    (other.action == "Restore" && other.save == Some(ev.site))
                        .then_some((i, other.site))
                })
                .collect();
            if !restores.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("RESTORED AT", MUTED));
                    for (r_idx, r_va) in restores {
                        if self.line(r_va).is_some() {
                            if ui
                                .link(mono(format!("{r_va:#x}"), TEAL))
                                .on_hover_text("Open matching restore instruction in Listing")
                                .clicked()
                            {
                                *jump_listing = Some(r_va);
                            }
                        } else {
                            ui.label(mono(format!("{r_va:#x}"), MUTED));
                        }
                        if ui
                            .button(mono("row", MUTED))
                            .on_hover_text("Select this restore event in the Frame list")
                            .clicked()
                        {
                            *select_row = Some(r_idx);
                        }
                    }
                });
            }
        }

        if !ev.detail.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("DETAIL", MUTED));
                ui.label(mono(ev.detail.as_str(), PAPER));
            });
        }

        let (caveat, caveat_color) = event_caveat(ev, &self.frame.abi);
        ui.colored_label(caveat_color, caveat);

        let saved_label = self.log.labels.get(&ev.site).map(String::as_str);
        let saved_field = self.log.fields.get(&ev.site).map(String::as_str);
        if saved_label.is_some() || saved_field.is_some() {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("ANALYST DECISION", TEAL));
                if let Some(label) = saved_label {
                    ui.label(mono(format!("label: {label}"), PAPER));
                }
                if let Some(note) = saved_field {
                    ui.label(mono(format!("field: {note}"), PAPER));
                }
            });
        }
        if self.selected == ev.site && self.has_field_draft() {
            ui.colored_label(GOLD, format!("Unsaved field draft · {}", self.field));
        }
        if self.selected != ev.site {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(mono("Select site for Evidence", TEAL))
                    .on_hover_text("Select this instruction site for Evidence")
                    .clicked()
                {
                    *select_evidence = Some(ev.site);
                }
            });
        }
    }

    pub(super) fn frame_panel(&mut self, ui: &mut Ui) {
        let state_id = Id::new(("memory-frame-state", &self.view.id, self.graph.root));
        let mut state = ui
            .ctx()
            .data(|d| d.get_temp::<FrameState>(state_id).unwrap_or_default());

        let issues = filter_count(&self.frame.events, FrameFilter::Issues);
        let (bal_label, bal_color) = balance_badge(self.frame.balanced, issues);
        let abi_display = if self.frame.abi.is_empty() {
            "unspecified ABI"
        } else {
            self.frame.abi.as_str()
        };

        let compact = ui.available_width() < 420.;
        Frame::new()
            .fill(PANEL)
            .inner_margin(Margin::symmetric(10, 6))
            .corner_radius(4.)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("ABI", MUTED));
                    ui.label(mono(abi_display, PAPER));
                    ui.separator();
                    ui.label(mono(bal_label, bal_color));
                    ui.separator();
                    ui.label(mono(
                        format!(
                            "{} events · {} issues",
                            self.frame.events.len(),
                            issues
                        ),
                        if issues > 0 { GOLD } else { MUTED },
                    ));
                });
                if compact {
                    let short_align = if is_windows_abi(abi_display) {
                        "16B call align, 32B shadow (ABI). Local evidence only."
                    } else {
                        "16B call align, red zone expires (ABI). Local evidence only."
                    };
                    ui.colored_label(MUTED, short_align).on_hover_text(format!(
                        "{}\n{COVERAGE_CAVEAT}",
                        alignment_note(abi_display)
                    ));
                } else {
                    ui.colored_label(MUTED, alignment_note(abi_display));
                    ui.colored_label(MUTED, COVERAGE_CAVEAT);
                }
                if issues > 0 {
                    ui.colored_label(
                        GOLD,
                        format!(
                            "Frame checks stopped at {issues} site(s). Affected paths stay unknown."
                        ),
                    );
                } else if !self.frame.balanced {
                    ui.colored_label(
                        GOLD,
                        "Frame balance is not proven across all reachable exits (no supported return or incomplete exit).",
                    );
                }
            });

        ui.add_space(4.);
        ui.horizontal_wrapped(|ui| {
            for filter in FrameFilter::ALL {
                let count = filter_count(&self.frame.events, filter);
                let active = state.filter == filter;
                let tint = if filter == FrameFilter::Issues && count > 0 {
                    GOLD
                } else if active {
                    TEAL
                } else if count == 0 && filter != FrameFilter::All {
                    MUTED
                } else {
                    PAPER
                };
                if ui
                    .selectable_label(active, mono(format!("{} ({count})", filter.label()), tint))
                    .clicked()
                {
                    state.filter = filter;
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            let input_w = (ui.available_width() - 90.).clamp(120., 260.);
            ui.add(
                TextEdit::singleline(&mut state.query)
                    .id(Id::new((
                        "memory-frame-filter",
                        &self.view.id,
                        self.graph.root,
                    )))
                    .hint_text("Find address, register or slot")
                    .desired_width(input_w),
            );
            if (state.filter != FrameFilter::All || !state.query.is_empty())
                && ui.button("Clear").clicked()
            {
                state.filter = FrameFilter::All;
                state.query.clear();
            }
        });
        ui.colored_label(
            MUTED,
            "Offsets are in bytes from RSP at entry. Select an address to open Listing.",
        );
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

        let visible = filter_indices(&self.frame.events, &self.graph.lines, &state);
        if self.frame.events.is_empty() || visible.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    MUTED,
                    if self.frame.events.is_empty() {
                        "No frame events observed in this region."
                    } else {
                        "No frame events match this filter."
                    },
                );
                if !self.frame.events.is_empty() && ui.button("Show all").clicked() {
                    state.filter = FrameFilter::All;
                    state.query.clear();
                }
            });
            ui.ctx().data_mut(|d| d.insert_temp(state_id, state));
            return;
        }

        let active_idx = resolve_selected(
            &self.frame.events,
            &visible,
            state.selected,
            self.selected,
            self.scroll,
        );
        let (mut select_row, mut select_evidence, mut jump_listing) = (None, None, None);
        let avail_w = ui.available_width().max(240.);
        let avail_h = ui.available_height().max(120.);
        let stride = ROW_H + ui.spacing().item_spacing.y;
        let list_frac = if avail_w < 420. { 0.30 } else { 0.48 };
        let list_h = (stride * visible.len() as f32 + 4.)
            .clamp(ROW_H + 6., (avail_h * list_frac).max(ROW_H + 6.));
        let detail_h = (avail_h - list_h - 8.).max(64.);

        ui.allocate_ui(vec2(avail_w, list_h), |ui| {
            ui.set_max_height(list_h);
            let mut scroll = ScrollArea::vertical()
                .id_salt((
                    "memory-frame-list",
                    &self.view.id,
                    self.graph.root,
                    state.filter as u8,
                ))
                .auto_shrink([false, false]);
            if self.scroll
                && let Some(pos) = active_idx.and_then(|idx| visible.iter().position(|&i| i == idx))
            {
                let limit = (visible.len() as f32 * stride - list_h).max(0.);
                scroll = scroll
                    .vertical_scroll_offset((pos as f32 * stride - list_h / 2.).clamp(0., limit));
            }
            let row_w = ui.available_width().max(220.);
            scroll.show_rows(ui, ROW_H, visible.len(), |ui, range| {
                for pos in range {
                    let idx = visible[pos];
                    let ev = &self.frame.events[idx];
                    let active = active_idx == Some(idx);
                    let color = action_color(&ev.action);
                    let fill = if active {
                        ACTIVE
                    } else if pos % 2 == 1 {
                        PANEL
                    } else {
                        INK
                    };
                    let framed = Frame::new()
                        .fill(fill)
                        .inner_margin(Margin::symmetric(8, 3))
                        .corner_radius(3.)
                        .show(ui, |ui| {
                            let inner_w = (row_w - 16.).max(200.);
                            let wide = inner_w >= 540.;
                            ui.allocate_ui_with_layout(
                                vec2(inner_w, 22.),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_size(vec2(inner_w, 22.));
                                    ui.add_space(4.);
                                    if self.line(ev.site).is_some() {
                                        if ui
                                            .link(mono(format!("{:#x}", ev.site), TEAL))
                                            .on_hover_text("Open this instruction in Listing")
                                            .clicked()
                                        {
                                            jump_listing = Some(ev.site);
                                        }
                                    } else {
                                        ui.label(mono(format!("{:#x}", ev.site), GOLD))
                                            .on_hover_text("Site is outside the current graph");
                                    }
                                    ui.label(mono(&ev.action, color));
                                    if inner_w >= 460. {
                                        ui.label(mono(rsp_badge(ev), MUTED));
                                    }
                                    let summary = row_summary(ev, wide);
                                    let mut hover = format!(
                                        "{:#x}  {}\nRSP: {} -> {}",
                                        ev.site,
                                        ev.action,
                                        fmt_opt_offset(ev.before),
                                        fmt_opt_offset(ev.after),
                                    );
                                    if let Some(slot) = ev.slot {
                                        hover.push_str(&format!(
                                            "\nSlot: {} (entry rsp)",
                                            fmt_offset(slot)
                                        ));
                                    }
                                    if let Some(reg) = ev.register.as_deref() {
                                        hover.push_str(&format!("\nRegister: {reg}"));
                                    }
                                    if let Some(save) = ev.save {
                                        hover.push_str(&format!("\nSave source: {save:#x}"));
                                    }
                                    if !ev.detail.is_empty() {
                                        hover.push_str(&format!("\nDetail: {}", ev.detail));
                                    }
                                    if let Some(line) = self.graph.lines.get(&ev.site) {
                                        hover.push_str(&format!("\nInstruction: {}", line.text));
                                    }
                                    let label_text = if summary.is_empty() {
                                        ev.action.clone()
                                    } else {
                                        summary
                                    };
                                    let resp = ui
                                        .add(
                                            Button::selectable(active, mono(label_text, PAPER))
                                                .truncate(),
                                        )
                                        .on_hover_text(hover);
                                    if resp.double_clicked() && self.line(ev.site).is_some() {
                                        jump_listing = Some(ev.site);
                                    } else if resp.clicked() {
                                        select_row = Some(idx);
                                    }
                                },
                            );
                        });
                    let rect = framed.response.rect;
                    ui.painter().line_segment(
                        [
                            rect.left_top() + vec2(2., 2.),
                            rect.left_bottom() + vec2(2., -2.),
                        ],
                        Stroke::new(if active { 4.0_f32 } else { 2.0_f32 }, color),
                    );
                }
            });
        });

        ui.add_space(4.);
        let mut detail_select_row = None;
        if let Some(idx) = active_idx {
            let ev = &self.frame.events[idx];
            ui.allocate_ui(vec2(avail_w, detail_h), |ui| {
                ui.set_max_height(detail_h);
                Frame::new()
                    .fill(PANEL)
                    .inner_margin(Margin::symmetric(12, 8))
                    .corner_radius(4.)
                    .show(ui, |ui| {
                        ui.set_min_width((avail_w - 24.).max(200.));
                        ScrollArea::vertical()
                            .id_salt((
                                "memory-frame-detail",
                                &self.view.id,
                                self.graph.root,
                                ev.site,
                                idx,
                            ))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                self.frame_detail(
                                    ui,
                                    ev,
                                    &mut jump_listing,
                                    &mut select_evidence,
                                    &mut detail_select_row,
                                );
                            });
                    });
            });
        }

        if let Some(idx) = detail_select_row {
            if !visible.contains(&idx) {
                state.filter = FrameFilter::All;
                state.query.clear();
            }
            select_row = Some(idx);
        }
        let selected_site = select_row.map(|idx| self.frame.events[idx].site);
        let active_matches_selected =
            active_idx.is_some_and(|idx| self.frame.events[idx].site == self.selected);
        if let Some(idx) = select_row {
            state.selected = Some(idx);
            if let Some(va) = selected_site
                && !self.has_draft()
            {
                self.go(va);
            }
        } else if self.scroll && active_matches_selected {
            state.selected = active_idx;
        }
        ui.ctx().data_mut(|d| d.insert_temp(state_id, state));

        if let Some(va) = jump_listing.or(select_evidence) {
            if va != self.selected && self.has_draft() {
                self.error = "Save or clear the draft before changing selection".into();
            } else {
                self.go(va);
                if jump_listing.is_some() {
                    self.mode = Mode::Listing;
                    self.scroll = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::support::preview;
    use super::super::tests::{click_exact, render_texts, test_workbench};
    use super::*;
    use revium_analysis::semantics::FrameAnalysis;

    fn synthetic_event(
        site: u64,
        action: &str,
        (before, after): (Option<i64>, Option<i64>),
        slot: Option<i64>,
        register: Option<&str>,
        save: Option<u64>,
        detail: &str,
    ) -> FrameEvent {
        FrameEvent {
            site,
            action: action.into(),
            before,
            after,
            slot,
            register: register.map(Into::into),
            save,
            detail: detail.into(),
        }
    }

    fn open_frame_tab(ctx: &Context, app: &mut Workbench, size: Vec2) -> Vec<String> {
        let initial = render_texts(ctx, app, size);
        let tab_text = initial
            .iter()
            .find(|t| t.starts_with("Frame ("))
            .cloned()
            .expect("missing Frame tab toggle");
        click_exact(ctx, app, size, &tab_text);
        render_texts(ctx, app, size)
    }

    #[test]
    fn offset_alignment_and_caveat_helpers_stay_honest() {
        assert_eq!(fmt_offset(0), "0");
        assert_eq!(fmt_offset(-8), "-8");
        assert_eq!(fmt_offset(40), "+40");
        assert_eq!(fmt_opt_offset(None), "unknown");

        assert_eq!(call_align_info(Some(-8)).map(|x| x.1), Some(TEAL));
        assert_eq!(call_align_info(Some(-40)).map(|x| x.1), Some(TEAL));
        assert_eq!(call_align_info(Some(-16)).map(|x| x.1), Some(GOLD));
        assert_eq!(call_align_info(None), None);

        assert_eq!(balance_badge(true, 0), ("balanced", TEAL));
        assert_eq!(balance_badge(true, 1), ("incomplete", GOLD));
        assert_eq!(balance_badge(false, 0), ("unverified balance", GOLD));

        assert!(alignment_note("Windows x64").contains("32-byte outgoing shadow space"));
        assert!(alignment_note("System V AMD64").contains("red zone"));
        assert!(COVERAGE_CAVEAT.contains("verified SSA"));
        assert!(COVERAGE_CAVEAT.contains("does not prove preserved register values"));

        let unk = synthetic_event(
            0x1000,
            "Unknown",
            (Some(-8), None),
            None,
            None,
            None,
            "Mismatched restore",
        );
        let (msg, color) = event_caveat(&unk, "System V AMD64");
        assert_eq!(color, GOLD);
        assert!(msg.contains("No register or stack value is assumed"));
    }

    #[test]
    fn filters_handle_all_actions_and_unknown_future_labels() {
        let events = vec![
            synthetic_event(
                0x1000,
                "Save",
                (Some(0), Some(-8)),
                Some(-8),
                Some("rbp"),
                None,
                "rbp · 8 bytes",
            ),
            synthetic_event(
                0x1004,
                "Establish",
                (Some(-8), Some(-8)),
                None,
                Some("rbp"),
                None,
                "rbp = entry rsp -8",
            ),
            synthetic_event(
                0x1007,
                "Allocate",
                (Some(-8), Some(-24)),
                None,
                None,
                None,
                "16 bytes",
            ),
            synthetic_event(
                0x100b,
                "Write",
                (Some(-24), Some(-24)),
                Some(-12),
                None,
                None,
                "frame · 4 bytes",
            ),
            synthetic_event(
                0x100e,
                "Read",
                (Some(-24), Some(-24)),
                Some(-12),
                None,
                None,
                "frame · 4 bytes",
            ),
            synthetic_event(
                0x1011,
                "Call",
                (Some(-24), Some(-24)),
                None,
                None,
                None,
                "16-byte aligned",
            ),
            synthetic_event(
                0x1016,
                "Release",
                (Some(-24), Some(-8)),
                None,
                None,
                None,
                "8 bytes",
            ),
            synthetic_event(
                0x101a,
                "Restore",
                (Some(-8), Some(0)),
                Some(-8),
                Some("rbp"),
                Some(0x1000),
                "rbp from save at 0x1000",
            ),
            synthetic_event(
                0x101b,
                "Return",
                (Some(0), Some(0)),
                None,
                None,
                None,
                "Entry rsp restored",
            ),
            synthetic_event(
                0x1020,
                "Unknown",
                (Some(-8), None),
                None,
                None,
                None,
                "Unbalanced stack",
            ),
            synthetic_event(
                0x1024,
                "Probe",
                (Some(0), Some(0)),
                None,
                None,
                None,
                "custom event",
            ),
        ];
        let lines = BTreeMap::new();
        assert_eq!(filter_count(&events, FrameFilter::All), 11);
        assert_eq!(filter_count(&events, FrameFilter::Saves), 2);
        assert_eq!(filter_count(&events, FrameFilter::Stack), 3);
        assert_eq!(filter_count(&events, FrameFilter::Access), 2);
        assert_eq!(filter_count(&events, FrameFilter::Calls), 2);
        assert_eq!(filter_count(&events, FrameFilter::Issues), 1);

        let by_save = filter_indices(
            &events,
            &lines,
            &FrameState {
                filter: FrameFilter::Saves,
                query: "0x1000".into(),
                selected: None,
            },
        );
        assert_eq!(by_save, vec![0, 7]);
        let by_slot = filter_indices(
            &events,
            &lines,
            &FrameState {
                filter: FrameFilter::Access,
                query: "-12".into(),
                selected: None,
            },
        );
        assert_eq!(by_slot, vec![3, 4]);
        let by_custom = filter_indices(
            &events,
            &lines,
            &FrameState {
                filter: FrameFilter::All,
                query: "probe".into(),
                selected: None,
            },
        );
        assert_eq!(by_custom, vec![10]);
        assert_eq!(resolve_selected(&events, &[], Some(0), 0x1000, false), None);
    }

    #[test]
    fn frame_fixture_renders_abi_offsets_and_restore_to_save_link() -> Result<()> {
        for pe in [false, true] {
            let ctx = Context::default();
            theme(&ctx);
            let (_dir, mut app) = test_workbench(&preview::frame(pe))?;
            let expected_abi = if pe { "Windows x64" } else { "System V AMD64" };
            assert_eq!(app.frame.abi, expected_abi);
            assert!(app.frame.balanced);

            let restore = app
                .frame
                .events
                .iter()
                .find(|e| e.action == "Restore")
                .cloned()
                .expect("expected Restore event in preview::frame");
            let save_va = restore.save.expect("expected matching save VA on Restore");
            assert_ne!(restore.site, save_va);

            app.go(restore.site);
            app.mode = Mode::Memory;
            app.scroll = true;
            let texts = open_frame_tab(&ctx, &mut app, vec2(900., 620.));
            assert!(texts.iter().any(|t| t.contains(expected_abi)));
            assert!(texts.iter().any(|t| t.contains("balanced")));
            assert!(texts.iter().any(|t| t.contains("SAVE SOURCE")));
            assert!(
                texts
                    .iter()
                    .any(|t| t.contains("does not prove preserved register values"))
            );
            assert!(texts.iter().any(|t| t.contains("entry rsp")));

            // Narrow layout remains legible and retains ABI + caveat + save link.
            let narrow = render_texts(&ctx, &mut app, vec2(280., 560.));
            assert!(narrow.iter().any(|t| t.contains(expected_abi)));
            assert!(narrow.iter().any(|t| t.contains("SAVE SOURCE")));

            // Draft guard blocks jumping from Restore -> Save.
            app.scroll = false;
            app.field = "unsaved_frame_note".into();
            click_exact(&ctx, &mut app, vec2(900., 620.), &format!("{save_va:#x}"));
            assert_eq!(app.selected, restore.site);
            assert_eq!(app.field, "unsaved_frame_note");
            assert_eq!(app.mode, Mode::Memory);
            assert!(app.error.contains("draft"));

            // Once cleared, clicking the save source link opens Listing at save_va.
            app.field.clear();
            app.error.clear();
            click_exact(&ctx, &mut app, vec2(900., 620.), &format!("{save_va:#x}"));
            assert_eq!(app.selected, save_va);
            assert_eq!(app.mode, Mode::Listing);
            assert!(app.scroll);
        }
        Ok(())
    }

    #[test]
    fn frame_call_fixture_shows_alignment_and_abi_assumptions() -> Result<()> {
        for pe in [false, true] {
            let ctx = Context::default();
            theme(&ctx);
            let (_dir, mut app) = test_workbench(&preview::frame_call(pe))?;
            let call = app
                .frame
                .events
                .iter()
                .find(|e| e.action == "Call")
                .cloned()
                .expect("expected Call event in preview::frame_call");
            app.go(call.site);
            app.scroll = true;
            let texts = open_frame_tab(&ctx, &mut app, vec2(900., 620.));
            assert!(texts.iter().any(|t| t.contains("CALL ALIGN")));
            assert!(texts.iter().any(|t| t.contains("16-byte aligned")));
            if pe {
                assert!(texts.iter().any(|t| t.contains("SHADOW")));
                assert!(texts.iter().any(|t| t.contains("32 B reserved")));
            } else {
                assert!(texts.iter().any(|t| t.contains("red zone")));
            }
        }
        Ok(())
    }

    #[test]
    fn issues_empty_crowded_and_region_reset_behave_cleanly() -> Result<()> {
        let (_dir, mut app) = test_workbench(&preview::frame(false))?;
        let ctx = Context::default();
        theme(&ctx);

        // Synthetic unbalanced frame with Unknown proof failure.
        app.frame = FrameAnalysis {
            abi: "System V AMD64".into(),
            balanced: false,
            events: vec![synthetic_event(
                0xdead,
                "Unknown",
                (Some(-8), None),
                None,
                None,
                None,
                "Conflicting incoming frame states",
            )],
        };
        let issue_texts = open_frame_tab(&ctx, &mut app, vec2(780., 520.));
        assert!(issue_texts.iter().any(|t| t.contains("Frame (1, 1 issue)")));
        assert!(issue_texts.iter().any(|t| t.contains("incomplete")));
        assert!(
            issue_texts
                .iter()
                .any(|t| t.contains("Frame checks stopped"))
        );
        assert!(issue_texts.iter().any(|t| t.contains("outside graph")));

        // Region change (different root) resets tab back to Accesses.
        let original_root = app.graph.root;
        app.graph.root = original_root + 0x100;
        let reset_texts = render_texts(&ctx, &mut app, vec2(780., 520.));
        assert!(!reset_texts.iter().any(|t| t.contains("FRAME EVENT")));
        app.graph.root = original_root;

        // Empty frame events.
        app.frame = FrameAnalysis {
            abi: "Windows x64".into(),
            balanced: false,
            events: Vec::new(),
        };
        let empty = render_texts(&ctx, &mut app, vec2(600., 420.));
        assert!(empty.iter().any(|t| t.contains("No frame events observed")));
        assert!(empty.iter().any(|t| t.contains("unverified balance")));

        // Many synthetic rows in narrow viewport.
        app.frame.events = (0..320u64)
            .map(|i| {
                let is_restore = i % 4 == 3;
                synthetic_event(
                    0x2000 + i * 4,
                    if is_restore { "Restore" } else { "Save" },
                    (Some(-(i as i64 * 8)), Some(-((i + 1) as i64 * 8))),
                    Some(-((i + 1) as i64 * 8)),
                    Some("rbx"),
                    is_restore.then(|| 0x2000 + (i - 1) * 4),
                    "synthetic frame row",
                )
            })
            .collect();
        let crowded = render_texts(&ctx, &mut app, vec2(300., 360.));
        assert!(crowded.iter().any(|t| t.contains("All (320)")));
        Ok(())
    }

    #[test]
    fn show_save_row_clears_filter_when_save_is_hidden() -> Result<()> {
        let (_dir, mut app) = test_workbench(&preview::frame(false))?;
        let ctx = Context::default();
        theme(&ctx);

        let restore = app
            .frame
            .events
            .iter()
            .find(|e| e.action == "Restore")
            .cloned()
            .expect("expected Restore event");
        let save_va = restore.save.expect("expected save source");

        app.go(restore.site);
        app.scroll = true;
        let _ = open_frame_tab(&ctx, &mut app, vec2(900., 620.));
        // Hide the Save row by filtering to Restore-only query.
        let state_id = Id::new(("memory-frame-state", &app.view.id, app.graph.root));
        ctx.data_mut(|d| {
            d.insert_temp(
                state_id,
                FrameState {
                    filter: FrameFilter::Saves,
                    query: format!("{:#x}", restore.site),
                    selected: None,
                },
            );
        });
        let filtered = render_texts(&ctx, &mut app, vec2(900., 620.));
        assert!(filtered.iter().any(|t| t == "Show save row"));
        click_exact(&ctx, &mut app, vec2(900., 620.), "Show save row");
        let after = ctx.data(|d| d.get_temp::<FrameState>(state_id).unwrap_or_default());
        assert_eq!(after.filter, FrameFilter::All);
        assert!(after.query.is_empty());
        assert_eq!(app.selected, save_va);
        Ok(())
    }
}
