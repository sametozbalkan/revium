//! Dedicated memory-access view. Keeps analyst annotations distinct from observations.
use super::*;
use revium_analysis::semantics::{BaseFlow, MemoryAccess, address_parts};
mod address;
mod frames;
mod objects;

const ROW_H: f32 = 28.;
const MAX_BASE_FLOW_LINKS: usize = 6;
const BASE_FLOW_NOTE: &str = "Entry register identity only. No pointer or alias claim.";

const BASE_FLOW_COPIES_TIP: &str =
    "Contributing copy sites before this instruction (may include multiple paths).";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum MemoryTab {
    #[default]
    Accesses,
    Frame,
    Objects,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum KindFilter {
    #[default]
    All,
    Field,
    Stack,
    Table,
    Static,
    Decoded,
}

impl KindFilter {
    const ALL: [Self; 6] = [
        Self::All,
        Self::Field,
        Self::Stack,
        Self::Table,
        Self::Static,
        Self::Decoded,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Field => "Field",
            Self::Stack => "Stack",
            Self::Table => "Table",
            Self::Static => "Static",
            Self::Decoded => "Decoded",
        }
    }
    fn matches(self, kind: &str) -> bool {
        self == Self::All || kind.eq_ignore_ascii_case(self.label())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct MemoryState {
    kind: KindFilter,
    query: String,
    annotated_only: bool,
    selected: Option<usize>,
}

fn width_label(bits: u32, signed: bool) -> String {
    if signed {
        format!("{bits}-bit signed")
    } else {
        format!("{bits}-bit")
    }
}

fn is_read_write(action: &str) -> bool {
    action.eq_ignore_ascii_case("ReadWrite")
}

fn action_label(action: &str) -> &str {
    if is_read_write(action) {
        "Read/Write"
    } else {
        action
    }
}

fn action_extra_terms(action: &str) -> &'static str {
    if is_read_write(action) {
        "Read/Write read write read-write read-modify-write"
    } else {
        ""
    }
}

fn status_info(verified: bool) -> (&'static str, Color32, &'static str) {
    if verified {
        (
            "closed flow",
            TEAL,
            "Closed flow checks register and stack propagation here. Pointer targets are not proven.",
        )
    } else {
        (
            "unverified",
            GOLD,
            "Cross-block flow is unverified. Pointer targets are not proven.",
        )
    }
}

fn detail_note(row: &MemoryAccess) -> &'static str {
    if row.kind == "Table" {
        "The index and the complete table range were checked against the input file."
    } else if !row.verified && is_read_write(&row.action) {
        "Read-modify-write update is unverified. Cross-block flow and pointer targets are not proven."
    } else {
        status_info(row.verified).2
    }
}

fn clip_text(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn kind_count(rows: &[MemoryAccess], kind: KindFilter) -> usize {
    if kind == KindFilter::All {
        rows.len()
    } else {
        rows.iter().filter(|r| kind.matches(&r.kind)).count()
    }
}

fn filter_indices(
    rows: &[MemoryAccess],
    fields: &BTreeMap<u64, String>,
    state: &MemoryState,
) -> Vec<usize> {
    let needle = state.query.trim().to_lowercase();
    rows.iter()
        .enumerate()
        .filter_map(|(i, row)| {
            let note = fields.get(&row.site).map(String::as_str);
            if !state.kind.matches(&row.kind) || (state.annotated_only && note.is_none()) {
                return None;
            }
            if needle.is_empty() {
                return Some(i);
            }
            let data = row.data.map_or_else(String::new, |va| format!("{va:#x}"));
            let hay = format!(
                "{:#x} {} {} {} {} {} {} {} {} {} {}",
                row.site,
                row.kind,
                row.action,
                action_extra_terms(&row.action),
                width_label(row.bits, row.signed),
                row.location,
                row.detail,
                data,
                status_info(row.verified).0,
                if row.verified { "" } else { "local only" },
                note.unwrap_or(""),
            );
            hay.to_lowercase().contains(&needle).then_some(i)
        })
        .collect()
}

fn resolve_selected(
    rows: &[MemoryAccess],
    visible: &[usize],
    stored: Option<usize>,
    workbench: u64,
    prefer_wb: bool,
) -> Option<usize> {
    let by_va = || visible.iter().copied().find(|&i| rows[i].site == workbench);
    let kept = || stored.filter(|&i| visible.contains(&i));
    if prefer_wb {
        by_va().or_else(kept).or_else(|| visible.first().copied())
    } else {
        kept().or_else(by_va).or_else(|| visible.first().copied())
    }
}

impl Workbench {
    fn render_base_flow_link(&self, ui: &mut Ui, va: u64, jump_listing: &mut Option<u64>) {
        if let Some(line) = self.graph.lines.get(&va)
            && ui
                .link(mono(format!("{va:#x}"), TEAL))
                .on_hover_text(format!("Open in Listing\n{}", line.text))
                .clicked()
        {
            *jump_listing = Some(va);
        }
    }

    fn render_base_flow(&self, ui: &mut Ui, flow: &BaseFlow, jump_listing: &mut Option<u64>) {
        let (color, tip) = match flow.status.as_str() {
            "Modeled" => (TEAL, "Instruction modeled locally."),
            "Deferred" => (GOLD, "Effect awaits validation of the enclosing flow."),
            "Opaque" => (GOLD, "Instruction semantics are unresolved."),
            _ => (MUTED, "Instruction follows an earlier stop in this block."),
        };
        let narrow = ui.available_width() < 540.;
        let body = |ui: &mut Ui| {
            ui.spacing_mut().item_spacing = vec2(5., 2.);
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("BASE FLOW", MUTED))
                    .on_hover_text(BASE_FLOW_NOTE);
                ui.label(mono(flow.status.to_uppercase(), color))
                    .on_hover_text(tip);
                if let Some(origin) = &flow.origin {
                    ui.label(mono(format!("Entry {origin}"), PAPER))
                        .on_hover_text(BASE_FLOW_NOTE);
                }
            });
            if let (Some(site), Some(reason)) = (flow.stop_site, &flow.stop) {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("STOP", GOLD));
                    self.render_base_flow_link(ui, site, jump_listing);
                    ui.label(reason);
                });
            } else if !flow.copies.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("COPIES", MUTED))
                        .on_hover_text(BASE_FLOW_COPIES_TIP);
                    for &site in flow.copies.iter().take(MAX_BASE_FLOW_LINKS) {
                        self.render_base_flow_link(ui, site, jump_listing);
                    }
                    if flow.copies.len() > MAX_BASE_FLOW_LINKS {
                        ui.label(mono(
                            format!("+{} more", flow.copies.len() - MAX_BASE_FLOW_LINKS),
                            MUTED,
                        ))
                        .on_hover_text("The complete list is available in memory --json.");
                    }
                });
            }
            if !narrow && flow.origin.is_some() {
                ui.label(RichText::new(BASE_FLOW_NOTE).size(11.).color(MUTED));
            }
        };
        if narrow {
            ui.scope(body);
        } else {
            let border = if flow.stop.is_some() {
                Color32::from_rgb(96, 82, 54)
            } else {
                ACTIVE
            };
            Frame::new()
                .fill(INK)
                .stroke(Stroke::new(1_f32, border))
                .corner_radius(4.)
                .inner_margin(Margin::symmetric(9, 5))
                .show(ui, body);
        }
    }

    fn has_field_draft(&self) -> bool {
        self.field
            != self
                .log
                .fields
                .get(&self.selected)
                .map_or("", String::as_str)
    }

    fn has_draft(&self) -> bool {
        self.editor
            != self
                .log
                .labels
                .get(&self.selected)
                .map_or("", String::as_str)
            || self.has_field_draft()
    }

    fn memory_detail(
        &self,
        ui: &mut Ui,
        row: &MemoryAccess,
        jump_listing: &mut Option<u64>,
        select_evidence: &mut Option<u64>,
    ) {
        let (tag, color, _) = status_info(row.verified);
        let note_text = detail_note(row);
        let narrow = ui.available_width() <= 350.;
        ui.horizontal_wrapped(|ui| {
            if !narrow {
                ui.label(mono("OBSERVATION", MUTED));
                ui.separator();
            }
            if ui
                .link(mono(format!("{:#x}", row.site), TEAL))
                .on_hover_text("Open this site in Listing")
                .clicked()
            {
                *jump_listing = Some(row.site);
            }
            if !narrow && let Some(line) = self.graph.lines.get(&row.site) {
                ui.label(mono(line.text.as_str(), PAPER));
            }
            ui.separator();
            ui.label(mono(tag.to_uppercase(), color))
                .on_hover_text(note_text);
        });
        let action = action_label(&row.action);
        let line = self.graph.lines.get(&row.site);
        let show_location = line.is_none_or(|l| l.text != row.location);
        ui.horizontal_wrapped(|ui| {
            ui.label(mono("ACCESS", MUTED));
            let access = ui.label(mono(
                format!(
                    "{} {}  ·  {}",
                    row.kind,
                    action,
                    width_label(row.bits, row.signed)
                ),
                PAPER,
            ));
            if is_read_write(&row.action) {
                access.on_hover_text("Read-modify-write memory operand.");
            }
            if show_location && !narrow {
                ui.separator();
                ui.label(mono("LOCATION", MUTED));
                ui.label(mono(row.location.as_str(), PAPER));
            }
            if let Some(data_va) = row.data {
                ui.separator();
                ui.label(mono("DATA", MUTED));
                if self.line(data_va).is_some() {
                    if ui
                        .link(mono(format!("{data_va:#x}"), TEAL))
                        .on_hover_text("Open observed data address in Listing")
                        .clicked()
                    {
                        *jump_listing = Some(data_va);
                    }
                } else {
                    ui.label(mono(format!("{data_va:#x}"), MUTED));
                }
            }
        });
        let parts = line.and_then(address_parts);
        if parts.is_some() || !row.verified {
            ui.add_space(2.);
            address::render_address_components(ui, parts.as_ref(), row.verified);
            ui.add_space(2.);
        }
        if let Some(flow) = self.base_flow.get(&row.site) {
            if parts.is_none() && row.verified {
                ui.add_space(2.);
            }
            self.render_base_flow(ui, flow, jump_listing);
            ui.add_space(2.);
        }
        if narrow {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("LOCATION", MUTED));
                ui.label(mono(row.location.as_str(), PAPER));
            });
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(mono("ANALYST DECISION", TEAL));
            if let Some(saved) = self.log.fields.get(&row.site) {
                ui.label(mono(saved.as_str(), PAPER));
                ui.label(mono("(saved field annotation)", MUTED));
            } else {
                ui.colored_label(MUTED, "No saved field annotation.");
            }
        });
        ui.separator();
        if !row.detail.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("DETAIL", MUTED));
                ui.label(mono(row.detail.as_str(), PAPER));
            });
        }
        ui.colored_label(if row.verified { MUTED } else { GOLD }, note_text);

        if let Some(data_va) = row.data
            && let Some(ty) = self.log.types.get(&data_va).and_then(|h| h.chosen.as_ref())
        {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("SAVED WORD TYPE", TEAL));
                ui.label(mono(format!("{ty} at {data_va:#x}"), PAPER));
            });
        }
        if self.selected == row.site && self.has_field_draft() {
            ui.colored_label(GOLD, format!("Unsaved field draft · {}", self.field));
        }
        ui.horizontal_wrapped(|ui| {
            if self.selected == row.site {
                ui.colored_label(MUTED, "Edit the annotation in Evidence.");
            } else {
                if ui
                    .button(mono("Select site for Evidence", TEAL))
                    .on_hover_text("Select this site to edit Field annotation in Evidence")
                    .clicked()
                {
                    *select_evidence = Some(row.site);
                }
                ui.colored_label(MUTED, "Edit the annotation in Evidence.");
            }
        });
    }

    pub(super) fn memory_panel(&mut self, ui: &mut Ui) {
        let tab_id = Id::new(("memory-tab", &self.view.id, self.graph.root));
        let mut tab = ui
            .ctx()
            .data(|d| d.get_temp::<MemoryTab>(tab_id))
            .unwrap_or_else(|| {
                if self.frame.balanced
                    && self
                        .frame
                        .events
                        .first()
                        .is_some_and(|e| e.site == self.graph.root && e.action == "Save")
                {
                    MemoryTab::Frame
                } else {
                    MemoryTab::Accesses
                }
            });
        let state_id = Id::new(("memory-state", &self.view.id, self.graph.root));
        let mut state = ui
            .ctx()
            .data(|d| d.get_temp::<MemoryState>(state_id).unwrap_or_default());
        let frame_issues = self
            .frame
            .events
            .iter()
            .filter(|e| e.action == "Unknown")
            .count();
        let frame_label = if frame_issues == 1 {
            format!("Frame ({}, 1 issue)", self.frame.events.len())
        } else if frame_issues > 1 {
            format!("Frame ({}, {frame_issues} issues)", self.frame.events.len())
        } else {
            format!("Frame ({})", self.frame.events.len())
        };
        let frame_tint = if frame_issues > 0 || !self.frame.balanced {
            GOLD
        } else if tab == MemoryTab::Frame {
            TEAL
        } else {
            PAPER
        };

        let annotated = self
            .memory_rows
            .iter()
            .filter(|r| self.log.fields.contains_key(&r.site))
            .count();

        let compact = ui.max_rect().width() < 420.;
        let render_tabs = |ui: &mut Ui, tab: &mut MemoryTab| {
            let accesses_tint = if *tab == MemoryTab::Accesses {
                TEAL
            } else {
                PAPER
            };
            let accesses_lbl = if compact && *tab != MemoryTab::Accesses {
                "Access".to_owned()
            } else {
                format!("Accesses ({})", self.memory_rows.len())
            };
            if ui
                .selectable_label(
                    *tab == MemoryTab::Accesses,
                    mono(accesses_lbl, accesses_tint),
                )
                .clicked()
            {
                *tab = MemoryTab::Accesses;
            }
            let frame_tab_lbl = if compact && *tab != MemoryTab::Frame && frame_issues == 0 {
                "Frame".to_owned()
            } else {
                frame_label.clone()
            };
            if ui
                .selectable_label(*tab == MemoryTab::Frame, mono(frame_tab_lbl, frame_tint))
                .on_hover_text("Root-local frame events, ABI assumptions, and call alignment")
                .clicked()
            {
                *tab = MemoryTab::Frame;
            }
            let obj_count = self.stack_memory.as_ref().map_or(0, |sm| sm.objects.len());
            let obj_flagged = self.stack_memory.as_ref().is_some_and(|sm| {
                !sm.barriers.is_empty()
                    || sm.objects.iter().any(|o| {
                        !matches!(
                            o.status,
                            revium_analysis::semantics::StackObjectStatus::LocalPromoted
                                | revium_analysis::semantics::StackObjectStatus::LocalTracked
                        )
                    })
            });
            let obj_tint = if obj_flagged {
                GOLD
            } else if *tab == MemoryTab::Objects {
                TEAL
            } else {
                PAPER
            };
            let obj_label = if compact && *tab != MemoryTab::Objects && !obj_flagged {
                "Obj".to_owned()
            } else {
                format!("Objects ({obj_count})")
            };
            if ui
                .selectable_label(*tab == MemoryTab::Objects, mono(obj_label, obj_tint))
                .on_hover_text(
                    "Recovered fixed-offset stack objects, Memory SSA versions, escapes, and barriers",
                )
                .clicked()
            {
                *tab = MemoryTab::Objects;
            }
        };
        if compact {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.;
                ui.label(mono(format!("Root {:#x}", self.graph.root), TEAL));
                render_tabs(ui, &mut tab);
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono(
                    format!(
                        "Root {:#x}  {}",
                        self.graph.root,
                        self.name_at(self.graph.root)
                    ),
                    TEAL,
                ));
                ui.separator();
                render_tabs(ui, &mut tab);
                if tab == MemoryTab::Accesses {
                    ui.separator();
                    for kind in KindFilter::ALL {
                        let count = kind_count(&self.memory_rows, kind);
                        let active = state.kind == kind;
                        let tint = if active {
                            TEAL
                        } else if count == 0 && kind != KindFilter::All {
                            MUTED
                        } else {
                            PAPER
                        };
                        if ui
                            .selectable_label(
                                active,
                                mono(format!("{} ({count})", kind.label()), tint),
                            )
                            .clicked()
                        {
                            state.kind = kind;
                        }
                    }
                    let note_tint = if state.annotated_only || annotated > 0 {
                        TEAL
                    } else {
                        MUTED
                    };
                    if ui
                        .selectable_label(
                            state.annotated_only,
                            mono(format!("Annotated ({annotated})"), note_tint),
                        )
                        .on_hover_text("Show only sites with a saved analyst Field annotation")
                        .clicked()
                    {
                        state.annotated_only = !state.annotated_only;
                    }
                }
            });
        }
        if compact && tab == MemoryTab::Accesses {
            ui.horizontal_wrapped(|ui| {
                for kind in KindFilter::ALL {
                    let count = kind_count(&self.memory_rows, kind);
                    let active = state.kind == kind;
                    if count == 0 && !active && kind != KindFilter::All {
                        continue;
                    }
                    let tint = if active {
                        TEAL
                    } else if count == 0 && kind != KindFilter::All {
                        MUTED
                    } else {
                        PAPER
                    };
                    if ui
                        .selectable_label(active, mono(format!("{} ({count})", kind.label()), tint))
                        .clicked()
                    {
                        state.kind = kind;
                    }
                }
                let note_tint = if state.annotated_only || annotated > 0 {
                    TEAL
                } else {
                    MUTED
                };
                if ui
                    .selectable_label(
                        state.annotated_only,
                        mono(format!("Annotated ({annotated})"), note_tint),
                    )
                    .on_hover_text("Show only sites with a saved analyst Field annotation")
                    .clicked()
                {
                    state.annotated_only = !state.annotated_only;
                }
            });
        }
        ui.ctx().data_mut(|d| d.insert_temp(tab_id, tab));
        if tab == MemoryTab::Frame {
            self.frame_panel(ui);
            return;
        }
        if tab == MemoryTab::Objects {
            self.stack_objects_panel(ui);
            return;
        }
        ui.horizontal_wrapped(|ui| {
            let input_w = (ui.available_width() - 90.).clamp(120., 260.);
            ui.add(
                TextEdit::singleline(&mut state.query)
                    .id(Id::new(("memory-filter", &self.view.id, self.graph.root)))
                    .hint_text("Filter site, location, detail, or note")
                    .desired_width(input_w),
            );
            if (state.kind != KindFilter::All || state.annotated_only || !state.query.is_empty())
                && ui.button("Clear").clicked()
            {
                state.kind = KindFilter::All;
                state.annotated_only = false;
                state.query.clear();
            }
        });
        if ui.available_width() >= 420. {
            ui.colored_label(
                MUTED,
                "Select an address to open Listing. Edit field annotations in Evidence.",
            );
        }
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

        let visible = filter_indices(&self.memory_rows, &self.log.fields, &state);
        if self.memory_rows.is_empty() || visible.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    MUTED,
                    if self.memory_rows.is_empty() {
                        "No memory accesses in this region."
                    } else {
                        "No memory accesses match this filter."
                    },
                );
                if !self.memory_rows.is_empty() && ui.button("Show all").clicked() {
                    state.kind = KindFilter::All;
                    state.annotated_only = false;
                    state.query.clear();
                }
            });
            ui.ctx().data_mut(|d| d.insert_temp(state_id, state));
            return;
        }

        let active_idx = resolve_selected(
            &self.memory_rows,
            &visible,
            state.selected,
            self.selected,
            self.scroll,
        );
        let (mut select_row, mut select_evidence, mut jump_listing) = (None, None, None);
        let avail_w = ui.available_width().max(240.);
        let avail_h = ui.available_height().max(120.);
        let stride = ROW_H + ui.spacing().item_spacing.y;
        let list_frac = if avail_w < 420. { 0.24 } else { 0.48 };
        let list_h = (stride * visible.len() as f32 + 4.)
            .clamp(ROW_H + 6., (avail_h * list_frac).max(ROW_H + 6.));
        let detail_h = (avail_h - list_h - 8.).max(64.);

        ui.allocate_ui(vec2(avail_w, list_h), |ui| {
            ui.set_max_height(list_h);
            let mut scroll = ScrollArea::vertical()
                .id_salt((
                    "memory-list",
                    &self.view.id,
                    self.graph.root,
                    state.kind as u8,
                    state.annotated_only,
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
                    let row = &self.memory_rows[idx];
                    let active = active_idx == Some(idx);
                    let note = self.log.fields.get(&row.site).map(String::as_str);
                    let (tag, color, _) = status_info(row.verified);
                    let note_text = detail_note(row);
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
                            ui.allocate_ui_with_layout(
                                vec2(inner_w, 22.),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_size(vec2(inner_w, 22.));
                                    ui.add_space(4.);
                                    if ui
                                        .link(mono(format!("{:#x}", row.site), TEAL))
                                        .on_hover_text("Open this site in Listing")
                                        .clicked()
                                    {
                                        jump_listing = Some(row.site);
                                    }
                                    let short_tag = if row.verified && inner_w < 460. { "closed" } else { tag };
                                    ui.label(mono(short_tag, color)).on_hover_text(note_text);
                                    if let Some(note) = note {
                                        let badge = if inner_w >= 580. {
                                            format!("Note: {}", clip_text(note, 20))
                                        } else {
                                            "Note".into()
                                        };
                                        ui.label(mono(badge, TEAL))
                                            .on_hover_text(format!("Analyst annotation: {note}"));
                                    }
                                    let action = action_label(&row.action);
                                    let width = width_label(row.bits, row.signed);
                                    let summary = format!(
                                        "{} {} · {} · {}",
                                        row.kind, action, width, row.location
                                    );
                                    let hover_status = if row.verified {
                                        tag
                                    } else {
                                        "unverified (local only)"
                                    };
                                    let mut hover = format!(
                                        "{:#x}  {} {} ({width})\nLocation: {}\nStatus: {hover_status}",
                                        row.site, row.kind, action, row.location
                                    );
                                    if !row.detail.is_empty() {
                                        hover.push_str(&format!("\nObserved: {}", row.detail));
                                    }
                                    if let Some(note) = note {
                                        hover.push_str(&format!("\nAnalyst annotation: {note}"));
                                    }
                                    let resp = ui
                                        .add(
                                            Button::selectable(active, mono(summary, PAPER))
                                                .truncate(),
                                        )
                                        .on_hover_text(hover);
                                    if resp.double_clicked() {
                                        jump_listing = Some(row.site);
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
        if let Some(idx) = active_idx {
            let row = &self.memory_rows[idx];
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
                                "memory-detail",
                                &self.view.id,
                                self.graph.root,
                                row.site,
                                idx,
                            ))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                self.memory_detail(
                                    ui,
                                    row,
                                    &mut jump_listing,
                                    &mut select_evidence,
                                );
                            });
                    });
            });
        }

        let selected_site = select_row.map(|idx| self.memory_rows[idx].site);
        let active_matches_selected =
            active_idx.is_some_and(|idx| self.memory_rows[idx].site == self.selected);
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
mod tests;
