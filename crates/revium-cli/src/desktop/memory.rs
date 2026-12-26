//! Dedicated memory-access view. Keeps analyst annotations distinct from observations.
use super::*;
use revium_analysis::semantics::{BaseFlow, MemoryAccess, address_parts};
mod address;
mod frames;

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

    fn stack_objects_panel(&mut self, ui: &mut Ui) {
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
mod tests {
    use super::super::support::preview;
    use super::*;
    use crate::render::render;
    use revium_analysis::Image;
    use revium_project::Manifest;

    fn sample(
        site: u64,
        kind: &str,
        action: &str,
        width: (u32, bool),
        text: (&str, &str),
        data: Option<u64>,
        verified: bool,
    ) -> MemoryAccess {
        MemoryAccess {
            site,
            kind: kind.into(),
            action: action.into(),
            bits: width.0,
            signed: width.1,
            location: text.0.into(),
            detail: text.1.into(),
            data,
            verified,
        }
    }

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
                .show(ctx, |ui| app.memory_panel(ui));
        })
    }

    pub(super) fn render_texts(ctx: &Context, app: &mut Workbench, size: Vec2) -> Vec<String> {
        let out = render_panel(ctx, app, size, vec![]);
        let mut texts = Vec::new();
        for clipped in &out.shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        texts
    }

    pub(super) fn click_exact(ctx: &Context, app: &mut Workbench, size: Vec2, exact: &str) {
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

    pub(super) fn test_workbench(bytes: &[u8]) -> Result<(tempfile::TempDir, Workbench)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("memory.revium");
        let image = Image::parse(bytes)?;
        let mut wire = Vec::new();
        render(None, bytes, &mut wire)?;
        Project::import(&path, bytes, &Manifest::decode(&wire, bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        Ok((
            dir,
            Workbench::new("Memory".into(), db, view, log, image.explain(None)?),
        ))
    }

    #[test]
    fn status_labels_reflect_closed_flow_without_claiming_proven_targets() {
        let (closed, c_color, c_note) = status_info(true);
        let (local, l_color, l_note) = status_info(false);
        assert_eq!((closed, c_color), ("closed flow", TEAL));
        assert_eq!((local, l_color), ("unverified", GOLD));
        assert!(c_note.contains("not proven") && l_note.contains("not proven"));
        assert_eq!(width_label(8, false), "8-bit");
        assert_eq!(width_label(8, true), "8-bit signed");
        assert_eq!(width_label(16, false), "16-bit");
        assert_eq!(width_label(32, false), "32-bit");
    }

    #[test]
    fn filtering_annotations_and_crowded_selection() {
        let mut fields = BTreeMap::new();
        fields.insert(0x4008, "header_flags".into());
        let rows: Vec<_> = (0..260u64)
            .map(|i| {
                let kind = ["Field", "Stack", "Table", "Static"][(i % 4) as usize];
                let action = if i % 4 == 1 && i % 8 == 1 {
                    "Write"
                } else {
                    "Read"
                };
                let loc = format!("reg + {:#x}", i * 4);
                sample(
                    0x4000 + i * 4,
                    kind,
                    action,
                    (if i % 3 == 0 { 8 } else { 32 }, i % 5 == 0),
                    (&loc, "observed access"),
                    (i % 4 >= 2).then_some(0x9000 + i * 4),
                    i % 2 == 0,
                )
            })
            .collect();
        assert_eq!(kind_count(&rows, KindFilter::All), 260);
        assert_eq!(kind_count(&rows, KindFilter::Field), 65);
        assert_eq!(kind_count(&rows, KindFilter::Stack), 65);
        assert_eq!(kind_count(&rows, KindFilter::Table), 65);
        assert_eq!(kind_count(&rows, KindFilter::Static), 65);

        let all = filter_indices(&rows, &fields, &MemoryState::default());
        assert_eq!(all.len(), 260);
        assert_eq!(
            resolve_selected(&rows, &all, Some(100), 0x4008, false),
            Some(100)
        );
        assert_eq!(
            resolve_selected(&rows, &all, Some(100), 0x4008, true),
            Some(2)
        );

        let by_note = filter_indices(
            &rows,
            &fields,
            &MemoryState {
                kind: KindFilter::All,
                query: "header_flags".into(),
                annotated_only: true,
                selected: None,
            },
        );
        assert_eq!(by_note, vec![2]);
        assert_eq!(
            resolve_selected(&rows, &by_note, Some(100), 0x4000, false),
            Some(2)
        );
        assert_eq!(resolve_selected(&rows, &[], Some(0), 0x4000, false), None);
    }

    #[test]
    fn record_weights_and_saved_word_render_annotations_and_narrow_widths() -> Result<()> {
        let ctx = Context::default();
        theme(&ctx);

        for pe in [false, true] {
            let (_dir, mut app) = test_workbench(&preview::record(pe))?;
            assert!(app.memory_rows.windows(2).all(|w| w[0].site <= w[1].site));
            assert!(app.memory_rows.iter().any(|r| r.kind == "Field"));
            let site = app.memory_rows[0].site;
            app.go(site);
            app.save(Action::Annotate("record_kind".into()));
            let wide = render_texts(&ctx, &mut app, vec2(900., 600.));
            assert!(wide.iter().any(|t| t.contains("OBSERVATION")));
            assert!(wide.iter().any(|t| t.contains("ANALYST DECISION")));
            assert!(wide.iter().any(|t| t.contains("record_kind")));
            assert!(wide.iter().any(|t| t.contains("field annotation")));
            assert!(wide.iter().any(|t| t.contains("not proven")));

            let narrow = render_texts(&ctx, &mut app, vec2(280., 560.));
            assert!(narrow.iter().any(|t| t.contains("Field (")));
            assert!(narrow.iter().any(|t| t.contains("record_kind")));
        }

        let (_w_dir, mut weights_app) = test_workbench(&preview::weights(false))?;
        assert!(
            weights_app
                .memory_rows
                .iter()
                .any(|r| r.kind == "Table" && r.data.is_some())
        );
        let w_texts = render_texts(&ctx, &mut weights_app, vec2(760., 520.));
        assert!(w_texts.iter().any(|t| t.contains("Table (")));

        let (_s_dir, mut stack_app) = test_workbench(&preview::saved_word(false))?;
        assert!(
            stack_app
                .memory_rows
                .iter()
                .any(|r| r.kind == "Stack" && r.action == "Write")
        );
        assert!(
            stack_app
                .memory_rows
                .iter()
                .any(|r| r.kind == "Stack" && r.action == "Read")
        );
        let s_texts = render_texts(&ctx, &mut stack_app, vec2(760., 520.));
        assert!(s_texts.iter().any(|t| t.contains("Stack (")));
        Ok(())
    }

    #[test]
    fn clicking_site_opens_listing_and_draft_guard_preserves_unsaved_edits() -> Result<()> {
        let (_dir, mut app) = test_workbench(&preview::record(false))?;
        assert!(app.memory_rows.len() >= 2);
        let (first, second) = (app.memory_rows[0].site, app.memory_rows[1].site);
        assert_ne!(first, second);
        app.go(first);
        app.mode = Mode::Memory;
        app.scroll = false;

        let ctx = Context::default();
        theme(&ctx);
        app.field = "unsaved_field_note".into();
        let guarded = render_texts(&ctx, &mut app, vec2(840., 540.));
        assert!(guarded.iter().any(|t| t.contains("Unsaved draft")));
        click_exact(&ctx, &mut app, vec2(840., 540.), &format!("{second:#x}"));
        assert_eq!(app.selected, first);
        assert_eq!(app.field, "unsaved_field_note");
        assert_eq!(app.mode, Mode::Memory);
        assert!(app.error.contains("draft"));

        app.field.clear();
        app.error.clear();
        click_exact(&ctx, &mut app, vec2(840., 540.), &format!("{second:#x}"));
        assert_eq!(app.selected, second);
        assert_eq!(app.mode, Mode::Listing);
        assert!(app.scroll);
        Ok(())
    }

    #[test]
    fn empty_and_many_rows_render_cleanly() -> Result<()> {
        let (_dir, mut app) = test_workbench(&preview::record(false))?;
        let ctx = Context::default();
        theme(&ctx);

        app.memory_rows.clear();
        let empty = render_texts(&ctx, &mut app, vec2(600., 400.));
        assert!(empty.iter().any(|t| t.contains("No memory accesses")));

        app.memory_rows = (0..320u64)
            .map(|i| {
                let loc = format!("rdi + {:#x}", i * 2);
                sample(
                    0x2000 + i * 4,
                    "Field",
                    "Read",
                    (16, false),
                    (&loc, "load from base register"),
                    None,
                    i % 2 == 0,
                )
            })
            .collect();
        let crowded = render_texts(&ctx, &mut app, vec2(300., 360.));
        assert!(crowded.iter().any(|t| t.contains("All (320)")));
        Ok(())
    }

    #[test]
    fn stride_and_ledger_render_address_components_and_narrow_widths() -> Result<()> {
        let ctx = Context::default();
        theme(&ctx);

        for pe in [false, true] {
            let (_dir, mut stride_app) = test_workbench(&preview::stride(pe))?;
            stride_app.mode = Mode::Memory;
            let stride_row = stride_app
                .memory_rows
                .iter()
                .find(|r| {
                    stride_app
                        .graph
                        .lines
                        .get(&r.site)
                        .and_then(address_parts)
                        .is_some_and(|p| {
                            p.base.is_some()
                                && p.index.is_some()
                                && p.scale == 8
                                && p.displacement == 0x18
                                && p.bits == 64
                        })
                })
                .expect("stride access with base, index, scale 8, +0x18, 64-bit")
                .clone();
            let stride_parts = stride_app
                .graph
                .lines
                .get(&stride_row.site)
                .and_then(address_parts)
                .expect("address parts for stride row");
            stride_app.go(stride_row.site);
            stride_app.scroll = true;

            for size in [vec2(900., 600.), vec2(260., 480.)] {
                let texts = render_texts(&ctx, &mut stride_app, size);
                for expected in [
                    "ADDRESS", "BASE", "INDEX", "SCALE", "×8", "DISP", "+0x18", "WIDTH", "64-bit",
                ] {
                    assert!(
                        texts.iter().any(|t| t == expected),
                        "stride(pe={pe}) at {size:?} missing {expected} in {texts:?}"
                    );
                }
                if let Some(base) = stride_parts.base.as_deref() {
                    assert!(texts.iter().any(|t| t == base));
                }
                if let Some(index) = stride_parts.index.as_deref() {
                    assert!(texts.iter().any(|t| t == index));
                }
                assert!(!texts.iter().any(|t| t == "SEG"));
                assert_eq!(
                    texts.iter().any(|t| t == "SYMBOLIC ADDRESS"),
                    !stride_row.verified
                );
            }

            let (_ldir, mut ledger_app) = test_workbench(&preview::ledger(pe))?;
            ledger_app.mode = Mode::Memory;
            let load_row = ledger_app
                .memory_rows
                .iter()
                .find(|r| {
                    ledger_app
                        .graph
                        .lines
                        .get(&r.site)
                        .and_then(address_parts)
                        .is_some_and(|p| p.displacement == 8 && p.index.is_none() && p.bits == 64)
                })
                .expect("ledger load at +0x8")
                .clone();
            let store_row = ledger_app
                .memory_rows
                .iter()
                .find(|r| {
                    ledger_app
                        .graph
                        .lines
                        .get(&r.site)
                        .and_then(address_parts)
                        .is_some_and(|p| p.displacement == 16 && p.index.is_none() && p.bits == 64)
                })
                .expect("ledger store at +0x10")
                .clone();

            ledger_app.go(load_row.site);
            ledger_app.scroll = true;
            for size in [vec2(900., 600.), vec2(280., 560.)] {
                let texts = render_texts(&ctx, &mut ledger_app, size);
                for expected in ["ADDRESS", "BASE", "DISP", "+0x8", "WIDTH", "64-bit"] {
                    assert!(
                        texts.iter().any(|t| t == expected),
                        "ledger load(pe={pe}) at {size:?} missing {expected} in {texts:?}"
                    );
                }
                assert!(!texts.iter().any(|t| t == "INDEX"));
                assert!(!texts.iter().any(|t| t == "SCALE"));
                assert!(!texts.iter().any(|t| t == "SEG"));
                assert_eq!(
                    texts.iter().any(|t| t == "SYMBOLIC ADDRESS"),
                    !load_row.verified
                );
            }

            ledger_app.go(store_row.site);
            ledger_app.scroll = true;
            let store_texts = render_texts(&ctx, &mut ledger_app, vec2(760., 520.));
            assert!(store_texts.iter().any(|t| t == "+0x10"));
            assert!(!store_texts.iter().any(|t| t == "INDEX"));
            assert!(!store_texts.iter().any(|t| t == "SCALE"));
            assert!(!store_texts.iter().any(|t| t == "SEG"));
            click_exact(
                &ctx,
                &mut ledger_app,
                vec2(760., 520.),
                &format!("{:#x}", store_row.site),
            );
            assert_eq!(ledger_app.selected, store_row.site);
            assert_eq!(ledger_app.mode, Mode::Listing);
        }
        Ok(())
    }

    #[test]
    fn decoded_updates_are_searchable_in_both_directions_and_stay_unverified() -> Result<()> {
        for pe in [false, true] {
            let (_dir, mut app) = test_workbench(&preview::update(pe))?;
            let search = |query: &str| {
                let state = MemoryState {
                    query: query.into(),
                    ..Default::default()
                };
                filter_indices(&app.memory_rows, &app.log.fields, &state)
            };
            assert_eq!(search("read"), vec![0, 1]);
            assert_eq!(search("unverified"), vec![0, 1]);
            for query in ["write", "readwrite", "read/write", "read-modify-write"] {
                assert_eq!(search(query), vec![0], "{query}");
            }
            app.go(app.memory_rows[0].site);
            app.mode = Mode::Memory;
            app.scroll = true;
            let ctx = Context::default();
            theme(&ctx);
            for size in [vec2(900., 600.), vec2(260., 480.)] {
                let texts = render_texts(&ctx, &mut app, size);
                for expected in [
                    "UNVERIFIED",
                    "Decoded Read/Write  ·  64-bit",
                    "SYMBOLIC ADDRESS",
                ] {
                    assert!(
                        texts.iter().any(|t| t.contains(expected)),
                        "{expected}: {texts:?}"
                    );
                }
                if size.x >= 900. {
                    assert!(
                        texts
                            .iter()
                            .any(|t| t.contains("Read-modify-write update is unverified"))
                    );
                }
                assert!(!texts.iter().any(|t| t.contains("ReadWrite")));
            }
        }
        Ok(())
    }

    #[test]
    fn base_flow_links_the_contributing_copies_or_the_conflict() -> Result<()> {
        for pe in [false, true] {
            for conflict in [false, true] {
                let (_dir, mut app) = test_workbench(&preview::base_flow(pe, conflict))?;
                let site = app.memory_rows[0].site;
                let root = app.graph.root;
                app.go(site);
                app.mode = Mode::Memory;
                app.scroll = true;
                let ctx = Context::default();
                theme(&ctx);
                for size in [vec2(900., 600.), vec2(260., 480.)] {
                    let texts = render_texts(&ctx, &mut app, size);
                    let shown = |wanted: &str| texts.iter().any(|t| t == wanted);
                    assert!(shown("BASE FLOW") && shown("MODELED"), "{texts:?}");
                    if conflict {
                        assert!(
                            shown("STOP") && shown("Conflicting incoming bases"),
                            "{texts:?}"
                        );
                        assert!(!shown("COPIES"));
                    } else {
                        assert!(
                            shown(if pe { "Entry rcx" } else { "Entry rdi" }),
                            "{texts:?}"
                        );
                        for va in [root + 4, root + 9] {
                            assert!(shown(&format!("{va:#x}")), "{texts:?}");
                        }
                        if size.x > 540. {
                            assert!(shown(BASE_FLOW_NOTE));
                        }
                    }
                }
                if !conflict {
                    click_exact(
                        &ctx,
                        &mut app,
                        vec2(260., 480.),
                        &format!("{:#x}", root + 4),
                    );
                    assert_eq!((app.selected, app.mode), (root + 4, Mode::Listing));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn blocked_access_links_the_actual_earlier_write() -> Result<()> {
        let bytes = preview::arithmetic(false, &[0x31, 0xff, 0x8b, 0x47, 8, 0xc3]);
        let (_dir, mut app) = test_workbench(&bytes)?;
        let root = app.graph.root;
        app.go(root + 2);
        app.mode = Mode::Memory;
        app.scroll = true;
        let ctx = Context::default();
        theme(&ctx);
        let size = vec2(260., 480.);
        let texts = render_texts(&ctx, &mut app, size);
        assert!(texts.iter().any(|t| t == "STOP"), "{texts:?}");
        click_exact(&ctx, &mut app, size, &format!("{root:#x}"));
        assert_eq!((app.selected, app.mode), (root, Mode::Listing));
        Ok(())
    }

    #[test]
    fn objects_tab_renders_escapes_and_respects_draft_guard() -> Result<()> {
        use revium_analysis::semantics::{
            MemoryBarrier, MemoryBarrierKind, MemorySsaVersion, MemoryVersionKind,
            StackMemoryReport, StackObject, StackObjectStatus,
        };
        let bytes = preview::saved_word(false);
        let (_dir, mut app) = test_workbench(&bytes)?;
        let root = app.graph.root;
        let escape_va = root + 4;
        app.stack_memory = Some(StackMemoryReport {
            root,
            abi: "System V AMD64".into(),
            frame_balanced: true,
            escaped_all: false,
            escaped_min_offset: Some(-16),
            objects: vec![
                StackObject {
                    id: "stack_obj_m16".into(),
                    start: -16,
                    end: -8,
                    width_bits: 64,
                    status: StackObjectStatus::Escaped,
                    provenance: "lea_escape".into(),
                    def_sites: vec![root],
                    read_sites: vec![],
                    escape_sites: vec![escape_va],
                    barrier_ids: vec![0],
                    survives_barriers: false,
                },
                StackObject {
                    id: "stack_obj_m32".into(),
                    start: -32,
                    end: -24,
                    width_bits: 64,
                    status: StackObjectStatus::LocalPromoted,
                    provenance: "disjoint_below_escaped_object".into(),
                    def_sites: vec![root],
                    read_sites: vec![],
                    escape_sites: vec![],
                    barrier_ids: vec![],
                    survives_barriers: true,
                },
            ],
            versions: vec![MemorySsaVersion {
                id: 1,
                object_id: "stack_obj_m16".into(),
                block_va: root,
                site: Some(root),
                kind: MemoryVersionKind::Phi,
                width_bits: 64,
                prev_version: None,
                incoming: vec![],
                has_clobber_incoming: false,
                barrier_id: None,
            }],
            uses: vec![],
            barriers: vec![MemoryBarrier {
                id: 0,
                site: escape_va,
                block_va: root,
                kind: MemoryBarrierKind::EscapeLea,
                detail: "address taken via lea".into(),
                invalidated_objects: vec!["stack_obj_m16".into()],
                surviving_objects: vec!["stack_obj_m32".into()],
            }],
            truncated: false,
        });
        let ctx = Context::default();
        theme(&ctx);
        let size = vec2(900., 600.);
        click_exact(&ctx, &mut app, size, "Objects (2)");
        let texts = render_texts(&ctx, &mut app, size);
        assert!(
            texts.iter().any(|t| t.contains("stack_obj_m16")),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t.contains("ESCAPED")), "{texts:?}");
        assert!(
            texts
                .iter()
                .any(|t| t.contains("surviving=[stack_obj_m32]")),
            "{texts:?}"
        );

        app.field = "unsaved".into();
        app.mode = Mode::Memory;
        click_exact(&ctx, &mut app, size, &format!("{escape_va:#x}"));
        assert_eq!(app.selected, root);
        assert_eq!(app.mode, Mode::Memory);
        assert!(app.error.contains("draft"));

        app.field.clear();
        app.error.clear();
        click_exact(&ctx, &mut app, size, &format!("{escape_va:#x}"));
        assert_eq!(app.selected, escape_va);
        assert_eq!(app.mode, Mode::Listing);
        Ok(())
    }
}
