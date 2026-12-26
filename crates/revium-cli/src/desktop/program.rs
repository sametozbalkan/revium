use super::*;
mod coverage;
use coverage::{BlockCoverage, BlockIssue, RegionCoverage};

const COVERAGE_ROW_HEIGHT: f32 = 28.;

fn plural(count: usize, singular: &str, plural: &str) -> String {
    format!("{count} {}", if count == 1 { singular } else { plural })
}

fn preview_snippet(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn paint_coverage_bar(ui: &mut Ui, summary: &RegionCoverage) {
    let bar_w = ui.available_width().max(120.);
    let (bar_rect, response) = ui.allocate_exact_size(vec2(bar_w, 6.), Sense::hover());
    let p = ui.painter();
    p.rect_filled(bar_rect, 3., INK);
    let modeled_w = (bar_rect.width() * summary.ratio()).round();
    if modeled_w > 0. {
        let fill = Rect::from_min_size(bar_rect.min, vec2(modeled_w, bar_rect.height()));
        p.rect_filled(fill, 3., TEAL);
    }
    let stopped = summary.opaque_steps + summary.skipped;
    if stopped > 0 && summary.total > 0 {
        let remaining = (bar_rect.width() - modeled_w).max(0.);
        let stopped_w = (bar_rect.width() * stopped as f32 / summary.total as f32)
            .round()
            .max(3.)
            .min(remaining);
        if stopped_w > 0. {
            let stop_rect = Rect::from_min_size(
                pos2(bar_rect.right() - stopped_w, bar_rect.top()),
                vec2(stopped_w, bar_rect.height()),
            );
            p.rect_filled(stop_rect, 3., GOLD);
        }
    }
    p.rect_stroke(
        bar_rect,
        3.,
        Stroke::new(1.0_f32, ACTIVE),
        StrokeKind::Inside,
    );
    response.on_hover_text(format!(
        "{} modeled, {} need closed flow, {} opaque, {} skipped of {} instructions",
        summary.modeled,
        summary.deferred_steps,
        summary.opaque_steps,
        summary.skipped,
        summary.total
    ));
}

fn render_coverage_summary(ui: &mut Ui, summary: &RegionCoverage) {
    Frame::new()
        .fill(PANEL)
        .inner_margin(Margin::symmetric(10, 8))
        .corner_radius(4.)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono(
                    format!(
                        "{} / {} modeled ({}%)",
                        summary.modeled,
                        summary.total,
                        summary.percent()
                    ),
                    if summary.modeled == summary.total && summary.total > 0 {
                        TEAL
                    } else {
                        PAPER
                    },
                ));
                ui.label(mono("·", MUTED));
                ui.label(mono(
                    format!(
                        "{} / {} blocks modeled",
                        summary.fully_modeled_blocks,
                        summary.rows.len()
                    ),
                    MUTED,
                ));
                if summary.opaque_blocks > 0 {
                    ui.label(mono("·", MUTED));
                    ui.label(mono(
                        plural(summary.opaque_blocks, "opaque stop", "opaque stops"),
                        GOLD,
                    ));
                }
                if summary.skipped > 0 {
                    ui.label(mono("·", MUTED));
                    ui.label(mono(format!("{} skipped", summary.skipped), GOLD));
                }
                if summary.gaps > 0 {
                    ui.label(mono("·", MUTED));
                    ui.label(mono(plural(summary.gaps, "gap", "gaps"), GOLD));
                }
            });
            ui.add_space(4.);
            paint_coverage_bar(ui, summary);
            if summary.opaque_blocks == 0 {
                let note = if summary.deferred_steps > 0 {
                    format!(
                        "No block hit an opaque instruction; cross-block SSA stopped at the region level. {} {} closed flow.",
                        plural(summary.deferred_steps, "step", "steps"),
                        if summary.deferred_steps == 1 {
                            "requires"
                        } else {
                            "require"
                        }
                    )
                } else if summary.gaps > 0 {
                    format!(
                        "No block hit an opaque instruction; cross-block SSA stopped because {} could not be decoded.",
                        plural(summary.gaps, "target", "targets")
                    )
                } else {
                    "No block hit an opaque instruction; all blocks lifted locally, but cross-block SSA stopped at the region level.".into()
                };
                ui.add_space(3.);
                ui.colored_label(MUTED, note);
            } else if summary.deferred_steps > 0 {
                ui.add_space(3.);
                ui.colored_label(
                    MUTED,
                    format!(
                        "{} additional {} closed cross-block flow and {} excluded from modeled coverage.",
                        summary.deferred_steps,
                        if summary.deferred_steps == 1 {
                            "instruction requires"
                        } else {
                            "instructions require"
                        },
                        if summary.deferred_steps == 1 {
                            "is"
                        } else {
                            "are"
                        }
                    ),
                );
            }
        });
}

#[allow(clippy::too_many_arguments)]
fn render_block_row(
    ui: &mut Ui,
    graph: &Structure,
    row: &BlockCoverage,
    selected: u64,
    row_width: f32,
    counts_width: f32,
    alt: bool,
    jump: &mut Option<u64>,
) {
    let active = (row.start..=row.last).contains(&selected);
    let fill = if active {
        ACTIVE
    } else if alt {
        PANEL
    } else {
        INK
    };
    Frame::new()
        .fill(fill)
        .inner_margin(Margin::symmetric(8, 3))
        .corner_radius(3.)
        .show(ui, |ui| {
            let inner_w = (row_width - 16.).max(320.);
            ui.allocate_ui_with_layout(
                vec2(inner_w, 22.),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_size(vec2(inner_w, 22.));
                    ui.allocate_ui_with_layout(
                        vec2(104., 22.),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_min_width(104.);
                            let start_label = format!("{:#x}", row.start);
                            if graph.lines.contains_key(&row.start) {
                                let hover = format!(
                                    "Block {:#x}..={:#x} ({})\nClick to open block start in Listing",
                                    row.start,
                                    row.last,
                                    plural(row.total, "instruction", "instructions")
                                );
                                if ui
                                    .link(mono(start_label, if active { TEAL } else { PAPER }))
                                    .on_hover_text(hover)
                                    .clicked()
                                {
                                    *jump = Some(row.start);
                                }
                            } else {
                                ui.label(mono(start_label, MUTED));
                            }
                        },
                    );
                    ui.allocate_ui_with_layout(
                        vec2(counts_width, 22.),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_min_width(counts_width);
                            let counts = if row.skipped > 0 {
                                format!("{}/{}  {} skipped", row.modeled, row.total, row.skipped)
                            } else {
                                format!("{}/{}", row.modeled, row.total)
                            };
                            let color = if row.skipped > 0 || row.modeled < row.total {
                                GOLD
                            } else if row.issue.is_some() {
                                PAPER
                            } else {
                                TEAL
                            };
                            let hover = if row.skipped > 0 {
                                format!(
                                    "{} modeled of {} ({} skipped after stop)",
                                    row.modeled,
                                    plural(row.total, "instruction", "instructions"),
                                    row.skipped
                                )
                            } else {
                                format!(
                                    "{} modeled of {}",
                                    row.modeled,
                                    plural(row.total, "instruction", "instructions")
                                )
                            };
                            ui.label(mono(counts, color)).on_hover_text(hover);
                        },
                    );
                    ui.separator();
                    if row.shared {
                        ui.label(mono("[shared]", GOLD));
                    } else if !row.root_owned {
                        ui.label(mono("[callee]", MUTED));
                    }
                    match row.issue {
                        Some(BlockIssue::Opaque(stop)) => {
                            let reason = coverage::stop_reason(stop.stop);
                            let mut hover = format!("Opaque stop at {:#x}: {reason}", stop.va);
                            if let Some(line) = graph.lines.get(&stop.va) {
                                hover.push_str(&format!(
                                    "\nInstruction: {}",
                                    preview_snippet(&line.text, 96)
                                ));
                            }
                            if row.skipped > 0 {
                                hover.push_str(&format!(
                                    "\n{} later {} skipped in this block.",
                                    row.skipped,
                                    if row.skipped == 1 {
                                        "instruction was"
                                    } else {
                                        "instructions were"
                                    }
                                ));
                            }
                            if stop.jumpable {
                                hover.push_str(
                                    "\nClick to jump to this instruction in Listing (Left / Back to return).",
                                );
                                if ui
                                    .link(mono(format!("stop {:#x}", stop.va), GOLD))
                                    .on_hover_text(&hover)
                                    .clicked()
                                {
                                    *jump = Some(stop.va);
                                }
                            } else {
                                ui.label(mono(format!("stop {:#x}", stop.va), GOLD))
                                    .on_hover_text(&hover);
                            }
                            ui.add(Label::new(mono(reason, PAPER)).truncate())
                                .on_hover_text(hover);
                        }
                        Some(BlockIssue::NeedsClosedFlow {
                            va,
                            count,
                            reason,
                            jumpable,
                        }) => {
                            let detail = if count > 1 {
                                format!("{reason} (+{} more)", count - 1)
                            } else {
                                reason.to_string()
                            };
                            let mut hover = format!(
                                "Excluded from modeled coverage while cross-block flow is partial: {detail}"
                            );
                            if let Some(line) = graph.lines.get(&va) {
                                hover.push_str(&format!(
                                    "\nInstruction: {}",
                                    preview_snippet(&line.text, 96)
                                ));
                            }
                            if jumpable {
                                hover.push_str(
                                    "\nClick to jump to this instruction in Listing (Left / Back to return).",
                                );
                                if ui
                                    .link(mono(format!("step {va:#x}"), GOLD))
                                    .on_hover_text(&hover)
                                    .clicked()
                                {
                                    *jump = Some(va);
                                }
                            } else {
                                ui.label(mono(format!("step {va:#x}"), GOLD))
                                    .on_hover_text(&hover);
                            }
                            ui.add(Label::new(mono(detail, MUTED)).truncate())
                                .on_hover_text(hover);
                        }
                        Some(BlockIssue::UnresolvedExit { va, jumpable }) => {
                            let detail = coverage::unresolved_exit_reason(graph, va)
                                .unwrap_or_else(|| "unresolved control target".into());
                            let mut hover = format!("Unresolved exit at {va:#x}: {detail}");
                            if let Some(line) = graph.lines.get(&va) {
                                hover.push_str(&format!(
                                    "\nInstruction: {}",
                                    preview_snippet(&line.text, 96)
                                ));
                            }
                            if jumpable {
                                hover.push_str(
                                    "\nClick to jump to this instruction in Listing (Left / Back to return).",
                                );
                                if ui
                                    .link(mono(format!("exit {va:#x}"), GOLD))
                                    .on_hover_text(&hover)
                                    .clicked()
                                {
                                    *jump = Some(va);
                                }
                            } else {
                                ui.label(mono(format!("exit {va:#x}"), GOLD))
                                    .on_hover_text(&hover);
                            }
                            ui.add(Label::new(mono(detail, GOLD)).truncate())
                                .on_hover_text(hover);
                        }
                        Some(BlockIssue::MissingTrace) => {
                            ui.add(Label::new(mono("missing local trace", GOLD)).truncate());
                        }
                        None => {
                            ui.label(mono("modeled", TEAL));
                        }
                    }
                },
            );
        });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnknownTarget {
    va: u64,
    external: bool,
}

fn format_stop_diagnostic(stop: &revium_analysis::semantics::StopDiagnostic) -> String {
    match stop.site {
        Some(va) if !stop.reason.contains(&format!("{va:#x}")) => {
            format!("{} (site {va:#x})", stop.reason)
        }
        _ => stop.reason.clone(),
    }
}

/// Root-scoped unknown stop selection for the desktop partial panel.
///
/// Resolution order:
/// 1. Known stop site in `diagnostics` (`abi`, `first`, `summary`) owned by `root`.
/// 2. Earliest known root-owned stop from `partial_pseudocode.unresolved_sites` or `traces`.
/// 3. Known non-root stop site in `diagnostics` (`abi`, `first`, `summary`), marked `external`.
/// 4. `None` — never substitutes `graph.root` for a missing stop VA.
fn first_unknown_target(
    root: u64,
    lines: &BTreeMap<u64, Line>,
    traces: &BTreeMap<u64, Trace>,
    diagnostics: Option<&FlowDiagnostics>,
    partial_pseudocode: Option<&PartialPseudocode>,
) -> Option<UnknownTarget> {
    let entry_present = lines.contains_key(&root);
    let is_root_line =
        |va: u64| entry_present && lines.get(&va).is_some_and(|l| l.owners.contains(&root));
    if let Some(diag) = diagnostics {
        for stop in [
            diag.abi.as_ref(),
            diag.first.as_ref(),
            diag.summary.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(va) = stop.site
                && is_root_line(va)
            {
                return Some(UnknownTarget {
                    va,
                    external: false,
                });
            }
        }
    }

    let from_pp = partial_pseudocode.and_then(|pp| {
        pp.unresolved_sites
            .iter()
            .filter_map(|s| s.va)
            .filter(|&va| is_root_line(va))
            .min()
    });
    let from_traces = traces
        .values()
        .flat_map(|trace| &trace.steps)
        .filter_map(|step| matches!(step.raw, Op::Opaque(_)).then_some(step.source.va))
        .filter(|&va| is_root_line(va))
        .min();
    if let Some(va) = from_pp.into_iter().chain(from_traces).min() {
        return Some(UnknownTarget {
            va,
            external: false,
        });
    }

    if let Some(diag) = diagnostics {
        for stop in [
            diag.abi.as_ref(),
            diag.first.as_ref(),
            diag.summary.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(va) = stop.site
                && lines.contains_key(&va)
            {
                return Some(UnknownTarget { va, external: true });
            }
        }
    }

    None
}

impl Workbench {
    fn partial_program(&mut self, ui: &mut Ui) {
        let Flow::Partial(why) = &self.flow else {
            return;
        };
        caption(ui, "PARTIAL ANALYSIS");
        if let Some(diag) = &self.diagnostics {
            if let Some(first) = &diag.first {
                ui.colored_label(GOLD, format_stop_diagnostic(first));
            } else {
                ui.colored_label(GOLD, why);
            }
            if let Some(summary) = &diag.summary {
                ui.colored_label(
                    MUTED,
                    format!("Summary attempt: {}", format_stop_diagnostic(summary)),
                );
            }
            if let Some(abi) = &diag.abi {
                ui.colored_label(
                    MUTED,
                    format!("ABI attempt: {}", format_stop_diagnostic(abi)),
                );
            }
        } else {
            ui.colored_label(GOLD, why);
        }
        if self
            .partial_pseudocode
            .as_ref()
            .is_some_and(|pp| pp.truncated)
        {
            ui.colored_label(
                GOLD,
                "Partial listing truncated (showing bounded root-first rows).",
            );
        }
        ui.label("Cross-block interpretation stopped. Inspect the supported steps or return to the original listing.");
        let first_unknown = first_unknown_target(
            self.graph.root,
            &self.graph.lines,
            &self.traces,
            self.diagnostics.as_ref(),
            self.partial_pseudocode.as_ref(),
        );
        let summary = coverage::summarize(&self.graph, &self.traces);
        let mut jump = None;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Local effects").clicked() {
                self.mode = Mode::Behavior;
            }
            if ui.button("Listing").clicked() {
                self.mode = Mode::Listing;
                self.scroll = true;
            }
            if let Some(target) = first_unknown {
                let (label, hover) = if target.external {
                    (
                        format!("External/callee stop {:#x}", target.va),
                        "No root-owned stop VA was recorded; jump to the external/callee stop cited by diagnostics",
                    )
                } else {
                    (
                        format!("First unknown instruction {:#x}", target.va),
                        "Jump to the earliest root-owned stop instruction in the listing",
                    )
                };
                if ui
                    .button(mono(label, GOLD))
                    .on_hover_text(hover)
                    .clicked()
                {
                    jump = Some(target.va);
                }
            }
        });
        ui.add_space(6.);
        render_coverage_summary(ui, &summary);
        ui.add_space(6.);
        if summary.rows.is_empty() {
            ui.colored_label(MUTED, "No blocks in this region.");
        } else {
            let filter_id = Id::new(("partial-block-filter", self.graph.root));
            let can_filter =
                summary.incomplete_blocks > 0 && summary.incomplete_blocks < summary.rows.len();
            let mut only_incomplete = can_filter
                && ui
                    .ctx()
                    .data(|d| d.get_temp::<bool>(filter_id).unwrap_or(false));
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("BLOCK COVERAGE")
                        .size(11.)
                        .strong()
                        .color(MUTED),
                );
                if can_filter {
                    ui.separator();
                    if ui
                        .selectable_label(!only_incomplete, format!("All ({})", summary.rows.len()))
                        .clicked()
                    {
                        only_incomplete = false;
                        ui.ctx().data_mut(|d| d.insert_temp(filter_id, false));
                    }
                    if ui
                        .selectable_label(
                            only_incomplete,
                            format!("Incomplete ({})", summary.incomplete_blocks),
                        )
                        .clicked()
                    {
                        only_incomplete = true;
                        ui.ctx().data_mut(|d| d.insert_temp(filter_id, true));
                    }
                }
                ui.label(mono("Click an address to inspect in Listing", MUTED));
            });
            ui.add_space(3.);
            let visible: Vec<usize> = summary
                .rows
                .iter()
                .enumerate()
                .filter_map(|(i, row)| (!only_incomplete || row.is_incomplete()).then_some(i))
                .collect();
            let row_width = (ui.available_width() - 8.).max(360.);
            let counts_width = if summary.skipped >= 100 {
                174.
            } else if summary.skipped > 0 {
                144.
            } else {
                74.
            };
            let mut scroll = ScrollArea::vertical()
                .id_salt(("partial-coverage", self.graph.root, only_incomplete))
                .auto_shrink([false, false]);
            let stride = COVERAGE_ROW_HEIGHT + ui.spacing().item_spacing.y;
            if self.scroll
                && let Some(pos) = visible.iter().position(|&i| {
                    (summary.rows[i].start..=summary.rows[i].last).contains(&self.selected)
                })
            {
                let limit = (visible.len() as f32 * stride - ui.available_height()).max(0.);
                scroll = scroll.vertical_scroll_offset(
                    (pos as f32 * stride - ui.available_height() / 2.).clamp(0., limit),
                );
            }
            scroll.show_rows(ui, COVERAGE_ROW_HEIGHT, visible.len(), |ui, range| {
                for pos in range {
                    let idx = visible[pos];
                    render_block_row(
                        ui,
                        &self.graph,
                        &summary.rows[idx],
                        self.selected,
                        row_width,
                        counts_width,
                        pos % 2 == 1,
                        &mut jump,
                    );
                }
            });
        }
        if let Some(va) = jump {
            if self.has_unsaved_draft() {
                self.error = format!(
                    "Unsaved draft at {:#x} in Evidence. Save or clear it before jumping.",
                    self.selected
                );
            } else {
                self.mode = Mode::Listing;
                self.go(va);
                self.scroll = true;
            }
        }
    }

    pub(super) fn program(&mut self, ui: &mut Ui) {
        if matches!(self.flow, Flow::Partial(_)) {
            self.partial_program(ui);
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
            let selected = self.selected;
            let label = self.log.labels.get(&selected);
            let note = self.log.fields.get(&selected);
            let observed = p.type_evidence(selected);
            let data = self
                .memory_rows
                .iter()
                .find(|r| r.site == selected)
                .and_then(|r| r.data)
                .unwrap_or(selected);
            let chosen = self.log.types.get(&data).and_then(|t| t.chosen.as_ref());
            ui.horizontal_wrapped(|ui| {
                ui.label(mono(format!("{selected:#x}"), TEAL));
                if let Some(line) = self.line(selected) {
                    ui.label(mono(preview_snippet(&line.text, 36), PAPER))
                        .on_hover_text(&line.text);
                }
                if let Some(kind) = observed {
                    ui.label(mono(kind, MUTED));
                }
                if let Some(name) = label {
                    ui.label(mono(preview_snippet(name, 32), TEAL))
                        .on_hover_text(name);
                }
                if let Some(note) = note {
                    ui.label(mono(format!("Note · {}", preview_snippet(note, 24)), TEAL))
                        .on_hover_text(note);
                }
                if let Some(t) = chosen {
                    ui.label(mono(format!("Saved · {t} at {data:#x}"), TEAL));
                }
            });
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
                                    "{} + {:#x}    {}{}-bit {} at {:#x}",
                                    field.register,
                                    field.offset,
                                    if field.signed { "signed " } else { "" },
                                    field.bits,
                                    if field.write { "write" } else { "read" },
                                    site.va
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
                    let label = format!(
                        "{} + {:#x} · {}{}b{}",
                        field.register,
                        field.offset,
                        if field.signed { "i" } else { "" },
                        field.bits,
                        if field.write { " write" } else { "" }
                    );
                    if ui
                        .link(mono(label, TEAL))
                        .on_hover_text("Possible field. Inspect the memory instruction.")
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

    fn open_workbench(bytes: &[u8]) -> Result<(tempfile::TempDir, Workbench)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("partial.revium");
        let mut wire = Vec::new();
        render(None, bytes, &mut wire)?;
        Project::import(&path, bytes, &Manifest::decode(&wire, bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let app = Workbench::new(
            "Partial".into(),
            db,
            view,
            Journal::default(),
            Image::parse(bytes)?.explain(None)?,
        );
        Ok((dir, app))
    }

    fn render_program(ctx: &Context, app: &mut Workbench) -> FullOutput {
        let _ = frame_input(ctx, app, vec![]);
        frame_input(ctx, app, vec![])
    }

    fn has_exact_text(frame: &FullOutput, text: &str) -> bool {
        frame.shapes.iter().any(|shape| match &shape.shape {
            Shape::Text(t) => t.galley.text() == text,
            _ => false,
        })
    }

    fn has_text_containing(frame: &FullOutput, needle: &str) -> bool {
        frame.shapes.iter().any(|shape| match &shape.shape {
            Shape::Text(t) => t.galley.text().contains(needle),
            _ => false,
        })
    }

    fn click_exact(ctx: &Context, app: &mut Workbench, frame: &FullOutput, text: &str) {
        let pos = frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(t) if t.galley.text() == text => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing text {text:?}"));
        let _ = frame_input(ctx, app, vec![Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            let _ = frame_input(
                ctx,
                app,
                vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                }],
            );
        }
    }

    #[test]
    fn linked_view_follows_selected_type_and_saved_names() -> Result<()> {
        let ctx = Context::default();
        theme(&ctx);
        for pe in [false, true] {
            let (_dir, mut app) = open_workbench(&preview::range(pe))?;
            app.mode = Mode::Program;
            app.decompiler.active = true;
            let cmp = app.graph.root + 2;
            app.go(cmp);
            app.save(Action::Rename("signed_order".into()));
            let frame = render_program(&ctx, &mut app);
            assert!(has_exact_text(&frame, "Signed 32-bit comparison"));
            assert!(has_exact_text(&frame, "signed_order"));
            app.go(app.graph.root);
            let frame = render_program(&ctx, &mut app);
            assert!(!has_exact_text(&frame, "Signed 32-bit comparison"));
            app.history(false);
            assert!(has_exact_text(
                &render_program(&ctx, &mut app),
                "signed_order"
            ));
        }
        Ok(())
    }

    #[test]
    fn first_unknown_target_prefers_root_over_lower_callee_and_returns_none_without_site() {
        use revium_analysis::semantics::{PartialBarrierKind, StopDiagnostic, UnresolvedSite};

        let root = 0x2020u64;
        let callee = 0x1000u64;
        let mut traces = BTreeMap::new();
        let mut lines = BTreeMap::new();
        let owned_line = |va: u64, owner: u64| {
            let mut l = line(va);
            l.owners.insert(owner);
            l
        };

        assert_eq!(
            first_unknown_target(root, &lines, &traces, None, None),
            None
        );

        lines.insert(root, owned_line(root, root));
        traces.insert(
            root,
            Trace {
                steps: vec![step(root, Op::Return, Op::Return)],
                skipped: 0,
            },
        );
        assert_eq!(
            first_unknown_target(root, &lines, &traces, None, None),
            None
        );

        // Lower-address callee opaque stop must NOT hijack the root when root has no stop.
        lines.insert(callee, owned_line(callee, callee));
        traces.insert(
            callee,
            Trace {
                steps: vec![step(
                    callee,
                    Op::Opaque(Stop::Unsupported),
                    Op::Opaque(Stop::Unsupported),
                )],
                skipped: 0,
            },
        );
        assert_eq!(
            first_unknown_target(root, &lines, &traces, None, None),
            None
        );

        // Site-less budget stop must return None (never substitute root).
        let siteless_diag = FlowDiagnostics {
            resolved_by: None,
            first: Some(StopDiagnostic {
                reason: "budget exceeded".into(),
                site: None,
            }),
            summary: None,
            abi: None,
        };
        assert_eq!(
            first_unknown_target(root, &lines, &traces, Some(&siteless_diag), None),
            None
        );

        // Root-owned opaque stop wins over lower-address callee stop.
        lines.insert(0x2024, owned_line(0x2024, root));
        traces.insert(
            0x2024,
            Trace {
                steps: vec![step(
                    0x2024,
                    Op::Opaque(Stop::Unsupported),
                    Op::Opaque(Stop::Unsupported),
                )],
                skipped: 0,
            },
        );
        assert_eq!(
            first_unknown_target(root, &lines, &traces, Some(&siteless_diag), None),
            Some(UnknownTarget {
                va: 0x2024,
                external: false,
            })
        );

        // Diagnostic ABI stop on root takes priority over earlier unresolved site.
        lines.insert(0x2028, owned_line(0x2028, root));
        let root_diag = FlowDiagnostics {
            resolved_by: None,
            first: Some(StopDiagnostic {
                reason: "first".into(),
                site: Some(0x2024),
            }),
            summary: None,
            abi: Some(StopDiagnostic {
                reason: "abi".into(),
                site: Some(0x2028),
            }),
        };
        let pp = PartialPseudocode {
            entry: root,
            total_blocks: 1,
            modeled_blocks: 0,
            total_instructions: 2,
            modeled_instructions: 0,
            truncated: false,
            unresolved_sites: vec![UnresolvedSite {
                va: Some(0x2024),
                kind: PartialBarrierKind::OpaqueInstruction,
                reason: "opaque".into(),
            }],
            rows: vec![],
        };
        assert_eq!(
            first_unknown_target(root, &lines, &traces, Some(&root_diag), Some(&pp)),
            Some(UnknownTarget {
                va: 0x2028,
                external: false,
            })
        );

        // External diagnostic stop is only returned when root has NO known stop, marked external.
        let mut ext_lines = BTreeMap::new();
        ext_lines.insert(root, owned_line(root, root));
        ext_lines.insert(callee, owned_line(callee, callee));
        let ext_diag = FlowDiagnostics {
            resolved_by: None,
            first: None,
            summary: None,
            abi: Some(StopDiagnostic {
                reason: "callee opaque".into(),
                site: Some(callee),
            }),
        };
        assert_eq!(
            first_unknown_target(root, &ext_lines, &BTreeMap::new(), Some(&ext_diag), None),
            Some(UnknownTarget {
                va: callee,
                external: true,
            })
        );

        // Missing entry: root absent from `lines` must never treat any line as root-owned.
        let mut missing_entry_lines = BTreeMap::new();
        missing_entry_lines.insert(0x2024, owned_line(0x2024, root));
        let mut missing_entry_traces = BTreeMap::new();
        missing_entry_traces.insert(
            0x2024,
            Trace {
                steps: vec![step(
                    0x2024,
                    Op::Opaque(Stop::Unsupported),
                    Op::Opaque(Stop::Unsupported),
                )],
                skipped: 0,
            },
        );
        assert_eq!(
            first_unknown_target(
                root,
                &missing_entry_lines,
                &missing_entry_traces,
                None,
                None
            ),
            None
        );
    }

    #[test]
    fn partial_program_button_jumps_to_first_opaque_instruction_via_history() -> Result<()> {
        for bytes in [preview::elf_specimen(), preview::pe_specimen()] {
            let (_dir, mut app) = open_workbench(&bytes)?;
            assert!(matches!(app.flow, Flow::Partial(_)));
            let root = app.graph.root;
            let expected = first_unknown_target(
                root,
                &app.graph.lines,
                &app.traces,
                app.diagnostics.as_ref(),
                app.partial_pseudocode.as_ref(),
            )
            .expect("partial specimen should include a root stop");
            assert!(!expected.external);
            assert_eq!(expected.va, root + 32);

            app.mode = Mode::Program;
            let ctx = Context::default();
            theme(&ctx);
            let frame = render_program(&ctx, &mut app);

            let button_text = format!("First unknown instruction {:#x}", expected.va);
            assert!(has_exact_text(&frame, "Local effects"));
            assert!(has_exact_text(&frame, "Listing"));

            click_exact(&ctx, &mut app, &frame, &button_text);

            assert_eq!(app.mode, Mode::Listing);
            assert_eq!(app.selected, expected.va);
            assert_eq!(app.back, vec![root]);
            assert!(app.forward.is_empty());

            app.history(false);
            assert_eq!(app.selected, root);
            app.history(true);
            assert_eq!(app.selected, expected.va);
        }
        Ok(())
    }

    #[test]
    fn partial_program_preserves_unsaved_drafts_on_jump() -> Result<()> {
        let (_dir, mut app) = open_workbench(&preview::elf_specimen())?;
        assert!(matches!(app.flow, Flow::Partial(_)));
        let root = app.graph.root;
        app.mode = Mode::Program;
        app.editor = "unsaved_name".into();
        app.field = "unsaved_note".into();

        let ctx = Context::default();
        theme(&ctx);
        let frame = render_program(&ctx, &mut app);
        let expected = first_unknown_target(
            root,
            &app.graph.lines,
            &app.traces,
            app.diagnostics.as_ref(),
            app.partial_pseudocode.as_ref(),
        )
        .expect("partial specimen should include a root stop");
        let button_text = format!("First unknown instruction {:#x}", expected.va);
        click_exact(&ctx, &mut app, &frame, &button_text);

        assert_eq!(app.mode, Mode::Program);
        assert_eq!(app.selected, root);
        assert_eq!(app.editor, "unsaved_name");
        assert_eq!(app.field, "unsaved_note");
        assert!(app.error.contains("Unsaved draft"));

        // Block-row stop link also preserves dirty editor/field drafts.
        app.error.clear();
        let frame = render_program(&ctx, &mut app);
        click_exact(&ctx, &mut app, &frame, &format!("stop {:#x}", root + 32));
        assert_eq!(app.mode, Mode::Program);
        assert_eq!(app.selected, root);
        assert_eq!(app.editor, "unsaved_name");
        assert_eq!(app.field, "unsaved_note");
        assert!(app.error.contains("Unsaved draft"));

        // Dirty type_target / type_spec drafts also block both jump actions.
        app.editor.clear();
        app.field.clear();
        app.type_target = "field:rdi:+0x0".into();
        app.type_spec = "uint32_t".into();
        app.error.clear();
        let frame = render_program(&ctx, &mut app);
        click_exact(&ctx, &mut app, &frame, &button_text);
        assert_eq!(app.mode, Mode::Program);
        assert_eq!(app.selected, root);
        assert_eq!(app.type_target, "field:rdi:+0x0");
        assert_eq!(app.type_spec, "uint32_t");
        assert!(app.error.contains("Unsaved draft"));

        app.error.clear();
        let frame = render_program(&ctx, &mut app);
        click_exact(&ctx, &mut app, &frame, &format!("{:#x}", root + 32));
        assert_eq!(app.mode, Mode::Program);
        assert_eq!(app.selected, root);
        assert_eq!(app.type_target, "field:rdi:+0x0");
        assert_eq!(app.type_spec, "uint32_t");
        assert!(app.error.contains("Unsaved draft"));
        Ok(())
    }

    #[test]
    fn partial_program_breakdown_shows_reasons_and_jumps_to_specific_stop_with_history()
    -> Result<()> {
        for bytes in [preview::elf_specimen(), preview::pe_specimen()] {
            let (_dir, mut app) = open_workbench(&bytes)?;
            assert!(matches!(app.flow, Flow::Partial(_)));
            let root = app.graph.root;

            app.mode = Mode::Program;
            let ctx = Context::default();
            theme(&ctx);
            let frame = render_program(&ctx, &mut app);

            assert!(has_exact_text(&frame, "4 / 7 modeled (57%)"));
            assert!(has_exact_text(&frame, "2 / 5 blocks modeled"));
            assert!(has_exact_text(&frame, "2 opaque stops"));
            assert!(has_exact_text(&frame, "0/1"));
            assert!(has_exact_text(&frame, "1/1"));
            assert!(has_exact_text(&frame, "3/3"));
            assert!(has_exact_text(&frame, "direct call needs closed flow"));
            assert!(has_exact_text(&frame, "unknown zero flag on branch"));
            assert!(has_exact_text(&frame, "unsupported instruction"));
            assert!(has_exact_text(&frame, "modeled"));

            // Filter to incomplete blocks and verify modeled rows hide cleanly.
            click_exact(&ctx, &mut app, &frame, "Incomplete (3)");
            let filtered = render_program(&ctx, &mut app);
            assert!(!has_exact_text(&filtered, "modeled"));
            assert!(has_exact_text(&filtered, "unknown zero flag on branch"));
            assert!(has_exact_text(&filtered, "unsupported instruction"));

            // Click the later opaque stop (not the first unknown button) and return via history.
            let second_stop = root + 32;
            click_exact(&ctx, &mut app, &filtered, &format!("stop {second_stop:#x}"));
            assert_eq!(app.mode, Mode::Listing);
            assert_eq!(app.selected, second_stop);
            assert_eq!(app.back, vec![root]);
            assert!(app.forward.is_empty());

            app.history(false);
            assert_eq!(app.selected, root);
            app.history(true);
            assert_eq!(app.selected, second_stop);
        }
        Ok(())
    }

    #[test]
    fn partial_program_large_block_with_skipped_jumps_to_exact_opaque_instruction() -> Result<()> {
        let mut code = Vec::with_capacity(1200);
        for _ in 0..40 {
            code.extend_from_slice(&[0x01, 0xf0]);
        }
        code.push(0xf8);
        for _ in 0..558 {
            code.extend_from_slice(&[0x01, 0xf0]);
        }
        code.push(0xc3);

        let bytes = preview::arithmetic(false, &code);
        let (_dir, mut app) = open_workbench(&bytes)?;
        assert!(matches!(app.flow, Flow::Partial(_)));
        let root = app.graph.root;
        let stop_va = root + 80;

        app.mode = Mode::Program;
        let ctx = Context::default();
        theme(&ctx);
        let frame = render_program(&ctx, &mut app);

        assert!(has_exact_text(
            &frame,
            &format!("First unknown instruction {stop_va:#x}")
        ));
        assert!(has_exact_text(&frame, "40 / 600 modeled (6%)"));
        assert!(has_exact_text(&frame, "559 skipped"));
        assert!(has_exact_text(&frame, "40/600  559 skipped"));
        assert!(has_exact_text(&frame, "unsupported instruction"));

        click_exact(&ctx, &mut app, &frame, &format!("stop {stop_va:#x}"));
        assert_eq!(app.mode, Mode::Listing);
        assert_eq!(app.selected, stop_va);
        assert_eq!(app.back, vec![root]);
        assert!(app.forward.is_empty());

        app.history(false);
        assert_eq!(app.selected, root);
        Ok(())
    }

    #[test]
    fn partial_program_without_opaque_and_wide_region_render_cleanly() -> Result<()> {
        // Missing target gap with no Op::Opaque.
        let missing = preview::arithmetic(false, &[0x01, 0xf0, 0xeb, 0x10]);
        let (_dir, mut app) = open_workbench(&missing)?;
        assert!(matches!(app.flow, Flow::Partial(_)));
        let root = app.graph.root;
        app.mode = Mode::Program;
        let ctx = Context::default();
        theme(&ctx);
        let frame = render_program(&ctx, &mut app);

        assert!(!has_text_containing(&frame, "First unknown instruction"));
        assert!(has_text_containing(
            &frame,
            "No block hit an opaque instruction"
        ));
        assert!(has_exact_text(&frame, "2 / 2 modeled (100%)"));
        click_exact(&ctx, &mut app, &frame, &format!("exit {:#x}", root + 2));
        assert_eq!(app.mode, Mode::Listing);
        assert_eq!(app.selected, root + 2);
        assert_eq!(app.back, vec![root]);
        app.history(false);
        assert_eq!(app.selected, root);

        // Entry cycle with no Op::Opaque and all instructions locally modeled.
        let cycle = preview::arithmetic(false, &[0x01, 0xf0, 0xeb, 0xfc]);
        let (_dir, mut app) = open_workbench(&cycle)?;
        assert!(matches!(app.flow, Flow::Partial(_)));
        app.mode = Mode::Program;
        let ctx = Context::default();
        theme(&ctx);
        let frame = render_program(&ctx, &mut app);

        // `cycle at entry` explicitly records the entry block VA in diagnostics.
        assert!(has_exact_text(
            &frame,
            &format!("First unknown instruction {:#x}", app.graph.root)
        ));
        assert!(has_text_containing(
            &frame,
            "No block hit an opaque instruction"
        ));
        assert!(has_exact_text(&frame, "2 / 2 modeled (100%)"));
        assert!(has_exact_text(&frame, "modeled"));

        // Wide region with 401 blocks stays virtualized in the viewport.
        let wide = preview::wide_specimen(200);
        let (_dir, mut app) = open_workbench(&wide)?;
        assert!(matches!(app.flow, Flow::Partial(_)));
        app.mode = Mode::Program;
        let ctx = Context::default();
        theme(&ctx);
        let frame = render_program(&ctx, &mut app);

        assert!(has_exact_text(&frame, "1 / 401 modeled (0%)"));
        let visible_stops = frame
            .shapes
            .iter()
            .filter(|shape| match &shape.shape {
                Shape::Text(t) => t.galley.text().starts_with("stop 0x"),
                _ => false,
            })
            .count();
        assert!(visible_stops > 0 && visible_stops < 40);
        Ok(())
    }
}
