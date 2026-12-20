//! Dedicated call-site view. Keeps unknown targets explicit and reanalysis opt-in.
use super::*;
use revium_analysis::semantics::{CallSite, call_sites};

const ROW_H: f32 = 24.;
const COLS: [f32; 4] = [10., 133., 266., 388.];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CallFilter {
    #[default]
    All,
    Direct,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CallsState {
    filter: CallFilter,
    selected: Option<u64>,
}

fn target_counts(sites: &[CallSite]) -> (usize, usize) {
    let direct = sites.iter().filter(|s| s.target.is_some()).count();
    (direct, sites.len() - direct)
}

fn filter_indices(sites: &[CallSite], filter: CallFilter) -> Vec<usize> {
    sites
        .iter()
        .enumerate()
        .filter_map(|(i, s)| match filter {
            CallFilter::All => Some(i),
            CallFilter::Direct => s.target.is_some().then_some(i),
            CallFilter::Unknown => s.target.is_none().then_some(i),
        })
        .collect()
}

fn resolve_selected(
    sites: &[CallSite],
    visible: &[usize],
    stored: Option<u64>,
    workbench: u64,
    prefer_wb: bool,
) -> Option<usize> {
    let find = |va: u64| visible.iter().copied().find(|&i| sites[i].site == va);
    if prefer_wb && let Some(i) = find(workbench) {
        return Some(i);
    }
    stored
        .and_then(find)
        .or_else(|| find(workbench))
        .or_else(|| visible.first().copied())
}

fn state_tag(site: &CallSite) -> (&'static str, Color32) {
    if site.target.is_none() {
        ("unknown", GOLD)
    } else if site.verified {
        ("verified", TEAL)
    } else {
        ("unverified", GOLD)
    }
}

fn caution_note(site: &CallSite) -> Option<&'static str> {
    if site.target.is_none() {
        Some("The target is unresolved. Arguments and return values are not proven.")
    } else if !site.verified {
        Some("Register observations alone cannot establish the callee’s effects.")
    } else {
        None
    }
}

fn listing_link(ui: &mut Ui, va: u64, in_graph: bool, tip: &str, jump: &mut Option<u64>) {
    if in_graph {
        if ui
            .link(mono(format!("{va:#x}"), TEAL))
            .on_hover_text(tip)
            .clicked()
        {
            *jump = Some(va);
        }
    } else {
        ui.label(mono(format!("{va:#x} (outside current graph)"), GOLD));
    }
}

impl Workbench {
    fn call_target_name(&self, va: u64) -> Option<String> {
        self.log
            .labels
            .get(&va)
            .or_else(|| self.graph.functions.get(&va)?.first())
            .or_else(|| self.browser.catalog.as_ref()?.rows.get(&va)?.names.first())
            .cloned()
    }

    fn call_details(
        &self,
        ui: &mut Ui,
        site: &CallSite,
        jump: &mut Option<u64>,
        analyze: &mut Option<u64>,
    ) {
        let proven = site.verified && site.target.is_some();
        let (tag, tag_color) = state_tag(site);
        ui.horizontal_wrapped(|ui| {
            ui.label(mono("SITE", MUTED));
            listing_link(
                ui,
                site.site,
                self.line(site.site).is_some(),
                "Open call site in Listing",
                jump,
            );
            if let Some(line) = self.graph.lines.get(&site.site) {
                ui.label(mono(&line.text, PAPER));
            }
            ui.separator();
            ui.label(mono(tag.to_uppercase(), tag_color));
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(mono("TARGET", MUTED));
            if let Some(target) = site.target {
                let in_graph = self.graph.lines.contains_key(&target);
                let label = self.call_target_name(target).map_or_else(|| format!("{target:#x}"), |n| format!("{target:#x}  {n}"));
                ui.label(mono(label, if proven { TEAL } else { PAPER }));
                if target == self.graph.root { ui.label(mono("(current root)", MUTED)); }
                else if !in_graph { ui.label(mono("(outside current graph)", GOLD)); }
                let tip = if in_graph { "Explicitly reanalyze this direct call target as the active region" }
                    else { "Target lies outside the current graph. Explicitly reanalyze it as the active region." };
                if ui.button(mono(format!("Analyze target {target:#x}"), TEAL)).on_hover_text(tip).clicked() { *analyze = Some(target); }
            } else {
                ui.label(mono("unknown target (reanalysis unavailable)", GOLD));
            }
            ui.separator();
            ui.label(mono("RESUME", MUTED));
            if let Some(va) = site.resume {
                listing_link(ui, va, self.line(va).is_some(), "Open resume instruction in Listing", jump);
            } else {
                ui.label(mono(if proven { "None modeled" } else { "Unknown / no modeled resume" }, if proven { MUTED } else { GOLD }));
            }
        });
        if let Some(note) = caution_note(site) {
            ui.colored_label(GOLD, note);
        }
        if !site.setup.is_empty() || site.resume_read.is_some() {
            ui.horizontal_wrapped(|ui| {
                if !site.setup.is_empty() {
                    ui.label(mono("BEFORE", MUTED));
                    for w in &site.setup {
                        ui.label(mono(w.register, PAPER));
                        listing_link(
                            ui,
                            w.site,
                            true,
                            "Last observed write in the caller block. Argument use is uncertain.",
                            jump,
                        );
                    }
                }
            });
            if let Some(va) = site.resume_read {
                ui.horizontal_wrapped(|ui| {
                    ui.label(mono("AFTER", MUTED));
                    ui.label(mono("eax/rax read", PAPER));
                    listing_link(
                        ui,
                        va,
                        true,
                        "Observed read before a write in the continuation block",
                        jump,
                    );
                });
            }
        }
        if !proven {
            return;
        }
        ui.separator();
        for input in &site.inputs {
            ui.horizontal_wrapped(|ui| {
                let label = input
                    .argument_position
                    .map_or_else(|| "LIVE-IN".to_owned(), |pos| format!("ARG #{pos}"));
                ui.label(mono(label, MUTED));
                ui.label(mono(input.register, PAPER));
                if let Some(va) = input.producer {
                    ui.label(mono("written at", MUTED));
                    listing_link(ui, va, true, "Open the last write before this call", jump);
                } else {
                    ui.label(mono("from entry", MUTED));
                }
                ui.label(mono("first read", MUTED));
                listing_link(ui, input.first_read, true, "First read in this leaf", jump);
            });
        }
        if let (Some(writer), Some(leave)) = (site.result_writer, site.return_site) {
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("RESULT", MUTED));
                ui.label(mono("accumulator", PAPER));
                ui.label(mono("written at", MUTED));
                listing_link(ui, writer, true, "Open the result write", jump);
                ui.label(mono("return at", MUTED));
                listing_link(ui, leave, true, "Open the return instruction", jump);
            });
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(mono("REGISTER WRITES", MUTED));
            ui.label(mono(site.clobbers.join(", "), PAPER));
        });
    }

    pub(super) fn calls_panel(&mut self, ui: &mut Ui) {
        let pe = self.view.bytes.starts_with(b"MZ");
        let sites = self
            .call_rows
            .get_or_init(|| call_sites(&self.graph, &self.traces, &self.flow, pe))
            .as_slice();
        let (direct, unknown) = target_counts(sites);
        let state_id = Id::new(("calls-state", self.graph.root));
        let mut state = ui
            .ctx()
            .data(|d| d.get_temp::<CallsState>(state_id).unwrap_or_default());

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
            ui.label(mono(if pe { "Windows x64" } else { "System V" }, MUTED));
            if self.browser.local || self.graph.local_only {
                ui.label(mono("LOCAL", GOLD));
            }
            ui.separator();
            for (filter, label, base) in [
                (CallFilter::All, format!("All ({})", sites.len()), PAPER),
                (CallFilter::Direct, format!("Direct ({direct})"), TEAL),
                (
                    CallFilter::Unknown,
                    format!("Unknown ({unknown})"),
                    if unknown > 0 { GOLD } else { MUTED },
                ),
            ] {
                let active = state.filter == filter;
                let tint = if active && filter == CallFilter::Unknown {
                    GOLD
                } else if active {
                    TEAL
                } else {
                    base
                };
                if ui.selectable_label(active, mono(label, tint)).clicked() {
                    state.filter = filter;
                }
            }
        });
        ui.colored_label(
            MUTED,
            "Select a call to inspect its inputs. Click a linked address to open the listing.",
        );
        ui.separator();

        let visible = filter_indices(sites, state.filter);
        if sites.is_empty() || visible.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    MUTED,
                    if sites.is_empty() {
                        "No call sites in this region."
                    } else {
                        "No call sites match this filter."
                    },
                );
                if !sites.is_empty() && ui.button("Show all").clicked() {
                    state.filter = CallFilter::All;
                }
            });
            ui.ctx().data_mut(|d| d.insert_temp(state_id, state));
            return;
        }

        let active_idx =
            resolve_selected(sites, &visible, state.selected, self.selected, self.scroll);
        let (mut select_site, mut jump, mut analyze) = (None, None, None);
        let avail_w = ui.available_width().max(360.);
        let (hdr, _) = ui.allocate_exact_size(vec2(avail_w, 18.), Sense::hover());
        for (x, title) in COLS
            .into_iter()
            .zip(["SITE", "TARGET", "RESUME", "EVIDENCE"])
        {
            ui.painter_at(hdr).text(
                hdr.left_center() + vec2(x, 0.),
                Align2::LEFT_CENTER,
                title,
                FontId::monospace(12.),
                MUTED,
            );
        }
        let avail_h = ui.available_height().max(110.);
        let list_h = ((ROW_H + ui.spacing().item_spacing.y) * visible.len() as f32 + 4.)
            .clamp(36., (avail_h * 0.43).max(36.));
        let detail_h = (avail_h - list_h - 10.).max(48.);

        ui.allocate_ui(vec2(avail_w, list_h), |ui| {
            ui.set_max_height(list_h);
            let mut scroll = ScrollArea::vertical().id_salt(("calls-list", self.graph.root, state.filter as u8)).auto_shrink([false, false]);
            let stride = ROW_H + ui.spacing().item_spacing.y;
            if self.scroll && let Some(pos) = active_idx.and_then(|idx| visible.iter().position(|&i| i == idx)) {
                let limit = (visible.len() as f32 * stride - list_h).max(0.);
                scroll = scroll.vertical_scroll_offset((pos as f32 * stride - list_h / 2.).clamp(0., limit));
            }
            let row_w = ui.available_width().max(340.);
            scroll.show_rows(ui, ROW_H, visible.len(), |ui, range| {
                for &idx in &visible[range] {
                    let site = &sites[idx];
                    let (active, proven) = (active_idx == Some(idx), site.verified && site.target.is_some());
                    let (tag, tag_color) = state_tag(site);
                    let (rect, resp) = ui.allocate_exact_size(vec2(row_w, ROW_H), Sense::click());
                    let paint = ui.painter_at(rect);
                    if active || resp.hovered() { paint.rect_filled(rect, 3., if active { ACTIVE } else { PANEL }); }
                    paint.line_segment([rect.left_top() + vec2(2., 2.), rect.left_bottom() + vec2(2., -2.)], Stroke::new(if active { 4.0_f32 } else { 2.0_f32 }, if proven { TEAL } else { GOLD }));
                    let site_col = format!("{:#x}", site.site);
                    let address=|a:Option<u64>|a.map_or_else(||"unknown".to_owned(),|v|format!("{v:#x}"));
                    let target_col=address(site.target);
                    let resume_col=address(site.resume);
                    let cells = [site_col.as_str(), target_col.as_str(), resume_col.as_str(), site.status.as_str()];
                    let colors = [if active { TEAL } else { PAPER }, if site.target.is_some() { PAPER } else { GOLD }, PAPER, tag_color];
                    for ((x, text), color) in COLS.into_iter().zip(cells).zip(colors) {
                        paint.text(rect.left_center() + vec2(x, 0.), Align2::LEFT_CENTER, text, FontId::monospace(14.), color);
                    }
                    let tip = format!("Site {site_col}  ->  {}\nState: {tag}\nStatus: {}\nClick to inspect, double-click for Listing", site.target.map_or_else(|| "unknown target".into(), |t| format!("{t:#x}")), site.status);
                    let resp = resp.on_hover_text(tip);
                    if resp.double_clicked() { jump = Some(site.site); } else if resp.clicked() { select_site = Some(site.site); }
                }
            });
        });

        ui.add_space(4.);
        if let Some(idx) = active_idx {
            let site = &sites[idx];
            ui.allocate_ui(vec2(avail_w, detail_h), |ui| {
                ui.set_max_height(detail_h);
                Frame::new()
                    .fill(PANEL)
                    .inner_margin(Margin::symmetric(12, 8))
                    .corner_radius(4.)
                    .show(ui, |ui| {
                        ui.set_min_width((avail_w - 24.).max(300.));
                        ScrollArea::vertical()
                            .id_salt(("calls-detail", self.graph.root, site.site))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                self.call_details(ui, site, &mut jump, &mut analyze);
                            });
                    });
            });
        }

        if let Some(va) = select_site {
            state.selected = Some(va);
            self.go(va);
        } else if self.scroll
            && let Some(idx) = active_idx
            && sites[idx].site == self.selected
        {
            state.selected = Some(self.selected);
        }
        ui.ctx().data_mut(|d| d.insert_temp(state_id, state));
        if let Some(target) = analyze {
            self.request_region(Some(target));
            ui.ctx().request_repaint();
        } else if let Some(va) = jump {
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

    fn sample(site: u64, target: Option<u64>, resume: Option<u64>, verified: bool) -> CallSite {
        CallSite {
            site,
            target,
            resume,
            verified,
            inputs: vec![],
            setup: vec![],
            resume_read: None,
            return_site: None,
            result_writer: None,
            status: if verified {
                "Verified leaf".into()
            } else {
                "Unverified call".into()
            },
            arguments: vec![],
            result: None,
            clobbers: vec![],
        }
    }

    fn collect_text(shape: &Shape, out: &mut Vec<String>) {
        match shape {
            Shape::Text(t) => out.push(t.galley.text().to_owned()),
            Shape::Vec(list) => list.iter().for_each(|item| collect_text(item, out)),
            _ => {}
        }
    }

    fn render_calls_text(ctx: &Context, app: &mut Workbench) -> Vec<String> {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900., 600.))),
            ..Default::default()
        };
        let out = ctx.run(input, |ctx| {
            CentralPanel::default()
                .frame(frame(INK))
                .show(ctx, |ui| app.calls_panel(ui));
        });
        let mut texts = Vec::new();
        for clipped in &out.shapes {
            collect_text(&clipped.shape, &mut texts);
        }
        texts
    }

    fn test_workbench(bytes: &[u8]) -> Result<(tempfile::TempDir, Workbench)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("calls.revium");
        let image = Image::parse(bytes)?;
        let mut wire = Vec::new();
        render(None, bytes, &mut wire)?;
        Project::import(&path, bytes, &Manifest::decode(&wire, bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        Ok((
            dir,
            Workbench::new("Calls".into(), db, view, log, image.explain(None)?),
        ))
    }

    #[test]
    fn selecting_the_next_call_exposes_its_producer_and_region_change_invalidates_rows()
    -> Result<()> {
        let bytes = preview::relay(false);
        let (_dir, mut app) = test_workbench(&bytes)?;
        let root = app.graph.root;
        let ctx = Context::default();
        theme(&ctx);
        let first = render_calls_text(&ctx, &mut app);
        assert!(first.iter().any(|t| t == "ARG #1"));
        app.go(root + 5);
        app.scroll = true;
        let second = render_calls_text(&ctx, &mut app);
        assert!(second.iter().any(|t| t == "LIVE-IN"));
        assert!(second.iter().any(|t| t == &format!("{:#x}", root + 16)));
        assert!(second.iter().any(|t| t == "ARG #2"));
        let image = Image::parse(&bytes)?;
        app.apply_region(image.explain_local(None)?)?;
        assert!(app.call_rows.get().is_none());
        let partial = render_calls_text(&ctx, &mut app);
        assert!(partial.iter().any(|t| t.contains("outside current graph")));
        assert!(!partial.iter().any(|t| t.starts_with("ARG #")));
        app.apply_region(image.explain_local(Some(revium_core::Va(root + 14)))?)?;
        let leaf = render_calls_text(&ctx, &mut app);
        assert!(leaf.iter().any(|t| t.contains("No call sites")));
        Ok(())
    }

    #[test]
    fn counts_filtering_and_crowded_selection() {
        assert_eq!(target_counts(&[]), (0, 0));
        assert_eq!(resolve_selected(&[], &[], None, 0x1000, false), None);

        let mixed = [
            sample(0x1000, Some(0x2000), Some(0x1005), true),
            sample(0x1010, Some(0x9000), Some(0x1015), false),
            sample(0x1020, None, Some(0x1022), false),
        ];
        assert_eq!(target_counts(&mixed), (2, 1));
        let all = filter_indices(&mixed, CallFilter::All);
        assert_eq!(all, vec![0, 1, 2]);
        assert_eq!(filter_indices(&mixed, CallFilter::Direct), vec![0, 1]);
        assert_eq!(filter_indices(&mixed, CallFilter::Unknown), vec![2]);
        assert_eq!(
            resolve_selected(&mixed, &all, Some(0x1010), 0x1020, false),
            Some(1)
        );
        assert_eq!(
            resolve_selected(&mixed, &all, Some(0x1010), 0x1020, true),
            Some(2)
        );
        assert_eq!(
            resolve_selected(&mixed, &[2], Some(0x1010), 0x1000, false),
            Some(2)
        );

        let crowded: Vec<_> = (0..250u64)
            .map(|i| {
                sample(
                    0x4000 + i * 8,
                    (i % 5 != 0).then_some(0x8000 + i * 16),
                    Some(0x4005 + i * 8),
                    i % 3 == 0,
                )
            })
            .collect();
        assert_eq!(target_counts(&crowded), (200, 50));
        let direct = filter_indices(&crowded, CallFilter::Direct);
        assert_eq!(direct.len(), 200);
        assert_eq!(
            resolve_selected(&crowded, &direct, Some(0x4000 + 201 * 8), 0x4000, false),
            Some(201)
        );
    }

    #[test]
    fn unknown_and_unverified_never_imply_safety() {
        let unknown = sample(0x3000, None, None, false);
        assert_eq!(state_tag(&unknown), ("unknown", GOLD));
        assert!(caution_note(&unknown).is_some_and(|n| n.contains("not proven")));
        let unverified = sample(0x3010, Some(0x4000), Some(0x3015), false);
        assert_eq!(state_tag(&unverified), ("unverified", GOLD));
        assert!(caution_note(&unverified).is_some());

        let verified = sample(0x3020, Some(0x4000), Some(0x3025), true);
        assert_eq!(state_tag(&verified), ("verified", TEAL));
        assert!(caution_note(&verified).is_none());
    }

    #[test]
    fn calls_panel_renders_empty_and_direct_call_fixtures() -> Result<()> {
        let ctx = Context::default();
        theme(&ctx);

        let (_empty_dir, mut empty_app) = test_workbench(&preview::diamond(false))?;
        let empty_root = empty_app.graph.root;
        let empty_text = render_calls_text(&ctx, &mut empty_app);
        assert!(
            empty_text
                .iter()
                .any(|t| t.contains(&format!("Root {empty_root:#x}")))
        );
        assert!(
            empty_text
                .iter()
                .any(|t| t.contains("No call sites in this region."))
        );

        for pe in [false, true] {
            let (_dir, mut app) = test_workbench(&preview::relay(pe))?;
            let root = app.graph.root;
            let texts = render_calls_text(&ctx, &mut app);
            assert!(texts.iter().any(|t| t.contains(&format!("Root {root:#x}"))));
            assert!(texts.iter().any(|t| t.starts_with("Direct (")));
            assert!(texts.iter().any(|t| t.starts_with("Unknown (")));
            assert!(texts.iter().any(|t| t.starts_with("Analyze target 0x")));
            assert_eq!(app.graph.root, root);
        }
        Ok(())
    }
}
