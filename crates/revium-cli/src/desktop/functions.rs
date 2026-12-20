//! Explicit local reanalysis. Never enlarge an already approved projection.
use super::*;
mod cache;
use cache::{Cache, Key as CacheKey};
use revium_analysis::functions::Catalog;
use std::{thread, time::Duration};

#[derive(Default)]
pub(super) struct Browser {
    pub catalog: Option<Catalog>,
    filter: String,
    pub cursor: Option<u64>,
    pending: Option<thread::JoinHandle<Result<Reply>>>,
    failed: bool,
    cache: Cache,
    initial_region: Option<CacheKey>,
}
enum Reply {
    Index(Catalog),
    Region(Box<Region>),
}

struct Region {
    key: CacheKey,
    raw: Box<[u8]>,
    report: Report,
}

impl Browser {
    pub(super) fn remember_initial(&mut self, snapshot: &str, root: u64, raw: Vec<u8>) {
        let key = CacheKey::new(snapshot, root);
        self.initial_region = Some(key.clone());
        self.cache.insert(key, raw.into_boxed_slice());
    }
}

pub(super) fn discover(bytes: &[u8], start: Option<u64>) -> Result<Catalog> {
    let raw = worker::run(bytes, Some(Query::Functions { start, json: true }), false)?;
    Ok(serde_json::from_slice(&raw)?)
}

fn read_region(
    key: CacheKey,
    bytes: &[u8],
    cached: Option<Box<[u8]>>,
    fresh: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Region> {
    let verify = |raw: &[u8]| -> Result<Report> {
        let report: Report = serde_json::from_slice(raw)?;
        anyhow::ensure!(
            report.graph.root == key.root,
            "reader returned a different root"
        );
        report.verify_sources(bytes)?;
        Ok(report)
    };
    if let Some(raw) = cached
        && let Ok(report) = verify(&raw)
    {
        return Ok(Region { key, raw, report });
    }
    let raw = fresh()?.into_boxed_slice();
    let report = verify(&raw)?;
    Ok(Region { key, raw, report })
}

impl Workbench {
    pub(super) fn function_tabs(&mut self, ui: &mut Ui) {
        if self.browser.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading region…");
            });
            return;
        }
        let mut roots = self.browser.cache.roots(&self.view.id);
        if !roots.contains(&self.graph.root) {
            roots.push(self.graph.root);
        }
        if roots.len() < 2 {
            return;
        }
        roots.sort_unstable();
        ScrollArea::horizontal()
            .id_salt("verified-regions")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(mono("RECENT", MUTED));
                    for root in roots {
                        let active = root == self.graph.root;
                        if ui
                            .selectable_label(
                                active,
                                mono(format!("sub_{root:x}"), if active { TEAL } else { PAPER }),
                            )
                            .clicked()
                            && !active
                        {
                            self.request_region(Some(root));
                            ui.ctx().request_repaint();
                        }
                    }
                });
            });
    }

    fn request_region(&mut self, va: Option<u64>) {
        if self.browser.pending.is_some() {
            return;
        }
        let data = self.view.bytes.clone();
        let root = self.graph.root;
        self.error.clear();
        self.browser.failed = false;
        let lookup = va.map(|va| {
            let key = CacheKey::new(&self.view.id, va);
            let cached = self.browser.cache.take(&key);
            (key, cached)
        });
        self.browser.pending = Some(thread::spawn(move || {
            let Some((key, cached)) = lookup else {
                return Ok(Reply::Index(discover(&data, Some(root))?));
            };
            let start = Some(key.root);
            let region = read_region(key, &data, cached, || {
                worker::run(
                    &data,
                    Some(Query::Explain {
                        start,
                        json: true,
                        effects: false,
                    }),
                    false,
                )
            })?;
            Ok(Reply::Region(Box::new(region)))
        }));
    }
    pub(super) fn apply_region(&mut self, report: Report) -> Result<()> {
        anyhow::ensure!(
            self.editor
                == self
                    .log
                    .labels
                    .get(&self.selected)
                    .map_or("", String::as_str)
                && self.field
                    == self
                        .log
                        .fields
                        .get(&self.selected)
                        .map_or("", String::as_str),
            "Save or clear the draft before changing functions"
        );
        self.covered = report.covered();
        self.routes = routes(&report.graph);
        self.unresolved = report
            .graph
            .edges
            .iter()
            .filter(|e| report.graph.unresolved(e))
            .count();
        self.selected = report.graph.root;
        self.browser.cursor = Some(self.selected);
        if let Some(catalog) = &mut self.browser.catalog {
            for (&va, candidate) in &mut catalog.rows {
                candidate.selected = va == self.selected;
            }
        }
        self.graph = report.graph;
        self.traces = report.traces;
        self.flow = report.flow;
        self.decompiler.clear();
        self.back.clear();
        self.forward.clear();
        self.search.clear();
        self.mode = if matches!(self.flow, Flow::Ready(_)) {
            Mode::Program
        } else {
            Mode::Listing
        };
        self.refresh();
        Ok(())
    }
    pub(super) fn poll_browser(&mut self, ctx: &Context) {
        let Some(task) = self.browser.pending.as_ref() else {
            return;
        };
        if !task.is_finished() {
            ctx.request_repaint_after(Duration::from_millis(20));
            return;
        }
        let result = self
            .browser
            .pending
            .take()
            .unwrap()
            .join()
            .map_err(|_| anyhow::anyhow!("Function worker stopped"))
            .and_then(|r| r)
            .and_then(|reply| match reply {
                Reply::Index(c) => {
                    self.browser.catalog = Some(c);
                    self.browser.cursor = Some(self.graph.root);
                    Ok(())
                }
                Reply::Region(region) => {
                    let Region { key, raw, report } = *region;
                    anyhow::ensure!(
                        key.is_current(&self.view.id),
                        "The snapshot changed while reading the selected region"
                    );
                    self.browser.cache.insert(key, raw);
                    self.apply_region(report)
                }
            });
        if let Err(e) = result {
            self.browser.failed = true;
            self.error = e.to_string()
        }
    }
    pub(super) fn functions(&mut self, ui: &mut Ui) {
        if self.browser.pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading the selected snapshot…");
            });
            return;
        }
        let Some(catalog) = &self.browser.catalog else {
            if !self.browser.failed || ui.button("Retry discovery").clicked() {
                self.request_region(None);
                ui.ctx().request_repaint();
            }
            return;
        };
        let initial = self
            .browser
            .initial_region
            .as_ref()
            .filter(|key| key.is_current(&self.view.id))
            .map(|key| key.root)
            .filter(|va| *va != self.graph.root && !catalog.rows.contains_key(va));
        if let Some(va) = initial
            && ui.button("Return to initial region").clicked()
        {
            self.request_region(Some(va));
            ui.ctx().request_repaint();
            return;
        }
        let refresh = ui
            .horizontal_wrapped(|ui| {
                ui.label(mono(format!("Candidates {}", catalog.rows.len()), TEAL));
                ui.separator();
                ui.add(
                    TextEdit::singleline(&mut self.browser.filter)
                        .hint_text("Name, address or evidence")
                        .desired_width(240.),
                );
                if ui.button("Refresh from current root").clicked() {
                    self.browser.failed = false;
                    self.browser.filter.clear();
                    return true;
                }
                false
            })
            .inner;
        if refresh {
            self.request_region(None);
            ui.ctx().request_repaint();
            return;
        }
        ui.colored_label(MUTED,"Select a candidate to analyze its region. The current graph stays available until the new analysis succeeds.");
        if catalog.truncated || catalog.rejected > 0 {
            ui.colored_label(
                GOLD,
                format!(
                    "Rejected {}    Truncated {}",
                    catalog.rejected, catalog.truncated
                ),
            );
        }
        for message in &catalog.diagnostics {
            ui.colored_label(MUTED, message);
        }
        ui.separator();
        let needle = self.browser.filter.to_lowercase();
        let rows: Vec<_> = catalog
            .rows
            .iter()
            .filter_map(|(&va, c)| {
                let name = c.label(va);
                let evidence = c.evidence();
                format!("{va:#x} {name} {} {evidence}", c.names.join(" "))
                    .to_lowercase()
                    .contains(&needle)
                    .then_some((va, c, name, evidence))
            })
            .collect();
        if rows.is_empty() {
            ui.label("No matching candidates");
            self.browser.cursor = None;
            return;
        }
        let old = self.browser.cursor.or(Some(self.graph.root));
        let mut index = rows.iter().position(|r| Some(r.0) == old).unwrap_or(0);
        let key = |k| !ui.ctx().wants_keyboard_input() && ui.input(|i| i.key_pressed(k));
        let moving = key(Key::ArrowUp) || key(Key::ArrowDown);
        if key(Key::ArrowUp) {
            index = index.saturating_sub(1);
        }
        if key(Key::ArrowDown) {
            index = (index + 1).min(rows.len() - 1);
        }
        let active = rows[index].0;
        self.browser.cursor = Some(active);
        let mut go = key(Key::Enter).then_some(active);
        ScrollArea::vertical().id_salt("candidates").show(ui, |ui| {
            for (va, c, name, evidence) in rows {
                let row = ui.horizontal_wrapped(|ui| {
                    if ui.link(mono(format!("{va:#x}"), TEAL)).clicked() {
                        go = Some(va)
                    }
                    if ui
                        .selectable_label(active == va, mono(&name, PAPER))
                        .on_hover_text(c.names.join("\n"))
                        .clicked()
                    {
                        go = Some(va)
                    }
                    ui.label(mono(evidence, MUTED));
                });
                if moving && active == va {
                    row.response.scroll_to_me(None);
                }
            }
        });
        if let Some(va) = go {
            self.request_region(Some(va));
            ui.ctx().request_repaint()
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
    use std::time::Instant;

    fn render_region(bytes: &[u8], start: Option<u64>) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        render(
            Some(Query::Explain {
                start,
                json: true,
                effects: false,
            }),
            bytes,
            &mut raw,
        )?;
        Ok(raw)
    }

    #[test]
    fn fresh_and_cached_reports_agree_at_both_roots_on_elf_and_pe() -> Result<()> {
        for pe in [false, true] {
            let bytes = preview::leaf(pe);
            let root = Image::parse(&bytes)?.entry().unwrap().0;
            let mut cache = Cache::default();
            // The initial query may omit an explicit root.
            let initial = render_region(&bytes, None)?;
            cache.insert(CacheKey::new("snapshot", root), initial.into_boxed_slice());
            for va in [root + 12, root, root + 12] {
                let key = CacheKey::new("snapshot", va);
                let cached = cache.take(&key);
                let hit = cached.is_some();
                let mut ran = false;
                let region = read_region(key, &bytes, cached, || {
                    ran = true;
                    render_region(&bytes, Some(va))
                })?;
                assert_eq!(ran, !hit);
                assert_eq!(region.report.graph.root, va);
                assert_eq!(&*region.raw, render_region(&bytes, Some(va))?);
                assert_eq!(serde_json::to_vec(&region.report)?, &*region.raw);
                cache.insert(region.key, region.raw);
            }
        }
        Ok(())
    }

    #[test]
    fn contextual_results_replay_identically_with_a_verified_cache_hit() -> Result<()> {
        for pe in [false, true] {
            for bytes in [preview::blend(pe), preview::weights(pe)] {
                let root = Image::parse(&bytes)?.entry().unwrap().0;
                let fresh = render_region(&bytes, Some(root))?;
                let key = CacheKey::new("fixture", root);
                let mut cache = Cache::default();
                cache.insert(key.clone(), fresh.clone().into_boxed_slice());
                let raw = cache.take(&key);
                let hit = read_region(key, &bytes, raw, || {
                    anyhow::bail!("unexpected recomputation")
                })?;
                assert_eq!(&*hit.raw, fresh);
                assert_eq!(render_region(&bytes, None)?, fresh);
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_cached_replies_run_fresh_and_invalid_fresh_replies_fail() -> Result<()> {
        let bytes = preview::leaf(false);
        let root = Image::parse(&bytes)?.entry().unwrap().0;
        let raw = render_region(&bytes, Some(root))?;
        let wrong_root = render_region(&bytes, Some(root + 12))?;
        let mut changed = bytes.clone();
        let report: Report = serde_json::from_slice(&raw)?;
        let offset = usize::try_from(report.graph.lines[&root].file)?;
        changed[offset + 2] ^= 1;
        let changed_raw = render_region(&changed, Some(root))?;
        assert_ne!(raw, changed_raw);
        for invalid in [vec![b'{'], wrong_root, raw] {
            let key = CacheKey::new("changed snapshot", root);
            let region = read_region(
                key,
                &changed,
                Some(invalid.clone().into_boxed_slice()),
                || Ok(changed_raw.clone()),
            )?;
            assert_eq!(&*region.raw, changed_raw);
            let key = CacheKey::new("changed snapshot", root);
            assert!(read_region(key, &changed, None, || Ok(invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn workbench_reaffirms_hits_and_preserves_the_draft_guard() -> Result<()> {
        let bytes = preview::leaf(false);
        let image = Image::parse(&bytes)?;
        let root = image.entry().unwrap().0;
        let other = root + 12;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cache.revium");
        let mut wire = Vec::new();
        render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let mut app = Workbench::new("Cache".into(), db, view, log, image.explain(None)?);
        app.browser.catalog = Some(image.functions(None)?);
        app.browser
            .remember_initial(&app.view.id, root, render_region(&bytes, None)?);
        app.browser.cache.insert(
            CacheKey::new(&app.view.id, other),
            render_region(&bytes, Some(other))?.into_boxed_slice(),
        );

        let ctx = Context::default();
        let finish = |app: &mut Workbench| {
            let start = Instant::now();
            while app.browser.pending.is_some() {
                assert!(start.elapsed() < Duration::from_secs(5));
                app.poll_browser(&ctx);
                thread::sleep(Duration::from_millis(1));
            }
        };
        let switch = |app: &mut Workbench, va| {
            app.request_region(Some(va));
            finish(app);
        };
        app.editor = "pending".into();
        switch(&mut app, other);
        assert_eq!(app.graph.root, root);
        assert_eq!(app.editor, "pending");
        assert!(app.error.contains("draft"));
        app.editor.clear();
        app.save(Action::Rename("Initial label".into()));
        assert!(app.log.revision > 0);
        switch(&mut app, other);
        assert_eq!(app.graph.root, other);
        assert!(app.error.is_empty(), "{}", app.error);
        switch(&mut app, root);
        assert_eq!(app.graph.root, root);
        assert_eq!(app.editor, "Initial label");

        // An appended byte outside the observed spans changes the immutable
        // input identity even though the previous report's spans still match.
        let mut changed = bytes;
        changed.push(0);
        wire.clear();
        render(None, &changed, &mut wire)?;
        let new_id = Project::import(&path, &changed, &Manifest::decode(&wire, &changed)?)?;
        assert_ne!(app.view.id, new_id);
        app.request_region(Some(other));
        app.view = app.db.load(Some(&new_id))?;
        finish(&mut app);
        assert_eq!(app.graph.root, root);
        assert!(app.error.contains("snapshot changed"));
        Ok(())
    }

    #[test]
    #[ignore = "local release timing on owned fixtures"]
    fn measure_region_reuse() -> Result<()> {
        const RUNS: usize = 101;
        for (name, bytes) in [
            ("ELF leaf", preview::leaf(false)),
            ("PE leaf", preview::leaf(true)),
            ("ELF 63 choices", preview::wide_specimen(63)),
        ] {
            let root = Image::parse(&bytes)?.entry().unwrap().0;
            let key = || CacheKey::new("measurement snapshot", root);
            let mut cache = Cache::default();
            cache.insert(key(), render_region(&bytes, Some(root))?.into_boxed_slice());
            let mut cold = Vec::with_capacity(RUNS);
            let mut warm = Vec::with_capacity(RUNS);
            for _ in 0..RUNS {
                let start = Instant::now();
                let fresh = read_region(key(), &bytes, None, || render_region(&bytes, Some(root)))?;
                cold.push(start.elapsed());

                let start = Instant::now();
                let cached = read_region(key(), &bytes, cache.take(&key()), || {
                    anyhow::bail!("reused analysis should skip rendering")
                })?;
                warm.push(start.elapsed());
                assert_eq!(cached.raw, fresh.raw);
                cache.insert(cached.key, cached.raw);
            }
            cold.sort_unstable();
            warm.sort_unstable();
            println!(
                "{name}: {} serialized bytes, median fresh {} ns, median reused {} ns ({RUNS} pairs; in-process renderer)",
                cache.take(&key()).unwrap().len(),
                cold[RUNS / 2].as_nanos(),
                warm[RUNS / 2].as_nanos(),
            );
        }
        Ok(())
    }
}
