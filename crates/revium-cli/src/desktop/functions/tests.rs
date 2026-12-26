use super::super::support::preview;
use super::*;
use crate::render::render;
use revium_analysis::{Image, functions::Candidate};
use revium_project::Manifest;
use std::time::Instant;

fn render_region(bytes: &[u8], start: Option<u64>) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    render(
        Some(Query::Explain {
            local: false,
            start,
            json: true,
            effects: false,
            max_blocks: None,
            max_insns: None,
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
fn cached_joins_replace_the_previous_regions_base_evidence() -> Result<()> {
    for pe in [false, true] {
        for conflict in [false, true] {
            let bytes = preview::base_flow(pe, conflict);
            let image = Image::parse(&bytes)?;
            let root = image.entry().unwrap().0;
            let site = root + 12;
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("join.revium");
            let mut wire = Vec::new();
            render(None, &bytes, &mut wire)?;
            Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
            let db = Project::open(&path)?;
            let view = db.load(None)?;
            let log = db.journal(&view)?;
            let mut app = Workbench::new("Join".into(), db, view, log, image.explain(None)?);
            let initial = app.base_flow.clone();
            assert_eq!(initial[&site].stop.is_some(), conflict);
            let key = CacheKey::new(&app.view.id, root);
            app.browser
                .cache
                .insert(key.clone(), render_region(&bytes, None)?.into_boxed_slice());
            // With a new selection starting at the load, r8 is an entry value.
            app.apply_region(image.explain(Some(revium_core::Va(site)))?)?;
            assert_eq!(app.base_flow[&site].origin.as_deref(), Some("r8"));
            assert!(app.base_flow[&site].copies.is_empty());
            let cached = app.browser.cache.take(&key);
            let hit = read_region(key, &bytes, cached, || anyhow::bail!("cache miss"))?;
            app.apply_region(hit.report)?;
            assert_eq!(app.base_flow, initial);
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
fn paged_discovery_advances_and_returns_beyond_512_candidates() -> Result<()> {
    let mut catalog = Catalog::default();
    for i in 0..560usize {
        let va = 0x401000 + (i as u64) * 16;
        catalog.rows.insert(
            va,
            Candidate {
                entry: i == 0,
                elf_unwind: true,
                unwind_end: Some(va + 12),
                ..Default::default()
            },
        );
    }
    catalog.total = 560;
    catalog.duplicate_starts = 2;

    let mut paging = paging::PageState::default();
    let p1 = catalog.paginate(&revium_analysis::functions::PageQuery {
        after: paging.current_after(),
        limit: Some(paging.page_size),
        evidence: None,
    })?;
    assert_eq!(p1.rows.len(), 250);
    assert_eq!(p1.total, 560);
    assert!(p1.next_after.is_some());
    assert_eq!(paging.page_number(), 1);

    assert!(paging.go_next(p1.next_after));
    let p2 = catalog.paginate(&revium_analysis::functions::PageQuery {
        after: paging.current_after(),
        limit: Some(paging.page_size),
        evidence: None,
    })?;
    assert_eq!(p2.rows.len(), 250);
    assert_eq!(paging.page_number(), 2);
    assert!(p2.rows.keys().all(|va| *va > p1.next_after.unwrap()));

    assert!(paging.go_next(p2.next_after));
    let p3 = catalog.paginate(&revium_analysis::functions::PageQuery {
        after: paging.current_after(),
        limit: Some(paging.page_size),
        evidence: None,
    })?;
    assert_eq!(p3.rows.len(), 60);
    assert_eq!(p3.next_after, None);
    assert_eq!(paging.page_number(), 3);

    assert!(paging.go_prev());
    assert!(paging.go_prev());
    let p1_again = catalog.paginate(&revium_analysis::functions::PageQuery {
        after: paging.current_after(),
        limit: Some(paging.page_size),
        evidence: None,
    })?;
    assert_eq!(
        p1_again.rows.keys().copied().collect::<Vec<_>>(),
        p1.rows.keys().copied().collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn cancel_pending_and_stale_reply_preserve_state_and_draft() -> Result<()> {
    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let root = image.entry().unwrap().0;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cancel.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let log = db.journal(&view)?;
    let mut app = Workbench::new("Cancel".into(), db, view, log, image.explain(None)?);

    let initial_catalog = image.functions(None)?;
    app.browser.catalog = Some(initial_catalog.clone());
    app.selected = root;
    app.editor = "unsaved_name".into();
    app.field = "unsaved_note".into();
    app.back = vec![root];
    app.forward = vec![root + 12];

    let cancel_flag = Arc::new(AtomicBool::new(false));
    app.browser.request_id = 1;
    app.browser.pending_id = 1;
    app.browser.cancel = Some(cancel_flag.clone());
    let snap = app.view.id.clone();
    app.browser.pending = Some(thread::spawn(move || {
        Ok((
            1,
            Reply::Index {
                snapshot: snap,
                evidence: None,
                catalog: Catalog::default(),
            },
        ))
    }));

    app.cancel_pending();
    assert!(cancel_flag.load(Ordering::Acquire));
    assert!(app.browser.pending.is_none());
    assert_eq!(app.selected, root);
    assert_eq!(app.editor, "unsaved_name");
    assert_eq!(app.field, "unsaved_note");
    assert_eq!(app.back, vec![root]);
    assert_eq!(app.forward, vec![root + 12]);
    assert_eq!(
        app.browser.catalog.as_ref().unwrap().rows.len(),
        initial_catalog.rows.len()
    );

    // Simulate a stale reply arriving after a newer request ID was issued.
    let mut stale = Catalog::default();
    stale.rows.insert(0xdeadbeef, Candidate::default());
    app.browser.request_id = 2;
    app.browser.pending_id = 2;
    let snap2 = app.view.id.clone();
    app.browser.pending = Some(thread::spawn(move || {
        Ok((
            1,
            Reply::Index {
                snapshot: snap2,
                evidence: None,
                catalog: stale,
            },
        ))
    }));
    let ctx = Context::default();
    let start = Instant::now();
    while app.browser.pending.is_some() {
        assert!(start.elapsed() < Duration::from_secs(5));
        app.poll_browser(&ctx);
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        !app.browser
            .catalog
            .as_ref()
            .unwrap()
            .rows
            .contains_key(&0xdeadbeef)
    );
    assert_eq!(app.selected, root);
    assert_eq!(app.editor, "unsaved_name");
    assert_eq!(app.field, "unsaved_note");
    assert_eq!(app.back, vec![root]);
    assert_eq!(app.forward, vec![root + 12]);
    assert!(app.error.is_empty());
    Ok(())
}

#[test]
fn hover_text_includes_unwind_end_and_narrow_panel_renders_cleanly() -> Result<()> {
    let candidate = Candidate {
        elf_unwind: true,
        unwind_end: Some(0x401040),
        ..Default::default()
    };
    let row = navigation::Row {
        va: 0x401000,
        candidate: &candidate,
        name: "sub_401000".into(),
        evidence: candidate.evidence(),
    };
    let hover = row_hover_text(&row, false, false);
    assert!(
        hover.contains("ELF unwind range to 0x401040"),
        "missing unwind_end in hover: {hover}"
    );

    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let root = image.entry().unwrap().0;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("narrow.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let log = db.journal(&view)?;
    let mut app = Workbench::new("Narrow".into(), db, view, log, image.explain(None)?);
    let mut catalog = Catalog::default();
    catalog.rows.insert(root, candidate);
    catalog.total = 600;
    catalog.duplicate_starts = 3;
    catalog.next_after = Some(root);
    app.browser.catalog = Some(catalog);
    app.mode = Mode::Functions;

    let ctx = Context::default();
    theme(&ctx);
    let narrow = |app: &mut Workbench| {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(260., 480.))),
            ..Default::default()
        };
        ctx.run(input, |ctx| {
            CentralPanel::default().show(ctx, |ui| app.functions(ui));
        })
    };
    let out = narrow(&mut app);
    let text: Vec<_> = out
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            Shape::Text(t) => Some(t.galley.text().to_owned()),
            _ => None,
        })
        .collect();
    assert!(text.iter().any(|t| t == "Prev"));
    assert!(text.iter().any(|t| t == "Next"));
    assert!(text.iter().any(|t| t == "Duplicates 3"));

    // Narrow render while pending shows Cancel button without panicking.
    let flag = Arc::new(AtomicBool::new(false));
    app.browser.cancel = Some(flag);
    let snap3 = app.view.id.clone();
    app.browser.pending = Some(thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        Ok((
            99,
            Reply::Index {
                snapshot: snap3,
                evidence: None,
                catalog: Catalog::default(),
            },
        ))
    }));
    let pending_out = narrow(&mut app);
    assert!(pending_out.shapes.iter().any(|s| match &s.shape {
        Shape::Text(t) => t.galley.text() == "Cancel",
        _ => false,
    }));
    app.cancel_pending();
    Ok(())
}

#[test]
fn clearing_single_row_server_filtered_evidence_triggers_backend_requery() -> Result<()> {
    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let root = image.entry().unwrap().0;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("filter_clear.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let log = db.journal(&view)?;
    let mut app = Workbench::new("FilterClear".into(), db, view, log, image.explain(None)?);

    // Simulate a 1-row server-filtered catalog (e.g. `entry (1)` from a 700-function binary).
    let mut filtered = Catalog::default();
    filtered.rows.insert(
        root,
        Candidate {
            entry: true,
            ..Default::default()
        },
    );
    filtered.total = 1;
    filtered.next_after = None;
    app.browser.catalog = Some(filtered);
    app.browser.evidence_filter = Some("entry".into());
    app.browser.catalog_evidence = Some("entry".into());
    app.mode = Mode::Functions;

    let ctx = Context::default();
    theme(&ctx);
    // Pressing Escape clears the evidence filter; because catalog_evidence was Some("entry"),
    // this MUST trigger a backend requery even though rows.len() == total == 1 and next_after == None.
    let mut input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(640., 480.))),
        ..Default::default()
    };
    input.events.push(Event::Key {
        key: Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    });
    let _ = ctx.run(input, |ctx| {
        CentralPanel::default().show(ctx, |ui| app.functions(ui));
    });
    assert!(app.browser.evidence_filter.is_none());
    assert!(
        app.browser.pending.is_some(),
        "clearing a server-filtered 1-row catalog must requery the backend"
    );
    app.cancel_pending();
    Ok(())
}

#[test]
fn keyboard_selection_filter_and_recent_return_to_initial() -> Result<()> {
    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let root = image.entry().unwrap().0;
    let other = root + 12;
    let extra = other + 0x100;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("browse.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let log = db.journal(&view)?;
    let mut app = Workbench::new("Browse".into(), db, view, log, image.explain(None)?);

    let mut catalog = Catalog::default();
    catalog.rows.insert(
        root,
        Candidate {
            entry: true,
            selected: true,
            names: vec!["origin_fn".into(), "start_alias".into()],
            elf: true,
            ..Default::default()
        },
    );
    catalog.rows.insert(
        other,
        Candidate {
            calls: vec![root],
            names: vec!["leaf_helper".into()],
            elf: true,
            ..Default::default()
        },
    );
    catalog.rows.insert(
        extra,
        Candidate {
            names: vec!["exported_calc".into()],
            export: true,
            runtime_end: Some(extra + 0x40),
            ..Default::default()
        },
    );
    catalog.truncated = true;
    app.browser.catalog = Some(catalog);
    app.browser
        .remember_initial(&app.view.id, root, render_region(&bytes, None)?);
    app.browser.cache.insert(
        CacheKey::new(&app.view.id, other),
        render_region(&bytes, Some(other))?.into_boxed_slice(),
    );

    let ctx = Context::default();
    theme(&ctx);
    let run_frame = |app: &mut Workbench, events: Vec<Event>| {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1250., 780.))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| app.draw(ctx))
    };
    let press = |app: &mut Workbench, key: Key| {
        let events = [true, false]
            .into_iter()
            .map(|pressed| Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers: Modifiers::NONE,
            })
            .collect();
        run_frame(app, events)
    };
    let finish = |app: &mut Workbench| {
        let start = Instant::now();
        while app.browser.pending.is_some() {
            assert!(start.elapsed() < Duration::from_secs(5));
            app.poll_browser(&ctx);
            thread::sleep(Duration::from_millis(1));
        }
    };

    run_frame(&mut app, vec![]);
    press(&mut app, Key::F);
    assert_eq!(app.mode, Mode::Functions);
    assert_eq!(app.browser.cursor, Some(root));

    press(&mut app, Key::ArrowDown);
    assert_eq!(app.browser.cursor, Some(other));
    press(&mut app, Key::ArrowDown);
    assert_eq!(app.browser.cursor, Some(extra));

    // Evidence filter narrows to direct calls and snaps selection to the visible match.
    app.browser.evidence_filter = Some("direct calls".into());
    run_frame(&mut app, vec![]);
    assert_eq!(app.browser.cursor, Some(other));

    // Enter switches to the selected candidate.
    press(&mut app, Key::Enter);
    finish(&mut app);
    assert_eq!(app.graph.root, other);
    assert!(app.error.is_empty(), "{}", app.error);

    // Click the initial function tab in Recent to return to the original function.
    let frame = run_frame(&mut app, vec![]);
    let pos = frame
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            Shape::Text(t) if t.galley.text() == "origin_fn (initial)" => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .expect("missing initial function in Recent");
    run_frame(&mut app, vec![Event::PointerMoved(pos)]);
    for pressed in [true, false] {
        run_frame(
            &mut app,
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            }],
        );
    }
    finish(&mut app);
    assert_eq!(app.graph.root, root);
    assert!(app.error.is_empty(), "{}", app.error);

    // Even after cache eviction, Recent still keeps the initial function reachable.
    assert!(
        app.browser
            .cache
            .take(&CacheKey::new(&app.view.id, root))
            .is_some()
    );
    let recent = navigation::recent_roots(
        &app.browser.cache.roots(&app.view.id),
        other,
        app.browser.initial_root(&app.view.id),
    );
    assert_eq!(recent, vec![root, other]);
    Ok(())
}

#[test]
fn cancel_initial_discovery_stays_paused_until_explicit_resume() -> Result<()> {
    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cancel_disc.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let snapshot_id = view.id.clone();
    let log = db.journal(&view)?;
    let mut app = Workbench::new("CancelDisc".into(), db, view, log, image.explain(None)?);
    app.browser.catalog = None;
    app.mode = Mode::Functions;

    let cancel_flag = Arc::new(AtomicBool::new(false));
    app.browser.request_id = 1;
    app.browser.pending_id = 1;
    app.browser.cancel = Some(cancel_flag.clone());
    let snap = snapshot_id.clone();
    app.browser.pending = Some(thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        Ok((
            1,
            Reply::Index {
                snapshot: snap,
                evidence: None,
                catalog: Catalog::default(),
            },
        ))
    }));

    // Cancel while initial discovery is in flight.
    app.cancel_pending();
    assert!(cancel_flag.load(Ordering::Acquire));
    assert!(app.browser.discovery_cancelled);
    assert!(app.browser.pending.is_none());

    // Rendering subsequent frames MUST stay paused and NOT auto-restart discovery.
    let ctx = Context::default();
    theme(&ctx);
    let render_functions = |app: &mut Workbench, events: Vec<Event>| {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(640., 480.))),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| {
            CentralPanel::default().show(ctx, |ui| app.functions(ui));
        })
    };
    let out = render_functions(&mut app, vec![]);
    assert!(
        app.browser.pending.is_none(),
        "initial discovery must not auto-restart after cancel"
    );
    assert!(app.browser.discovery_cancelled);
    assert_eq!(app.view.id, snapshot_id);
    let resume_pos = out
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            Shape::Text(t) if t.galley.text() == "Resume discovery" => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .expect("expected Resume discovery button after cancel");
    assert!(out.shapes.iter().any(|s| match &s.shape {
        Shape::Text(t) => t.galley.text().contains("Discovery cancelled"),
        _ => false,
    }));

    // Clicking Resume discovery clears the paused state and starts a new request.
    render_functions(&mut app, vec![Event::PointerMoved(resume_pos)]);
    for pressed in [true, false] {
        render_functions(
            &mut app,
            vec![Event::PointerButton {
                pos: resume_pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            }],
        );
    }
    assert!(!app.browser.discovery_cancelled);
    assert!(app.browser.pending.is_some());
    app.cancel_pending();
    Ok(())
}

#[test]
fn cancel_preserves_selection_history_drafts_cache_and_snapshot_identity() -> Result<()> {
    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let root = image.entry().unwrap().0;
    let other = root + 12;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cancel_state.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let snapshot_id = view.id.clone();
    let log = db.journal(&view)?;
    let mut app = Workbench::new("CancelState".into(), db, view, log, image.explain(None)?);
    app.browser.catalog = Some(image.functions(None)?);
    let cached_other = render_region(&bytes, Some(other))?;
    app.browser.cache.insert(
        CacheKey::new(&snapshot_id, other),
        cached_other.clone().into_boxed_slice(),
    );

    app.selected = root;
    app.back = vec![root];
    app.forward = vec![other];

    // Up-front draft guard rejects switch without launching a worker or losing draft.
    app.editor = "draft_label".into();
    app.field = "draft_note".into();
    app.type_target = format!("{root:#x}");
    app.type_spec = "u32".into();
    app.request_region(Some(other));
    assert!(
        app.browser.pending.is_none(),
        "draft guard must block before spawning worker"
    );
    assert!(app.error.contains("draft"));
    assert_eq!(app.editor, "draft_label");
    assert_eq!(app.field, "draft_note");
    assert_eq!(app.type_target, format!("{root:#x}"));
    assert_eq!(app.type_spec, "u32");
    assert_eq!(app.back, vec![root]);
    assert_eq!(app.forward, vec![other]);
    assert_eq!(app.view.id, snapshot_id);
    assert_eq!(app.browser.cache.roots(&snapshot_id), vec![other]);

    // Clear drafts, start a cached region switch, cancel immediately, and verify the
    // cached entry was NOT destructively evicted.
    app.editor.clear();
    app.field.clear();
    app.type_target.clear();
    app.type_spec.clear();
    app.error.clear();
    app.request_region(Some(other));
    assert!(app.browser.pending.is_some());
    app.cancel_pending();
    assert_eq!(app.graph.root, root);
    assert_eq!(app.selected, root);
    assert_eq!(app.back, vec![root]);
    assert_eq!(app.forward, vec![other]);
    assert_eq!(app.view.id, snapshot_id);
    assert!(
        app.browser.cache.roots(&snapshot_id).contains(&other),
        "cached region must survive cancel"
    );
    let kept = app
        .browser
        .cache
        .take(&CacheKey::new(&snapshot_id, other))
        .expect("cached payload still present");
    assert_eq!(&*kept, cached_other.as_slice());
    Ok(())
}

#[test]
fn cancel_acknowledges_within_100ms_and_cleanly_resumes_target_region() -> Result<()> {
    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let root = image.entry().unwrap().0;
    let other = root + 12;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cancel_ack.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let snapshot_id = view.id.clone();
    let log = db.journal(&view)?;
    let mut app = Workbench::new("CancelAck".into(), db, view, log, image.explain(None)?);
    app.browser.catalog = Some(image.functions(None)?);
    app.browser.cache.insert(
        CacheKey::new(&snapshot_id, other),
        render_region(&bytes, Some(other))?.into_boxed_slice(),
    );

    // Simulate a long-running worker checking the cancellation flag every 3ms
    // (matching worker::wait_for_sandboxed).
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let worker_flag = cancel_flag.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    app.browser.request_id = 1;
    app.browser.pending_id = 1;
    app.browser.cancel = Some(cancel_flag.clone());
    app.browser.pending = Some(thread::spawn(move || {
        while !worker_flag.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(3));
        }
        let _ = done_tx.send(());
        anyhow::bail!("analysis cancelled");
    }));

    let started = Instant::now();
    app.cancel_pending();
    done_rx
        .recv_timeout(Duration::from_millis(100))
        .expect("cancelled worker must acknowledge within 100ms");
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "cancellation ack exceeded 100ms: {:?}",
        started.elapsed()
    );
    assert_eq!(app.graph.root, root);
    assert_eq!(app.view.id, snapshot_id);

    // Resuming immediately after cancel cleanly loads the target region.
    let ctx = Context::default();
    app.request_region(Some(other));
    let resume_start = Instant::now();
    while app.browser.pending.is_some() {
        assert!(resume_start.elapsed() < Duration::from_secs(5));
        app.poll_browser(&ctx);
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(app.graph.root, other);
    assert_eq!(app.selected, other);
    assert_eq!(app.view.id, snapshot_id);
    assert!(app.error.is_empty(), "{}", app.error);
    Ok(())
}

#[test]
fn cancel_rejects_late_stale_and_cross_snapshot_replies() -> Result<()> {
    let bytes = preview::leaf(false);
    let image = Image::parse(&bytes)?;
    let root = image.entry().unwrap().0;
    let other = root + 12;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cancel_stale.revium");
    let mut wire = Vec::new();
    render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let snapshot_id = view.id.clone();
    let log = db.journal(&view)?;
    let mut app = Workbench::new("CancelStale".into(), db, view, log, image.explain(None)?);
    app.browser.catalog = Some(image.functions(None)?);
    app.back = vec![root];

    let ctx = Context::default();
    let drain = |app: &mut Workbench| {
        let start = Instant::now();
        while app.browser.pending.is_some() {
            assert!(start.elapsed() < Duration::from_secs(5));
            app.poll_browser(&ctx);
            thread::sleep(Duration::from_millis(1));
        }
    };

    // 1. Late reply arriving with cancelled flag set is dropped.
    let report = image.explain(Some(revium_core::Va(other)))?;
    let raw = render_region(&bytes, Some(other))?.into_boxed_slice();
    let key = CacheKey::new(&snapshot_id, other);
    let cancelled = Arc::new(AtomicBool::new(true));
    app.browser.request_id = 10;
    app.browser.pending_id = 10;
    app.browser.cancel = Some(cancelled);
    app.browser.pending = Some(thread::spawn(move || {
        Ok((10, Reply::Region(Box::new(Region { key, raw, report }))))
    }));
    drain(&mut app);
    assert_eq!(app.graph.root, root);
    assert_eq!(app.back, vec![root]);
    assert!(app.error.is_empty());

    // 2. Reply carrying a stale request ID is dropped.
    let report = image.explain(Some(revium_core::Va(other)))?;
    let raw = render_region(&bytes, Some(other))?.into_boxed_slice();
    let key = CacheKey::new(&snapshot_id, other);
    app.browser.request_id = 11;
    app.browser.pending_id = 11;
    app.browser.cancel = None;
    app.browser.pending = Some(thread::spawn(move || {
        Ok((10, Reply::Region(Box::new(Region { key, raw, report }))))
    }));
    drain(&mut app);
    assert_eq!(app.graph.root, root);
    assert_eq!(app.back, vec![root]);

    // 3. Reply from a different snapshot ID is rejected without mutating state.
    let report = image.explain(Some(revium_core::Va(other)))?;
    let raw = render_region(&bytes, Some(other))?.into_boxed_slice();
    let foreign_key = CacheKey::new("foreign-snapshot-id", other);
    app.browser.request_id = 12;
    app.browser.pending_id = 12;
    app.browser.pending = Some(thread::spawn(move || {
        Ok((
            12,
            Reply::Region(Box::new(Region {
                key: foreign_key,
                raw,
                report,
            })),
        ))
    }));
    drain(&mut app);
    assert_eq!(app.graph.root, root);
    assert_eq!(app.view.id, snapshot_id);
    assert_eq!(app.back, vec![root]);
    assert!(app.error.contains("snapshot changed"));
    Ok(())
}

#[test]
#[ignore = "local release timing on owned fixtures"]
fn measure_region_reuse() -> Result<()> {
    const RUNS: usize = 101;
    let mut inputs = vec![
        ("ELF leaf", preview::leaf(false)),
        ("PE leaf", preview::leaf(true)),
        ("ELF 63 choices", preview::wide_specimen(63)),
    ];
    if let Some(path) = std::env::var_os("REVIUM_TIMING_IMAGE") {
        inputs.push(("Local reference image", std::fs::read(path)?));
    }
    for (name, bytes) in inputs {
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
            "{name}: {} serialized bytes, median fresh {} ns, median reused {} ns, fresh/reused p95 {}/{} ns, worst {}/{} ns ({RUNS} pairs, in-process renderer)",
            cache.take(&key()).unwrap().len(),
            cold[RUNS / 2].as_nanos(),
            warm[RUNS / 2].as_nanos(),
            cold[95].as_nanos(),
            warm[95].as_nanos(),
            cold[RUNS - 1].as_nanos(),
            warm[RUNS - 1].as_nanos(),
        );
    }
    Ok(())
}
