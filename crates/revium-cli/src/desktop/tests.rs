use super::*;
use revium_analysis::Image;
use revium_project::{Load, Manifest};

#[test]
fn wide_graph_keeps_incoming_routes_when_scrolled() {
    let bytes = support::preview::wide_specimen(1023);
    let graph = Image::parse(&bytes).unwrap().structure(None).unwrap();
    let edges = routes(&graph);
    assert_eq!(edges.len(), 3069);
    let shown = visible_rows(84000., 84168., graph.blocks.len());
    assert_eq!(shown, 1000..1002);
    assert_eq!(
        edges
            .iter()
            .filter(|e| shown.contains(&e.to) && !shown.contains(&e.from))
            .count(),
        2
    );
    assert_eq!(
        edges
            .iter()
            .filter(|e| shown.contains(&e.from) && !shown.contains(&e.to))
            .count(),
        2
    );
    assert_eq!(visible_rows(-2., 83., 5), 0..1);
    assert_eq!(visible_rows(401., 600., 5), 4..5);
}

fn frame_input(ctx: &Context, app: &mut Workbench, events: Vec<Event>) {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1250., 780.))),
        events,
        ..Default::default()
    };
    let _ = ctx.run(input, |ctx| app.draw(ctx));
}
fn key(ctx: &Context, app: &mut Workbench, key: Key) {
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
    frame_input(ctx, app, events);
}
fn click_text(ctx: &Context, app: &mut Workbench, prefix: &str) {
    let frame = ctx.run(RawInput::default(), |ctx| app.draw(ctx));
    let pos = frame
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            Shape::Text(t) if t.galley.text().starts_with(prefix) => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing link {prefix}"));
    frame_input(ctx, app, vec![Event::PointerMoved(pos)]);
    for pressed in [true, false] {
        frame_input(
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
fn data_flow_follows_a_leaf_producer_and_back() -> Result<()> {
    for pe in [false, true] {
        let bytes = support::preview::leaf(pe);
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("call.revium");
        let mut wire = vec![];
        super::super::render::render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let mut app = Workbench::new(
            "Call".into(),
            db,
            view,
            Journal::default(),
            Image::parse(&bytes)?.explain(None)?,
        );
        let root = app.graph.root;
        app.go(root + 11);
        let ctx = Context::default();
        theme(&ctx);
        frame_input(&ctx, &mut app, vec![]);
        key(&ctx, &mut app, Key::D);
        assert!(app.data_flow);
        click_text(&ctx, &mut app, &format!("{:#x}", root + 17));
        assert_eq!(app.selected, root + 17);
        key(&ctx, &mut app, Key::ArrowLeft);
        assert_eq!(app.selected, root + 11);
        assert!(app.data_flow);
        key(&ctx, &mut app, Key::C);
        assert!(app.decompiler.active && !app.data_flow);
        click_text(&ctx, &mut app, &format!("{:#x}   xor", root + 17));
        assert_eq!(app.selected, root + 17);
        click_text(&ctx, &mut app, "return (value3");
        assert_eq!(app.selected, root + 11);
        key(&ctx, &mut app, Key::ArrowLeft);
        assert_eq!(app.selected, root + 17);
        key(&ctx, &mut app, Key::P);
        assert!(!app.decompiler.active);
        assert_eq!(app.mode, Mode::Program);
    }
    Ok(())
}

#[test]
fn input_link_selects_the_loop_test_and_keeps_history() -> Result<()> {
    for pe in [false, true] {
        let bytes = support::preview::countdown(pe);
        let image = Image::parse(&bytes)?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("counter.revium");
        let mut wire = vec![];
        super::super::render::render(None, &bytes, &mut wire)?;
        Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let mut app = Workbench::new(
            "Countdown".into(),
            db,
            view,
            Journal::default(),
            image.explain(None)?,
        );
        let root = app.graph.root;
        let ctx = Context::default();
        theme(&ctx);
        frame_input(&ctx, &mut app, vec![]);
        key(&ctx, &mut app, Key::P);
        click_text(&ctx, &mut app, if pe { "#2 rdx" } else { "#2 rsi" });
        assert_eq!(app.selected, root + 2);
        app.history(false);
        assert_eq!(app.selected, root);
    }
    Ok(())
}

#[test]
fn switching_function_guards_drafts_and_resets_region_history() -> Result<()> {
    let mut bytes = support::preview::elf_specimen();
    bytes[0x1100] = 0xc3;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("detached.revium");
    let image = Image::parse(&bytes)?;
    let mut wire = vec![];
    super::super::render::render(None, &bytes, &mut wire)?;
    Project::import(&path, &bytes, &Manifest::decode(&wire, &bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let mut app = Workbench::new(
        "Detached".into(),
        db,
        view,
        Journal::default(),
        image.explain(None)?,
    );
    app.browser.catalog = Some(image.functions(None)?);
    let ctx = Context::default();
    theme(&ctx);
    frame_input(&ctx, &mut app, vec![]);
    key(&ctx, &mut app, Key::F);
    assert_eq!(app.mode, Mode::Functions);
    key(&ctx, &mut app, Key::ArrowDown);
    assert_eq!(app.browser.cursor, Some(0x3ff110));
    assert_eq!(app.selected, 0x3ff100);
    app.editor = "pending".into();
    app.back.push(app.selected);
    let next = Some(revium_core::Va(0x3ff110));
    assert!(app.apply_region(image.explain(next)?).is_err());
    assert_eq!(app.editor, "pending");
    assert_eq!(app.graph.root, 0x3ff100);
    app.editor.clear();
    app.apply_region(image.explain(next)?)?;
    assert_eq!(app.selected, 0x3ff110);
    assert_eq!(app.graph.root, app.selected);
    assert!(app.back.is_empty() && app.forward.is_empty());
    frame_input(&ctx, &mut app, vec![]);
    Ok(())
}
#[test]
fn pseudocode_and_joined_view_share_a_selection() -> Result<()> {
    let bytes = support::preview::diamond(false);
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("diamond.revium");
    let image = Image::parse(&bytes)?;
    let mut wire = vec![];
    super::super::render::render(None, &bytes, &mut wire)?;
    let manifest = Manifest::decode(&wire, &bytes)?;
    Project::import(&path, &bytes, &manifest)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let mut app = Workbench::new(
        "Math".into(),
        db,
        view,
        Journal::default(),
        image.explain(None)?,
    );
    let ctx = Context::default();
    theme(&ctx);
    frame_input(&ctx, &mut app, vec![]);
    key(&ctx, &mut app, Key::P);
    assert_eq!(app.mode, Mode::Program);
    app.go(0x200c);
    frame_input(&ctx, &mut app, vec![]);
    key(&ctx, &mut app, Key::D);
    assert!(app.data_flow);
    assert_eq!(app.selected, 0x200c);
    key(&ctx, &mut app, Key::D);
    assert!(!app.data_flow);
    app.joined_ssa = true;
    frame_input(&ctx, &mut app, vec![]);
    assert_eq!(app.selected, 0x200c);
    key(&ctx, &mut app, Key::G);
    assert_eq!(app.mode, Mode::Graph);
    assert_eq!(app.selected, 0x200c);
    Ok(())
}

#[test]
fn keyboard_trace_history_graph_and_saved_selection() -> Result<()> {
    for bytes in [
        support::preview::pe_specimen(),
        support::preview::elf_specimen(),
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("preview.revium");
        let image = Image::parse(&bytes)?;
        let graph = image.structure(None)?;
        let base = graph.root;
        let loads = image
            .segments()
            .iter()
            .map(|s| Load {
                offset: s.mapping.file_start().0,
                va: s.mapping.va_start().0,
                stored: s.mapping.file_size(),
                mapped: s.mapping.memory_size(),
                executable: s.executable,
            })
            .collect();
        let manifest = Manifest::new(&bytes, Some(base), loads);
        Project::import(&path, &bytes, &manifest)?;
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let mut app = Workbench::new(
            "Preview".into(),
            db,
            view,
            Journal::default(),
            image.explain(None)?,
        );
        let ctx = Context::default();
        theme(&ctx);
        frame_input(&ctx, &mut app, vec![]);
        app.search = "preview".into();
        let index = app.index();
        assert_eq!(index.len(), 1);
        app.go(index[0].0);
        key(&ctx, &mut app, Key::X);
        assert_eq!(app.selected, base + 16);
        key(&ctx, &mut app, Key::X);
        assert_eq!(app.selected, base);
        key(&ctx, &mut app, Key::ArrowLeft);
        assert_eq!(app.selected, base + 16);
        key(&ctx, &mut app, Key::ArrowRight);
        key(&ctx, &mut app, Key::Enter);
        assert_eq!(app.selected, base + 16);
        key(&ctx, &mut app, Key::G);
        assert_eq!(app.mode, Mode::Graph);
        key(&ctx, &mut app, Key::B);
        assert_eq!(app.mode, Mode::Behavior);
        key(&ctx, &mut app, Key::ArrowDown);
        assert_eq!(app.selected, base + 23);
        key(&ctx, &mut app, Key::Enter);
        assert_eq!(app.selected, base + 4104);
        assert_eq!(app.mode, Mode::Behavior);
        app.save(Action::Propose {
            source: "test".into(),
            ty: WordType::U32,
        });
        app.save(Action::Choose(WordType::I32));
        assert!(app.log.types[&app.selected].conflict());
        key(&ctx, &mut app, Key::P);
        assert_eq!(app.mode, Mode::Program);
        key(&ctx, &mut app, Key::P);
        assert_eq!(app.mode, Mode::Listing);
        app.go(base + 16);
        app.save(Action::Rename("draw_preview".into()));
        app.go(base + 4104);
        app.save(Action::Annotate("unknown units".into()));
        app.save(Action::Undo);
        assert!(app.error.is_empty());
        assert_eq!(app.graph, image.structure(None)?);
        drop(app);
        let db = Project::open(&path)?;
        let view = db.load(None)?;
        let log = db.journal(&view)?;
        let restored = Workbench::new("Preview".into(), db, view, log, image.explain(None)?);
        assert_eq!(restored.selected, base + 4104);
        assert_eq!(restored.name_at(base + 16), "draw_preview");
        assert!(restored.field.is_empty());
    }
    Ok(())
}
