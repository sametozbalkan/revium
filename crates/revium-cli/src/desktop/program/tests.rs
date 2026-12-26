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
            Shape::Text(t) if t.galley.text() == text => Some(t.visual_bounding_rect().center()),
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
fn partial_program_breakdown_shows_reasons_and_jumps_to_specific_stop_with_history() -> Result<()> {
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
