use super::*;
use revium_analysis::Image;
use revium_analysis::semantics::Span;
use revium_project::Manifest;

fn span(va: u64) -> Span {
    Span {
        va,
        file: 0,
        len: 2,
    }
}

fn synthetic_row(depth: usize, va: u64, text: &str) -> SourceRow {
    SourceRow {
        depth,
        origins: vec![span(va)],
        text: text.into(),
    }
}

fn open_workbench(bytes: &[u8]) -> Result<(tempfile::TempDir, Workbench)> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("decompiler.revium");
    let mut wire = vec![];
    super::super::super::render::render(None, bytes, &mut wire)?;
    Project::import(&path, bytes, &Manifest::decode(&wire, bytes)?)?;
    let db = Project::open(&path)?;
    let view = db.load(None)?;
    let app = Workbench::new(
        "Decompiler".into(),
        db,
        view,
        Journal::default(),
        Image::parse(bytes)?.explain(None)?,
    );
    Ok((dir, app))
}

fn run_frame(ctx: &Context, app: &mut Workbench, size: Vec2, events: Vec<Event>) -> FullOutput {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
        events,
        ..Default::default()
    };
    ctx.run(input, |ctx| app.draw(ctx))
}

fn click_pos(ctx: &Context, app: &mut Workbench, size: Vec2, pos: Pos2) -> FullOutput {
    let _ = run_frame(ctx, app, size, vec![Event::PointerMoved(pos)]);
    let _ = run_frame(
        ctx,
        app,
        size,
        vec![Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        }],
    );
    let _ = run_frame(
        ctx,
        app,
        size,
        vec![Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        }],
    );
    run_frame(ctx, app, size, vec![])
}

fn press_key(ctx: &Context, app: &mut Workbench, size: Vec2, key: Key) -> FullOutput {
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
    let _ = run_frame(ctx, app, size, events);
    run_frame(ctx, app, size, vec![])
}

fn token_center(frame: &FullOutput, row_contains: &str, token: &str) -> Pos2 {
    frame
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            Shape::Text(t) if t.galley.text().contains(row_contains) => {
                let text = t.galley.text();
                let byte_start = text.find(token)?;
                let char_start = text[..byte_start].chars().count();
                let char_end = char_start + token.chars().count();
                let a = t.galley.pos_from_cursor(text::CCursor::new(char_start));
                let b = t.galley.pos_from_cursor(text::CCursor::new(char_end));
                let rect = Rect::from_min_max(a.min, b.max).translate(t.pos.to_vec2());
                Some(rect.center())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing token {token:?} in row {row_contains:?}"))
}

fn exact_text_center(frame: &FullOutput, exact: &str) -> Option<Pos2> {
    frame.shapes.iter().find_map(|shape| match &shape.shape {
        Shape::Text(t) if t.galley.text() == exact => Some(t.visual_bounding_rect().center()),
        _ => None,
    })
}

fn prefix_text_center(frame: &FullOutput, prefix: &str) -> Option<Pos2> {
    frame.shapes.iter().find_map(|shape| match &shape.shape {
        Shape::Text(t) if t.galley.text().starts_with(prefix) => {
            Some(t.visual_bounding_rect().center())
        }
        _ => None,
    })
}

#[test]
fn var_index_counts_definitions_uses_and_ignores_casts_and_comments() {
    let rows = vec![
        synthetic_row(
            0,
            0x1000,
            "uint32_t sub_1000(uint32_t parcel_count, uint32_t limit) {",
        ),
        synthetic_row(1, 0x1004, "uint32_t total = 0u; // total starts zero"),
        synthetic_row(1, 0x1008, "if (((int32_t)parcel_count < (int32_t)limit)) {"),
        synthetic_row(2, 0x100c, "total = (total + parcel_count);"),
        synthetic_row(1, 0x1010, "}"),
        synthetic_row(1, 0x1014, "return total;"),
        synthetic_row(0, 0x1018, "}"),
    ];

    let mut panel = Panel::default();
    panel.load_rows(rows);

    assert!(panel.index.get("int32_t").is_none());
    assert!(panel.index.get("sub_1000").is_none());
    assert!(panel.index.get("uint32_t").is_none());

    let parcel = panel.index.get("parcel_count").unwrap();
    assert_eq!(parcel.defs, 1);
    assert_eq!(parcel.uses, 2);
    assert_eq!(parcel.row_role(0), Some(RowRole::Def));
    assert_eq!(parcel.row_role(2), Some(RowRole::Use));
    assert_eq!(parcel.row_role(3), Some(RowRole::Use));
    let parcel_use_start = parcel.occurrences[1].start;

    let total = panel.index.get("total").unwrap();
    assert_eq!(total.defs, 2);
    assert_eq!(total.uses, 2);
    assert_eq!(total.row_role(1), Some(RowRole::Def));
    assert_eq!(total.row_role(3), Some(RowRole::DefAndUse));
    assert_eq!(total.row_role(5), Some(RowRole::Use));
    assert_eq!(total.lines_for(IdentRole::Def, 8), "L2, L4");
    assert_eq!(total.lines_for(IdentRole::Use, 8), "L4, L6");

    // Selecting, stepping, cycling defs, toggling off same occurrence, and clearing.
    let first_start = total.occurrences[0].start;
    panel.select_ident("total", 1, first_start);
    assert_eq!(
        panel.selected_var,
        Some(SelectedVar {
            name: "total".into(),
            occurrence: 0,
        })
    );
    assert_eq!(panel.step_occurrence(1), Some(0x100c));
    assert_eq!(panel.scroll_to_row, Some(3));
    assert_eq!(panel.jump_to_definition(), Some(0x1004));
    assert_eq!(panel.jump_to_definition(), Some(0x100c));
    assert_eq!(panel.step_occurrence(-1), Some(0x1004));
    // Clicking the same currently focused occurrence toggles selection off.
    panel.select_ident("total", 1, first_start);
    assert!(panel.selected_var.is_none());

    panel.select_ident("parcel_count", 2, parcel_use_start);
    assert!(panel.selected_var.is_some());
    panel.clear();
    assert!(panel.rows.is_none());
    assert!(panel.selected_var.is_none());
    assert!(panel.index.by_name.is_empty());
}

#[test]
fn clicking_identifier_highlights_defs_and_uses_and_preserves_assembly_navigation() -> Result<()> {
    let size = vec2(1400., 820.);
    for pe in [false, true] {
        let (_dir, mut app) = open_workbench(&support::preview::range(pe))?;
        app.mode = Mode::Program;
        app.decompiler.active = true;
        let root = app.graph.root;

        let ctx = Context::default();
        theme(&ctx);
        let frame = run_frame(&ctx, &mut app, size, vec![]);

        // Signed range fixture renders `(int32_t)` casts in C-like output.
        let cast_row_idx = app
            .decompiler
            .rows
            .as_ref()
            .unwrap()
            .iter()
            .position(|r| r.text.contains("(int32_t)"))
            .expect("expected (int32_t) cast row in range fixture");
        let cast_row = &app.decompiler.rows.as_ref().unwrap()[cast_row_idx];
        let cast_va = cast_row.origins[0].va;
        let expected_summary = app.decompiler.index.get("arg1").unwrap().clone();
        assert_eq!(expected_summary.defs, 1);
        assert!(expected_summary.uses >= 1);

        // Clicking `int32_t` navigates assembly but never selects a type as a variable.
        let cast_type_pos = token_center(&frame, "(int32_t)", "int32_t");
        let _ = click_pos(&ctx, &mut app, size, cast_type_pos);
        assert!(app.decompiler.selected_var.is_none());
        assert_eq!(app.selected, cast_va);

        // Clicking `arg1` selects it, highlights defs & uses, shows obvious counts, and jumps VA.
        app.go(root);
        let frame = run_frame(&ctx, &mut app, size, vec![]);
        let arg1_pos = token_center(&frame, "(int32_t)", "arg1");
        let frame = click_pos(&ctx, &mut app, size, arg1_pos);
        assert_eq!(
            app.decompiler
                .selected_var
                .as_ref()
                .map(|s| s.name.as_str()),
            Some("arg1")
        );
        assert_eq!(app.selected, cast_va);
        assert!(exact_text_center(&frame, "arg1").is_some());
        assert!(exact_text_center(&frame, "1 def").is_some());
        let use_badge = format_count(expected_summary.uses, "use", "uses");
        assert!(
            exact_text_center(&frame, &use_badge).is_some(),
            "expected visible use count badge {use_badge:?}"
        );

        // Rendered galleys include distinct background highlights for both Def and Use.
        let mut saw_def_highlight = false;
        let mut saw_use_highlight = false;
        for shape in &frame.shapes {
            if let Shape::Text(t) = &shape.shape {
                for section in &t.galley.job.sections {
                    if &t.galley.job.text[section.byte_range.clone()] == "arg1"
                        && section.format.background != Color32::TRANSPARENT
                    {
                        if section.format.underline != Stroke::NONE {
                            saw_def_highlight = true;
                        } else {
                            saw_use_highlight = true;
                        }
                    }
                }
            }
        }
        assert!(
            saw_def_highlight,
            "expected highlighted definition for arg1"
        );
        assert!(saw_use_highlight, "expected highlighted use for arg1");

        // Stepping via Def / Next updates focused occurrence and assembly selection.
        let def_btn = exact_text_center(&frame, "1 def").expect("missing 1 def button");
        let frame = click_pos(&ctx, &mut app, size, def_btn);
        assert_eq!(app.decompiler.selected_var.as_ref().unwrap().occurrence, 0);
        assert_eq!(app.selected, root);

        // Bidirectional assembly click still updates selection while preserving variable highlight.
        let asm_target = format!("{cast_va:#x}   ");
        let asm_pos = prefix_text_center(&frame, &asm_target)
            .unwrap_or_else(|| panic!("missing assembly line {asm_target:?}"));
        let frame = click_pos(&ctx, &mut app, size, asm_pos);
        assert_eq!(app.selected, cast_va);
        assert_eq!(
            app.decompiler
                .selected_var
                .as_ref()
                .map(|s| s.name.as_str()),
            Some("arg1")
        );

        // Clear button (and Escape) cleanly dismiss variable highlighting.
        let clear_pos = exact_text_center(&frame, "Clear").expect("missing Clear button");
        let frame = click_pos(&ctx, &mut app, size, clear_pos);
        assert!(app.decompiler.selected_var.is_none());
        assert!(exact_text_center(&frame, "Clear").is_none());

        let arg1_pos = token_center(&frame, "(int32_t)", "arg1");
        let _ = click_pos(&ctx, &mut app, size, arg1_pos);
        assert!(app.decompiler.selected_var.is_some());
        let _ = press_key(&ctx, &mut app, size, Key::Escape);
        assert!(app.decompiler.selected_var.is_none());
    }
    Ok(())
}

#[test]
fn narrow_viewport_and_loop_redefinitions_stay_responsive() -> Result<()> {
    let (_dir, mut app) = open_workbench(&support::preview::countdown(false))?;
    app.mode = Mode::Program;
    app.decompiler.active = true;
    let ctx = Context::default();
    theme(&ctx);

    // Render at a narrow viewport where the assembly split collapses (< 440px central width).
    let narrow = vec2(820., 640.);
    let _ = run_frame(&ctx, &mut app, narrow, vec![]);
    let (loop_var, summary) = app
        .decompiler
        .index
        .by_name
        .iter()
        .find(|(_, s)| s.defs >= 2 && s.uses >= 1)
        .map(|(k, v)| (k.clone(), v.clone()))
        .expect("expected countdown loop variable with multiple definitions and uses");
    let first = summary.occurrences[0];
    app.decompiler
        .select_ident(&loop_var, first.row, first.start);

    let frame = run_frame(&ctx, &mut app, narrow, vec![]);
    assert!(exact_text_center(&frame, &loop_var).is_some());
    assert!(exact_text_center(&frame, &format_count(summary.defs, "def", "defs")).is_some());
    assert!(exact_text_center(&frame, &format_count(summary.uses, "use", "uses")).is_some());

    let next_pos = exact_text_center(&frame, "Next").expect("missing Next button");
    let _ = click_pos(&ctx, &mut app, narrow, next_pos);
    assert_eq!(app.decompiler.selected_var.as_ref().unwrap().occurrence, 1);
    Ok(())
}

#[test]
fn overlay_refreshes_on_revision_change_and_undo_restores_default() -> Result<()> {
    // mov eax, [rdi + 0x18]; ret
    let bytes = support::preview::arithmetic(false, &[0x8b, 0x47, 0x18, 0xc3]);
    let (_dir, mut app) = open_workbench(&bytes)?;
    app.mode = Mode::Program;
    app.decompiler.active = true;
    let root = app.graph.root;
    let default_name = format!("sub_{root:x}");
    let size = vec2(1280., 760.);
    let ctx = Context::default();
    theme(&ctx);

    let frame = run_frame(&ctx, &mut app, size, vec![]);
    assert_eq!(app.decompiler.cached_revision, Some(0));
    assert!(exact_text_center(&frame, "Overlay").is_none());
    let initial_text: String = app
        .decompiler
        .rows
        .as_ref()
        .unwrap()
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(initial_text.contains(&default_name), "{initial_text}");

    app.save_at(root, Action::Rename("score_header".into()));
    app.save_at(
        root,
        Action::SetTypeDecision {
            target: "field:arg1:+0x18".into(),
            spec: "uint32_t score".into(),
        },
    );
    let frame = run_frame(&ctx, &mut app, size, vec![]);
    assert_eq!(app.decompiler.cached_revision, Some(app.log.revision));
    assert!(exact_text_center(&frame, "Overlay").is_some());
    let overlaid_text: String = app
        .decompiler
        .rows
        .as_ref()
        .unwrap()
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(overlaid_text.contains("score_header"), "{overlaid_text}");
    assert!(overlaid_text.contains("score"), "{overlaid_text}");

    if let Flow::Ready(p) = &app.flow {
        let ssa_text: String = p
            .rows(false)
            .iter()
            .map(|r| r.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!ssa_text.contains("score_header"), "{ssa_text}");
        assert!(!ssa_text.contains("score"), "{ssa_text}");
    } else {
        panic!("expected Flow::Ready");
    }

    // Undo both edits; overlay clears and default C-like projection returns.
    app.save(Action::Undo);
    app.save(Action::Undo);
    let frame = run_frame(&ctx, &mut app, size, vec![]);
    assert_eq!(app.decompiler.cached_revision, Some(app.log.revision));
    assert!(exact_text_center(&frame, "Overlay").is_none());
    let restored_text: String = app
        .decompiler
        .rows
        .as_ref()
        .unwrap()
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(restored_text.contains(&default_name), "{restored_text}");
    assert!(!restored_text.contains("score_header"), "{restored_text}");
    assert!(!restored_text.contains("score"), "{restored_text}");
    Ok(())
}

#[test]
fn ssa_toggle_renders_beside_and_stacked_without_panicking() -> Result<()> {
    let (_dir, mut app) = open_workbench(&support::preview::range(false))?;
    app.mode = Mode::Program;
    app.decompiler.active = true;
    let ctx = Context::default();
    theme(&ctx);

    // Wide viewport: click the SSA toggle button to open the side-by-side split.
    let wide = vec2(960., 640.);
    let frame = run_frame(&ctx, &mut app, wide, vec![]);
    assert!(!app.decompiler.show_ssa);
    assert!(app.decompiler.ssa_rows.is_none());
    let ssa_btn = exact_text_center(&frame, "SSA").expect("missing SSA toggle button");
    let frame = click_pos(&ctx, &mut app, wide, ssa_btn);
    assert!(app.decompiler.show_ssa);
    assert!(app.decompiler.ssa_rows.is_some());
    if let Flow::Ready(p) = &app.flow {
        assert_eq!(
            app.decompiler.ssa_rows.as_deref(),
            Some(p.rows(false).as_slice())
        );
    }
    assert!(
        prefix_text_center(&frame, "SSA   /   IMMUTABLE").is_some(),
        "expected SSA caption on wide viewport"
    );

    // Narrow viewport (260x480): stacked C-like + SSA renders cleanly without panicking.
    let narrow = vec2(260., 480.);
    let _ = run_frame(&ctx, &mut app, narrow, vec![]);
    let narrow_input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, narrow)),
        ..Default::default()
    };
    let stacked = ctx.run(narrow_input, |ctx| {
        CentralPanel::default().show(ctx, |ui| {
            app.c_panel(ui);
        });
    });
    assert!(
        prefix_text_center(&stacked, "SSA   /   IMMUTABLE").is_some(),
        "expected SSA caption in stacked narrow layout"
    );
    Ok(())
}

#[test]
fn optimize_metrics_update_on_simplified_arithmetic() -> Result<()> {
    // mov eax, edi; and eax, 0xff; movzx eax, al; and eax, 0x3f;
    // not eax; not eax; shl eax, 2; shl eax, 3; ret
    let code = [
        0x89, 0xf8, 0x25, 0xff, 0, 0, 0, 0x0f, 0xb6, 0xc0, 0x83, 0xe0, 0x3f, 0xf7, 0xd0, 0xf7,
        0xd0, 0xc1, 0xe0, 2, 0xc1, 0xe0, 3, 0xc3,
    ];
    let (_dir, mut app) = open_workbench(&support::preview::arithmetic(false, &code))?;
    app.mode = Mode::Program;
    app.decompiler.active = true;
    let ctx = Context::default();
    theme(&ctx);

    let frame = run_frame(&ctx, &mut app, vec2(1280., 760.), vec![]);
    let m = app.decompiler.metrics;
    assert!(m.eliminated_zero_ext >= 1, "{m:?}");
    assert!(m.combined_bitmasks >= 1, "{m:?}");
    assert!(m.eliminated_double_unary >= 1, "{m:?}");
    assert!(m.combined_shifts >= 1, "{m:?}");
    assert!(m.total_rewrites() > 0, "{m:?}");
    assert!(
        prefix_text_center(&frame, "Opt: ").is_some(),
        "expected optimization summary label in toolbar"
    );

    app.decompiler.clear();
    assert_eq!(app.decompiler.metrics, OptimizeMetrics::default());
    assert_eq!(app.decompiler.cached_revision, None);
    assert!(app.decompiler.ssa_rows.is_none());
    Ok(())
}

#[test]
fn abi_call_provenance_and_source_spans_render_cleanly() -> Result<()> {
    let base = 0x40_0000u64;
    let text_va = base + 0x1000;
    let plt_va = base + 0x1100;
    let got_va = base + 0x2000;
    let shoff = 0x2600usize;
    let mut b = vec![0u8; shoff + 9 * 64];
    let p16 = |b: &mut [u8], at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let p32 = |b: &mut [u8], at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let p64 = |b: &mut [u8], at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    let phdr = |b: &mut [u8], i: usize, fl: u32, off: u64, va: u64, sz: u64| {
        let at = 64 + i * 56;
        p32(b, at, 1);
        p32(b, at + 4, fl);
        p64(b, at + 8, off);
        p64(b, at + 16, va);
        p64(b, at + 32, sz);
        p64(b, at + 40, sz);
        p64(b, at + 48, 0x1000);
    };
    #[allow(clippy::too_many_arguments)]
    let shdr = |b: &mut [u8],
                i: usize,
                name: u32,
                ty: u32,
                fl: u64,
                va: u64,
                off: u64,
                sz: u64,
                link: u32,
                info: u32,
                ent: u64| {
        let at = shoff + i * 64;
        p32(b, at, name);
        p32(b, at + 4, ty);
        p64(b, at + 8, fl);
        p64(b, at + 16, va);
        p64(b, at + 24, off);
        p64(b, at + 32, sz);
        p32(b, at + 40, link);
        p32(b, at + 44, info);
        p64(b, at + 48, 8);
        p64(b, at + 56, ent);
    };

    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    p32(&mut b, 20, 1);
    p64(&mut b, 24, text_va);
    p64(&mut b, 32, 64);
    p64(&mut b, 40, shoff as u64);
    p16(&mut b, 52, 64);
    p16(&mut b, 54, 56);
    p16(&mut b, 56, 2);
    p16(&mut b, 58, 64);
    p16(&mut b, 60, 9);
    p16(&mut b, 62, 8);
    phdr(&mut b, 0, 5, 0x1000, text_va, 0x200);
    phdr(&mut b, 1, 6, 0x2000, got_va, 0x500);

    // .text: call free@plt; xor eax, eax; ret
    b[0x1000] = 0xe8;
    p32(
        &mut b,
        0x1001,
        (plt_va as i64 - (text_va + 5) as i64) as u32,
    );
    b[0x1005..0x1008].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    // .plt.sec: endbr64; jmp [rip -> got_va]
    b[0x1100..0x1106].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]);
    p32(
        &mut b,
        0x1106,
        (got_va as i64 - (plt_va + 10) as i64) as u32,
    );
    // .dynstr / .dynsym / .rela.plt / .dynamic / .shstrtab
    let dynstr = b"\0free\0libc.so.6\0";
    b[0x2200..0x2200 + dynstr.len()].copy_from_slice(dynstr);
    p32(&mut b, 0x2100 + 24, 1);
    b[0x2100 + 24 + 4] = 0x12;
    p64(&mut b, 0x2300, got_va);
    p64(&mut b, 0x2300 + 8, (1u64 << 32) | 7);
    p64(&mut b, 0x2380, 1);
    p64(&mut b, 0x2388, 6);
    let shstr = b"\0.text\0.plt.sec\0.got.plt\0.dynsym\0.dynstr\0.rela.plt\0.dynamic\0.shstrtab\0";
    b[0x2480..0x2480 + shstr.len()].copy_from_slice(shstr);

    shdr(&mut b, 1, 1, 1, 6, text_va, 0x1000, 8, 0, 0, 0);
    shdr(&mut b, 2, 7, 1, 6, plt_va, 0x1100, 16, 0, 0, 16);
    shdr(&mut b, 3, 16, 1, 3, got_va, 0x2000, 8, 0, 0, 8);
    shdr(&mut b, 4, 25, 11, 2, base + 0x2100, 0x2100, 48, 5, 1, 24);
    shdr(
        &mut b,
        5,
        33,
        3,
        2,
        base + 0x2200,
        0x2200,
        dynstr.len() as u64,
        0,
        0,
        0,
    );
    shdr(&mut b, 6, 41, 4, 2, base + 0x2300, 0x2300, 24, 4, 0, 24);
    shdr(&mut b, 7, 51, 6, 3, base + 0x2380, 0x2380, 32, 5, 0, 16);
    shdr(
        &mut b,
        8,
        60,
        3,
        0,
        base + 0x2480,
        0x2480,
        shstr.len() as u64,
        0,
        0,
        0,
    );

    let (_dir, mut app) = open_workbench(&b)?;
    assert!(matches!(app.flow, Flow::Ready(_)));
    app.mode = Mode::Program;
    app.decompiler.active = true;
    let ctx = Context::default();
    theme(&ctx);
    let frame = run_frame(&ctx, &mut app, vec2(1280., 760.), vec![]);

    let rows = app
        .decompiler
        .rows
        .as_deref()
        .expect("expected C-like rows");
    let call_row = rows
        .iter()
        .find(|r| r.text.contains("free(") && r.text.contains("external_abi_import"))
        .unwrap_or_else(|| panic!("missing AbiCall provenance row: {rows:?}"));
    assert!(
        call_row
            .origins
            .iter()
            .any(|s| s.va == text_va && s.file == 0x1000 && s.len == 5),
        "expected exact call Span in origins: {:?}",
        call_row.origins
    );
    assert!(
        frame.shapes.iter().any(|shape| match &shape.shape {
            Shape::Text(t) => t.galley.text().contains("external_abi_import"),
            _ => false,
        }),
        "expected rendered desktop frame to display external_abi_import provenance"
    );
    Ok(())
}
