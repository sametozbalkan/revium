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

fn render_panel(ctx: &Context, app: &mut Workbench, size: Vec2, events: Vec<Event>) -> FullOutput {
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
        MemoryBarrier, MemoryBarrierKind, MemorySsaVersion, MemoryVersionKind, StackMemoryReport,
        StackObject, StackObjectStatus,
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
