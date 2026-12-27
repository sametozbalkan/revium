//! Unit, invariant, tamper, cancellation, and large-CFG tests for R4.18.7.
use super::*;
use crate::Image;
use crate::semantics::support::preview::{arithmetic, diamond};
use crate::semantics::{
    Flow, FlowBudget, FlowDiagnostics, PartialBarrierKind, PartialPseudocode, PartialRowKind,
    StopDiagnostic,
};
use crate::structure::{
    Block, BoundaryKind, BoundaryNote, Edge, ExpansionBudget, JumpTable, Kind, Line, Structure,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

fn assert_partial_invariants(graph: &Structure, pp: &PartialPseudocode) {
    assert_eq!(pp.entry, graph.root);
    assert_eq!(pp.total_blocks, graph.blocks.len());
    assert_eq!(pp.total_instructions, graph.lines.len());
    assert!(pp.modeled_blocks <= pp.total_blocks);
    assert!(pp.modeled_instructions <= pp.total_instructions);
    assert!(
        !pp.unresolved_sites.is_empty(),
        "partial pseudocode must record at least one unresolved site"
    );
    assert!(!pp.rows.is_empty(), "partial pseudocode must emit rows");
    for row in &pp.rows {
        if row.kind == PartialRowKind::Notice {
            assert!(
                row.origins.is_empty(),
                "notice row {:?} must have empty origins",
                row.text
            );
            assert_eq!(row.scope, PartialRowScope::Notice);
        } else {
            assert!(
                !row.origins.is_empty(),
                "partial pseudocode row {:?} missing origins",
                row.text
            );
        }
        assert!(
            !row.text.contains("C-like pseudocode") && !row.text.contains("uint32_t sub_"),
            "partial pseudocode row leaked fabricated C-like output: {}",
            row.text
        );
        for span in &row.origins {
            assert!(span.len > 0, "origin span length must be > 0");
            assert!(
                graph.lines.contains_key(&span.va),
                "origin VA {:#x} missing from graph.lines",
                span.va
            );
        }
    }
    let mut keys: Vec<_> = pp
        .unresolved_sites
        .iter()
        .map(|s| (s.va, s.kind, s.reason.as_str()))
        .collect();
    let before = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(
        before,
        keys.len(),
        "unresolved_sites must be deduplicated by (va, kind, reason)"
    );
}

#[test]
fn partial_pseudocode_none_on_ready_and_empty_graph() -> Result<()> {
    let bytes = diamond(false);
    let report = Image::parse(&bytes)?.explain(None)?;
    assert!(matches!(report.flow, Flow::Ready(_)));
    assert!(report.partial_pseudocode.is_none());
    assert!(
        PartialPseudocode::derive(
            &report.graph,
            &report.traces,
            &report.flow,
            report.diagnostics.as_ref().unwrap()
        )
        .is_none()
    );

    let mut empty = report.graph;
    empty.lines.clear();
    empty.blocks.clear();
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "empty".into(),
            site: None,
        }),
        summary: None,
        abi: None,
    };
    assert!(
        PartialPseudocode::derive(
            &empty,
            &BTreeMap::new(),
            &Flow::Partial("empty".into()),
            &diag
        )
        .is_none()
    );
    Ok(())
}

#[test]
fn partial_pseudocode_opaque_and_tamper_checks() -> Result<()> {
    // cpuid (0x0f 0xa2) triggers an opaque barrier -> Flow::Partial
    let bytes = arithmetic(false, &[0x89, 0xf8, 0x0f, 0xa2, 0xc3]);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    assert!(matches!(report.flow, Flow::Partial(_)));
    let pp = report
        .partial_pseudocode
        .as_ref()
        .expect("Partial report must carry partial_pseudocode");
    assert_partial_invariants(&report.graph, pp);
    assert!(
        pp.rows
            .iter()
            .any(|r| r.kind == PartialRowKind::BlockHeader)
    );
    assert!(pp.unresolved_sites.iter().any(|s| matches!(
        s.kind,
        PartialBarrierKind::OpaqueInstruction | PartialBarrierKind::AnalysisStop
    )));

    // Tamper 1: forged origin VA in partial_pseudocode must fail verification.
    let orig = report.partial_pseudocode.clone();
    report.partial_pseudocode.as_mut().unwrap().rows[0].origins[0].va = 0xdead_beef;
    assert!(report.verify_sources(&bytes).is_err());
    report.partial_pseudocode = orig;
    report.verify_sources(&bytes)?;

    // Tamper 2: altered modeled_instructions count must fail verification.
    report
        .partial_pseudocode
        .as_mut()
        .unwrap()
        .modeled_instructions = 999;
    assert!(report.verify_sources(&bytes).is_err());
    Ok(())
}

#[test]
fn ready_report_rejects_attached_partial_pseudocode() -> Result<()> {
    let bytes = diamond(false);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    assert!(matches!(report.flow, Flow::Ready(_)));
    let first_va = *report.graph.lines.keys().next().unwrap();
    let first_line = &report.graph.lines[&first_va];
    report.partial_pseudocode = Some(PartialPseudocode {
        entry: report.graph.root,
        total_blocks: report.graph.blocks.len(),
        modeled_blocks: 0,
        total_instructions: report.graph.lines.len(),
        modeled_instructions: 0,
        truncated: false,
        unresolved_sites: vec![UnresolvedSite {
            va: Some(first_va),
            kind: PartialBarrierKind::AnalysisStop,
            reason: "injected".into(),
        }],
        rows: vec![PartialRow {
            indent: 0,
            text: "/* injected */".into(),
            origins: vec![Span {
                va: first_va,
                file: first_line.file,
                len: first_line.bytes.len() as u8,
            }],
            kind: PartialRowKind::Barrier,
            scope: PartialRowScope::Root,
        }],
    });
    assert!(
        report.verify_sources(&bytes).is_err(),
        "Ready report must reject attached partial_pseudocode"
    );
    Ok(())
}

#[test]
fn partial_pseudocode_classifies_indirect_call_jump_gap_budget_and_cancel() -> Result<()> {
    let bytes = arithmetic(false, &[0x89, 0xf8, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    let root = report.graph.root;
    let first_va = *report.graph.lines.keys().next().unwrap();
    let last_va = *report.graph.lines.keys().last().unwrap();

    // Unresolved indirect jump + decode gap (gap VA NOT in graph.lines)
    let mut g_jmp = serde_json::from_value::<Structure>(serde_json::to_value(&report.graph)?)?;
    let mut edges: Vec<Edge> = vec![Edge {
        from: last_va,
        to: None,
        kind: Kind::Jump,
    }];
    edges.extend(g_jmp.edges.iter().map(|e| Edge {
        from: e.from,
        to: e.to,
        kind: e.kind,
    }));
    let mut g_jmp_val = serde_json::to_value(&g_jmp)?;
    g_jmp_val["edges"] = serde_json::to_value(edges)?;
    g_jmp = serde_json::from_value(g_jmp_val)?;
    g_jmp.gaps.insert(0x9999_0000, "decode gap".into());
    g_jmp.boundaries.insert(
        last_va,
        BoundaryNote {
            kind: BoundaryKind::AmbiguousExit,
            target: None,
            provenance: "unresolved_indirect_jump".into(),
        },
    );
    let diag_jmp = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "unresolved indirect jump".into(),
            site: Some(last_va),
        }),
        summary: None,
        abi: None,
    };
    let pp_jmp = PartialPseudocode::derive(
        &g_jmp,
        &report.traces,
        &Flow::Partial("unresolved indirect jump".into()),
        &diag_jmp,
    )
    .expect("expected Some");
    assert_partial_invariants(&g_jmp, &pp_jmp);
    assert!(
        pp_jmp
            .unresolved_sites
            .iter()
            .any(|s| s.va == Some(last_va) && s.kind == PartialBarrierKind::UnresolvedIndirectJump)
    );
    assert!(
        pp_jmp
            .unresolved_sites
            .iter()
            .any(|s| s.va == Some(0x9999_0000) && s.kind == PartialBarrierKind::DecodeGap)
    );

    // Unresolved indirect call
    let mut g_call_val = serde_json::to_value(&report.graph)?;
    g_call_val["edges"] = serde_json::to_value(vec![Edge {
        from: first_va,
        to: None,
        kind: Kind::Call,
    }])?;
    let g_call: Structure = serde_json::from_value(g_call_val)?;
    let mut g_call_fixed = g_call;
    g_call_fixed.blocks = vec![Block {
        start: root,
        last: first_va,
        owners: Set::from([root]),
    }];
    let diag_call = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "unresolved indirect call".into(),
            site: Some(first_va),
        }),
        summary: None,
        abi: None,
    };
    let pp_call = PartialPseudocode::derive(
        &g_call_fixed,
        &report.traces,
        &Flow::Partial("unresolved indirect call".into()),
        &diag_call,
    )
    .expect("expected Some");
    assert_partial_invariants(&g_call_fixed, &pp_call);
    assert!(
        pp_call
            .unresolved_sites
            .iter()
            .any(|s| s.kind == PartialBarrierKind::UnresolvedIndirectCall)
    );

    // Region budget stop
    let diag_budget = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "region exceeds 4 blocks".into(),
            site: Some(root),
        }),
        summary: None,
        abi: None,
    };
    let pp_budget = PartialPseudocode::derive(
        &report.graph,
        &report.traces,
        &Flow::Partial("region exceeds 4 blocks".into()),
        &diag_budget,
    )
    .expect("expected Some");
    assert_partial_invariants(&report.graph, &pp_budget);
    assert!(
        pp_budget
            .unresolved_sites
            .iter()
            .any(|s| s.kind == PartialBarrierKind::RegionBudget)
    );

    // Cancelled stop
    let diag_cancel = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "analysis cancelled".into(),
            site: None,
        }),
        summary: None,
        abi: None,
    };
    let pp_cancel = PartialPseudocode::derive(
        &report.graph,
        &report.traces,
        &Flow::Partial("analysis cancelled".into()),
        &diag_cancel,
    )
    .expect("expected Some");
    assert_partial_invariants(&report.graph, &pp_cancel);
    assert!(
        pp_cancel
            .unresolved_sites
            .iter()
            .any(|s| s.kind == PartialBarrierKind::Cancelled)
    );

    // Check Line type usage stays clean when inserting synthetic entries if needed
    let _ = Line {
        va: first_va,
        file: 0,
        bytes: vec![0x90],
        text: "nop".into(),
        owners: Set::new(),
    };
    Ok(())
}

#[test]
fn mid_analysis_cancellation_returns_err_without_panicking() -> Result<()> {
    let bytes = diamond(false);
    let image = Image::parse(&bytes)?;
    let graph = image.structure_with_budget(None, ExpansionBudget::default(), &|| false)?;
    // 1. Immediate cancellation before structure walk returns Err("analysis cancelled").
    assert!(
        image
            .explain_with_budget_cancellable(
                None,
                false,
                ExpansionBudget::default(),
                FlowBudget::default(),
                &|| true,
            )
            .unwrap_err()
            .to_string()
            .contains("analysis cancelled")
    );
    // 2. Cancellation entering lift_graph_cancellable returns Err("analysis cancelled").
    assert!(
        image
            .lift_graph_cancellable(&graph, &|| true)
            .unwrap_err()
            .to_string()
            .contains("analysis cancelled")
    );
    // 3. Confirm PartialPseudocode::derive still maps an explicit cancelled flow to Cancelled.
    let traces = image.lift_graph(&graph)?;
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "analysis cancelled".into(),
            site: None,
        }),
        summary: None,
        abi: None,
    };
    let pp = PartialPseudocode::derive(
        &graph,
        &traces,
        &Flow::Partial("analysis cancelled".into()),
        &diag,
    )
    .expect("cancelled flow must emit partial pseudocode");
    assert_partial_invariants(&graph, &pp);
    assert!(
        pp.unresolved_sites
            .iter()
            .any(|s| s.kind == PartialBarrierKind::Cancelled)
    );
    // 4. Cancellation after structure walk (entering lift/flow) returns Err("analysis cancelled").
    let calls = AtomicUsize::new(0);
    let err = image
        .explain_graph_with_budget_cancellable(graph, FlowBudget::default(), &|| {
            calls.fetch_add(1, Ordering::Relaxed);
            true
        })
        .unwrap_err();
    assert!(
        err.to_string().contains("analysis cancelled"),
        "expected cancellation error, got: {err}"
    );
    Ok(())
}

#[test]
fn tampered_opaque_replaced_with_constant32_and_ready_rejected() -> Result<()> {
    // cpuid; ret -> genuinely Partial due to Op::Opaque.
    let bytes = arithmetic(false, &[0x89, 0xf8, 0x0f, 0xa2, 0xc3]);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    assert!(matches!(report.flow, Flow::Partial(_)));

    let root = report.graph.root;
    let ret_va = *report.graph.lines.keys().last().unwrap();
    let ret_line = &report.graph.lines[&ret_va];
    let ret_span = Span {
        va: ret_va,
        file: ret_line.file,
        len: ret_line.bytes.len() as u8,
    };
    let trace = report.traces.get_mut(&root).unwrap();
    let opaque_idx = trace
        .steps
        .iter()
        .position(|s| matches!(s.raw, Op::Opaque(_)))
        .expect("expected Op::Opaque for cpuid");
    trace.steps[opaque_idx].destination = Some(Slot(0));
    trace.steps[opaque_idx].raw = Op::Constant32(1337);
    trace.steps[opaque_idx].ssa = Op::Constant32(1337);
    trace.steps[opaque_idx].definition = Some(opaque_idx);
    // Restore the skipped `ret` step so Trace::valid() and Program::build() both pass.
    if trace.skipped > 0 {
        trace.steps.push(crate::semantics::Step {
            source: ret_span,
            destination: None,
            raw: Op::Return,
            ssa: Op::Return,
            definition: None,
        });
        trace.skipped = 0;
    }
    assert!(
        trace.valid(),
        "forged trace should be locally self-consistent"
    );
    let forged_program =
        Program::build(&report.graph, &report.traces).expect("forged trace should build Ready");
    report.flow = Flow::Ready(forged_program);
    report.partial_pseudocode = None;
    let err = report
        .verify_sources_with_budget(&revium_core::SliceSource(&bytes), FlowBudget::default())
        .unwrap_err();
    assert!(
        err.to_string().contains("instruction evidence mismatch"),
        "expected unconditional lift_graph tamper rejection, got: {err}"
    );
    Ok(())
}

#[test]
fn partial_pseudocode_does_not_pool_secondary_fallback_budget_or_cancel() -> Result<()> {
    let bytes = arithmetic(false, &[0x89, 0xf8, 0x0f, 0xa2, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    let root = report.graph.root;
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "unsupported instruction".into(),
            site: Some(root),
        }),
        summary: Some(StopDiagnostic {
            reason: "summary budget exceeded".into(),
            site: Some(root),
        }),
        abi: Some(StopDiagnostic {
            reason: "analysis cancelled".into(),
            site: Some(root),
        }),
    };
    let pp = PartialPseudocode::derive(
        &report.graph,
        &report.traces,
        &Flow::Partial("unsupported instruction".into()),
        &diag,
    )
    .expect("expected Some");
    assert_partial_invariants(&report.graph, &pp);
    assert!(
        !pp.unresolved_sites
            .iter()
            .any(|s| s.kind == PartialBarrierKind::RegionBudget),
        "secondary fallback budget diagnostic must not pollute primary opaque stop: {:?}",
        pp.unresolved_sites
    );
    assert!(
        !pp.unresolved_sites
            .iter()
            .any(|s| s.kind == PartialBarrierKind::Cancelled),
        "secondary fallback cancel diagnostic must not pollute primary opaque stop: {:?}",
        pp.unresolved_sites
    );
    Ok(())
}

#[test]
fn forged_loop_call_missing_slot0_phi_mul_rdx_frame_and_readle32_rejected() -> Result<()> {
    use crate::semantics::ir::CallProvenance;
    use crate::semantics::{CallSymbol, FrameOp};
    let span = |va: u64, len: u8| Span { va, file: va, len };

    // 1. Missing Slot(0) header phi with loop AbiCall.
    let p_missing_phi = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1000,
                dominators: Set::from([0x1000]),
                phis: vec![],
                body: vec![],
                exit: Exit::Next(0x1010),
                end: span(0x1000, 1),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1010,
                dominators: Set::from([0x1000, 0x1010]),
                phis: vec![],
                body: vec![Assign {
                    output: Binding {
                        id: 0,
                        ty: Type::Word32,
                        slot: Slot(0),
                    },
                    source: span(0x1010, 5),
                    expr: Op::AbiCall {
                        target: 0x2000,
                        args: [None; 6],
                        arg_count: 0,
                        wide_args: 0,
                        wide_return: false,
                        clobbered_mask: 0x0f07,
                        provenance: CallProvenance::UnverifiedInternalAbi,
                        import_name: Some(CallSymbol::new("helper")),
                        tail: false,
                        noreturn: false,
                        fp_args: 0,
                        fp_return: None,
                        xmm_clobbered_mask: 0,
                        is_void: false,
                        fp_single_mask: 0,
                        pointer_args: 0,
                        writes_memory: true,
                        unknown_mem_effects: true,
                    },
                }],
                exit: Exit::If {
                    condition: Use::Input(Slot(0)),
                    yes: 0x1010,
                    no: 0x1020,
                },
                end: span(0x1015, 2),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1020,
                dominators: Set::from([0x1000, 0x1010, 0x1020]),
                phis: vec![],
                body: vec![],
                exit: Exit::Return(Some(Use::Def(0))),
                end: span(0x1020, 1),
            },
        ],
    };
    assert!(
        p_missing_phi.validate().is_err(),
        "forged loop AbiCall missing Slot(0) phi must be rejected"
    );

    // 2. Loop Mul64 clobbering pre-loop rdx (Slot(2)) read after the loop.
    let p_mul_rdx = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1000,
                dominators: Set::from([0x1000]),
                phis: vec![],
                body: vec![Assign {
                    output: Binding {
                        id: 0,
                        ty: Type::Wide64,
                        slot: Slot(2),
                    },
                    source: span(0x1000, 3),
                    expr: Op::Constant64(42),
                }],
                exit: Exit::Next(0x1010),
                end: span(0x1003, 1),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1010,
                dominators: Set::from([0x1000, 0x1010]),
                phis: vec![],
                body: vec![
                    Assign {
                        output: Binding {
                            id: 1,
                            ty: Type::Wide64,
                            slot: Slot(0),
                        },
                        source: span(0x1010, 3),
                        expr: Op::Mul64(Use::Input(Slot(0)), Use::Input(Slot(1))),
                    },
                    Assign {
                        output: Binding {
                            id: 2,
                            ty: Type::Bool,
                            slot: crate::semantics::ir::ZF,
                        },
                        source: span(0x1013, 2),
                        expr: Op::IsZero(Use::Input(Slot(7))),
                    },
                ],
                exit: Exit::If {
                    condition: Use::Def(2),
                    yes: 0x1010,
                    no: 0x1020,
                },
                end: span(0x1015, 2),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1020,
                dominators: Set::from([0x1000, 0x1010, 0x1020]),
                phis: vec![],
                body: vec![Assign {
                    output: Binding {
                        id: 3,
                        ty: Type::Wide64,
                        slot: Slot(0),
                    },
                    source: span(0x1020, 3),
                    expr: Op::Move64(Use::Def(0)),
                }],
                exit: Exit::Return(Some(Use::Def(3))),
                end: span(0x1023, 1),
            },
        ],
    };
    assert!(
        p_mul_rdx.validate().is_err(),
        "forged loop Mul64 clobbering pre-loop rdx must be rejected"
    );

    // 3. Loop Op::Frame (Release / PopScratch) inside a natural loop.
    for frame_op in [FrameOp::Release, FrameOp::PopScratch(3)] {
        let p_frame = Program {
            call: None,
            extra_calls: vec![],
            ro_strings: Map::new(),
            nodes: vec![
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x1000,
                    dominators: Set::from([0x1000]),
                    phis: vec![],
                    body: vec![Assign {
                        output: Binding {
                            id: 0,
                            ty: Type::Word32,
                            slot: Slot(3),
                        },
                        source: span(0x1000, 3),
                        expr: Op::Constant32(7),
                    }],
                    exit: Exit::Next(0x1010),
                    end: span(0x1003, 1),
                },
                Node {
                    padding: vec![],
                    frame: vec![(span(0x1010, 1), frame_op, 0)],
                    marker: None,
                    start: 0x1010,
                    dominators: Set::from([0x1000, 0x1010]),
                    phis: vec![],
                    body: vec![Assign {
                        output: Binding {
                            id: 1,
                            ty: Type::Bool,
                            slot: crate::semantics::ir::ZF,
                        },
                        source: span(0x1011, 2),
                        expr: Op::IsZero(Use::Input(Slot(7))),
                    }],
                    exit: Exit::If {
                        condition: Use::Def(1),
                        yes: 0x1010,
                        no: 0x1020,
                    },
                    end: span(0x1013, 2),
                },
                Node {
                    padding: vec![],
                    frame: vec![],
                    marker: None,
                    start: 0x1020,
                    dominators: Set::from([0x1000, 0x1010, 0x1020]),
                    phis: vec![],
                    body: vec![],
                    exit: Exit::Return(Some(Use::Def(0))),
                    end: span(0x1020, 1),
                },
            ],
        };
        assert!(
            p_frame.validate().is_err(),
            "forged loop Op::Frame({frame_op:?}) must be rejected"
        );
    }

    // 4. Op::ReadLe32 on writable .data inside a loop with an unverified ABI call.
    let p_read_le32 = Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1000,
                dominators: Set::from([0x1000]),
                phis: vec![],
                body: vec![],
                exit: Exit::Next(0x1010),
                end: span(0x1000, 1),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1010,
                dominators: Set::from([0x1000, 0x1010]),
                phis: vec![],
                body: vec![
                    Assign {
                        output: Binding {
                            id: 0,
                            ty: Type::Word32,
                            slot: Slot(0),
                        },
                        source: span(0x1010, 5),
                        expr: Op::AbiCall {
                            target: 0x2000,
                            args: [None; 6],
                            arg_count: 0,
                            wide_args: 0,
                            wide_return: false,
                            clobbered_mask: 0x0f07,
                            provenance: CallProvenance::UnverifiedInternalAbi,
                            import_name: Some(CallSymbol::new("mutate")),
                            tail: false,
                            noreturn: false,
                            fp_args: 0,
                            fp_return: None,
                            xmm_clobbered_mask: 0,
                            is_void: false,
                            fp_single_mask: 0,
                            pointer_args: 0,
                            writes_memory: true,
                            unknown_mem_effects: true,
                        },
                    },
                    Assign {
                        output: Binding {
                            id: 1,
                            ty: Type::Word32,
                            slot: Slot(3),
                        },
                        source: span(0x1015, 6),
                        expr: Op::ReadLe32 {
                            span: Span {
                                va: 0x601000,
                                file: 0x2000,
                                len: 4,
                            },
                            bytes: [1, 0, 0, 0],
                        },
                    },
                    Assign {
                        output: Binding {
                            id: 2,
                            ty: Type::Bool,
                            slot: crate::semantics::ir::ZF,
                        },
                        source: span(0x101b, 2),
                        expr: Op::IsZero(Use::Def(1)),
                    },
                ],
                exit: Exit::If {
                    condition: Use::Def(2),
                    yes: 0x1010,
                    no: 0x1020,
                },
                end: span(0x101d, 2),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1020,
                dominators: Set::from([0x1000, 0x1010, 0x1020]),
                phis: vec![],
                body: vec![],
                exit: Exit::Return(Some(Use::Def(1))),
                end: span(0x1020, 1),
            },
        ],
    };
    assert!(
        p_read_le32.validate().is_err(),
        "forged Op::ReadLe32 inside loop with unverified ABI call must be rejected"
    );
    Ok(())
}

#[test]
fn tampered_jump_table_is_rejected_by_verify_sources() -> Result<()> {
    let bytes = arithmetic(false, &[0x89, 0xf8, 0xc3]);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    report.graph.jump_tables.push(JumpTable {
        branch_va: report.graph.root,
        table_va: 0x1000,
        entry_size: 4,
        case_count: 2,
        default_va: report.graph.root,
        targets: vec![0xdead_0000, 0xdead_0004],
        provenance: "ro_pic_rel32".into(),
        base_key: 0,
    });
    assert!(
        report.verify_sources(&bytes).is_err(),
        "forged JumpTable must fail verify_sources"
    );
    Ok(())
}

#[test]
fn dynamic_bitset_dominators_handle_over_128_blocks() -> Result<()> {
    // Chain of 140 blocks with a single back-edge from block 138 -> block 1
    // and an exit edge from block 138 -> exit block 139 so the loop has an exit.
    let count = 140u64;
    let base = 0x1000u64;
    let mut parents: Map<u64, Set<u64>> = Map::new();
    for i in 0..count {
        let va = base + i * 4;
        let preds = if i == 0 {
            Set::new()
        } else if i == 1 {
            Set::from([base, base + (count - 2) * 4])
        } else {
            Set::from([base + (i - 1) * 4])
        };
        parents.insert(va, preds);
    }
    let cycles = cycle::schedule_cancellable(&mut parents, base, 512, &|| false)?;
    assert_eq!(cycles.len(), 1);
    assert_eq!(cycles[0].header, base + 4);
    assert!(cycles[0].latches.contains(&(base + (count - 2) * 4)));
    Ok(())
}
