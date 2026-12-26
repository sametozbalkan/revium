//! R4.18.12 "Selected function first" partial pseudocode selection,
//! stop-diagnostic pinning, notice hygiene, and ownership tamper tests.
use revium_analysis::Image;
use revium_analysis::semantics::{
    ANALYSIS_VERSION, Flow, FlowBudget, FlowDiagnostics, MAX_PARTIAL_ROWS, Op, PartialBarrierKind,
    PartialPseudocode, PartialRowKind, PartialRowScope, Span, Step, Stop, StopDiagnostic, Trace,
};
use revium_analysis::structure::{
    Block, BoundaryKind, BoundaryNote, Edge, Edges, Kind, Line, Structure,
};
use revium_core::{SliceSource, Va};
use std::collections::{BTreeMap, BTreeSet};

const ELF_BASE: u64 = 0x40_0000;
const ELF_TEXT_OFF: usize = 0x1000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x1000;

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn patch_rel32(buf: &mut [u8], disp_at: usize, next_ip: u64, target: u64) {
    let disp = i32::try_from(target as i128 - next_ip as i128).expect("rel32 fits");
    buf[disp_at..disp_at + 4].copy_from_slice(&disp.to_le_bytes());
}

fn build_elf64(code: &[u8]) -> Vec<u8> {
    let text_sz = code.len().max(0x1000).next_multiple_of(0x1000);
    let shoff = ELF_TEXT_OFF + text_sz;
    let phnum: u16 = 1;
    let shnum: u16 = 3;
    let mut b = vec![0u8; shoff + usize::from(shnum) * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, ELF_TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [
        (52, 64),
        (54, 56),
        (56, phnum),
        (58, 64),
        (60, shnum),
        (62, shnum - 1),
    ] {
        put16(&mut b, at, v);
    }

    let p = 64;
    put32(&mut b, p, 1); // PT_LOAD
    put32(&mut b, p + 4, 5); // PF_R | PF_X
    put64(&mut b, p + 8, ELF_TEXT_OFF as u64);
    put64(&mut b, p + 16, ELF_TEXT_VA);
    put64(&mut b, p + 24, ELF_TEXT_VA);
    put64(&mut b, p + 32, text_sz as u64);
    put64(&mut b, p + 40, text_sz as u64);
    put64(&mut b, p + 48, 0x1000);

    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    // NULL, .text, .shstrtab (empty).
    let sh1 = shoff + 64;
    put32(&mut b, sh1 + 4, 1); // SHT_PROGBITS
    put64(&mut b, sh1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
    put64(&mut b, sh1 + 16, ELF_TEXT_VA);
    put64(&mut b, sh1 + 24, ELF_TEXT_OFF as u64);
    put64(&mut b, sh1 + 32, text_sz as u64);
    put64(&mut b, sh1 + 48, 16);

    let sh2 = shoff + 128;
    put32(&mut b, sh2 + 4, 3); // SHT_STRTAB
    put64(&mut b, sh2 + 24, shoff as u64);
    put64(&mut b, sh2 + 32, 0);
    b
}

fn synthetic_line(va: u64, bytes: &[u8], text: &str, owners: &[u64]) -> Line {
    Line {
        va,
        file: va - ELF_BASE,
        bytes: bytes.to_vec(),
        text: text.to_owned(),
        owners: owners.iter().copied().collect(),
    }
}

fn synthetic_edges(raw: Vec<Edge>) -> Edges {
    serde_json::from_value(serde_json::to_value(raw).unwrap()).unwrap()
}

fn synthetic_nop_step(va: u64) -> Step {
    Step {
        source: Span {
            va,
            file: va - ELF_BASE,
            len: 1,
        },
        destination: None,
        raw: Op::Padding,
        ssa: Op::Padding,
        definition: None,
    }
}

fn synthetic_opaque_step(va: u64, len: u8) -> Step {
    Step {
        source: Span {
            va,
            file: va - ELF_BASE,
            len,
        },
        destination: None,
        raw: Op::Opaque(Stop::Unsupported),
        ssa: Op::Opaque(Stop::Unsupported),
        definition: None,
    }
}

#[test]
fn analysis_version_is_23() {
    assert_eq!(ANALYSIS_VERSION, 23);
}

#[test]
fn root_precedes_large_lower_va_callee_and_truncates_cleanly() {
    // Place a huge lower-VA callee (>270 instructions -> >256 partial rows)
    // followed by the root caller function containing an opaque `cpuid` so it
    // produces Flow::Partial.
    let mut code = Vec::new();
    let callee_va = ELF_TEXT_VA;
    for _ in 0..270 {
        // add eax, 1 (3 bytes: 83 c0 01)
        code.extend_from_slice(&[0x83, 0xc0, 0x01]);
    }
    code.push(0xc3); // ret

    let root_va = ELF_TEXT_VA + code.len() as u64;
    // mov eax, 7 (5 bytes)
    code.extend_from_slice(&[0xb8, 0x07, 0x00, 0x00, 0x00]);
    // call callee_va (5 bytes)
    let call_disp_at = code.len() + 1;
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    let next_ip = ELF_TEXT_VA + code.len() as u64;
    patch_rel32(&mut code, call_disp_at, next_ip, callee_va);
    // cpuid (2 bytes, opaque)
    let cpuid_va = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0x0f, 0xa2]);
    code.push(0xc3); // ret

    let elf = build_elf64(&code);
    let image = Image::parse(&elf).expect("parse ELF64");
    let report = image.explain(Some(Va(root_va))).expect("explain root");
    report
        .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
        .expect("untampered report must verify");

    assert!(matches!(report.flow, Flow::Partial(_)));
    let pp = report
        .partial_pseudocode
        .as_ref()
        .expect("partial_pseudocode required");
    assert_eq!(pp.entry, root_va);
    assert!(pp.truncated);
    assert!(pp.rows.len() <= MAX_PARTIAL_ROWS);

    // Entry header MUST be row 0 and Root-scoped.
    let first = &pp.rows[0];
    assert_eq!(first.kind, PartialRowKind::BlockHeader);
    assert_eq!(first.scope, PartialRowScope::Root);
    assert_eq!(first.origins[0].va, root_va);
    assert_eq!(first.text, format!("block_{root_va:x}:"));

    // Root modeled step must be present near the top.
    assert!(
        pp.rows
            .iter()
            .any(|r| r.kind == PartialRowKind::ModeledStep && r.scope == PartialRowScope::Root)
    );

    // Truncation notice must have empty origins and Notice scope.
    let trunc_row = pp
        .rows
        .iter()
        .find(|r| r.kind == PartialRowKind::Notice && r.text.contains("truncated"))
        .expect("explicit truncation notice required");
    assert!(trunc_row.origins.is_empty());
    assert_eq!(trunc_row.scope, PartialRowScope::Notice);

    // Callee context rows must be labeled Callee.
    let callee_hdr = pp
        .rows
        .iter()
        .find(|r| r.kind == PartialRowKind::BlockHeader && r.scope == PartialRowScope::Callee)
        .expect("callee header should be visible");
    assert!(callee_hdr.text.contains("/* callee */"));
    assert_eq!(callee_hdr.origins[0].va, callee_va);

    // ABI stop site (if any) must be cited by a non-notice row.
    if let Some(abi_va) = report
        .diagnostics
        .as_ref()
        .and_then(|d| d.abi.as_ref())
        .and_then(|s| s.site)
    {
        assert!(
            pp.rows
                .iter()
                .any(|r| r.kind != PartialRowKind::Notice
                    && r.origins.iter().any(|s| s.va == abi_va)),
            "ABI stop {abi_va:#x} must be cited by a non-notice row"
        );
    }

    // cpuid must be recorded as a real unresolved site.
    assert!(
        pp.unresolved_sites.iter().any(|s| s.va == Some(cpuid_va)),
        "expected cpuid unresolved site at {cpuid_va:#x}"
    );
}

#[test]
fn lower_va_backedge_cold_split_and_shared_block_ordering() {
    let root = 0x40_2000u64;
    let backedge = 0x40_1200u64;
    let cold = 0x40_1100u64;
    let shared = 0x40_1300u64;
    let callee = 0x40_1000u64;

    let mut lines = BTreeMap::new();
    lines.insert(callee, synthetic_line(callee, &[0x90], "nop", &[callee]));
    lines.insert(cold, synthetic_line(cold, &[0x90], "nop", &[root]));
    lines.insert(backedge, synthetic_line(backedge, &[0x90], "nop", &[root]));
    lines.insert(
        shared,
        synthetic_line(shared, &[0x90], "nop", &[root, callee]),
    );
    lines.insert(root, synthetic_line(root, &[0x90], "nop", &[root]));

    let blocks = vec![
        Block {
            start: callee,
            last: callee,
            owners: BTreeSet::from([callee]),
        },
        Block {
            start: cold,
            last: cold,
            owners: BTreeSet::from([root]),
        },
        Block {
            start: backedge,
            last: backedge,
            owners: BTreeSet::from([root]),
        },
        Block {
            start: shared,
            last: shared,
            owners: BTreeSet::from([root, callee]),
        },
        Block {
            start: root,
            last: root,
            owners: BTreeSet::from([root]),
        },
    ];
    let graph = Structure {
        root,
        functions: BTreeMap::from([(root, vec![]), (callee, vec![])]),
        lines,
        blocks,
        data: BTreeMap::new(),
        edges: synthetic_edges(vec![
            Edge {
                from: root,
                to: Some(cold),
                kind: Kind::Taken,
            },
            Edge {
                from: root,
                to: Some(backedge),
                kind: Kind::Next,
            },
            Edge {
                from: backedge,
                to: Some(shared),
                kind: Kind::Jump,
            },
            Edge {
                from: root,
                to: Some(callee),
                kind: Kind::Call,
            },
        ]),
        gaps: BTreeMap::new(),
        symbols: String::new(),
        local_only: false,
        boundaries: BTreeMap::new(),
        jump_tables: vec![],
    };
    let traces: BTreeMap<u64, Trace> = [callee, cold, backedge, shared, root]
        .into_iter()
        .map(|va| {
            (
                va,
                Trace {
                    steps: vec![synthetic_nop_step(va)],
                    skipped: 0,
                },
            )
        })
        .collect();
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "synthetic stop".into(),
            site: Some(root),
        }),
        summary: None,
        abi: None,
    };
    let pp = PartialPseudocode::derive(
        &graph,
        &traces,
        &Flow::Partial("synthetic stop".into()),
        &diag,
    )
    .expect("derive partial");

    let headers: Vec<(u64, PartialRowScope, &str)> = pp
        .rows
        .iter()
        .filter(|r| r.kind == PartialRowKind::BlockHeader)
        .map(|r| (r.origins[0].va, r.scope, r.text.as_str()))
        .collect();
    assert_eq!(
        headers,
        vec![
            (root, PartialRowScope::Root, "block_402000:"),
            (cold, PartialRowScope::Root, "block_401100:"),
            (backedge, PartialRowScope::Root, "block_401200:"),
            (
                shared,
                PartialRowScope::Shared,
                "block_401300: /* shared */"
            ),
            (
                callee,
                PartialRowScope::Callee,
                "block_401000: /* callee */"
            ),
        ]
    );
}

#[test]
fn missing_entry_emits_notice_first_and_never_fabricates_root() {
    let root = 0x40_2000u64;
    let other = 0x40_1000u64;
    let graph = Structure {
        root,
        functions: BTreeMap::from([(root, vec![]), (other, vec![])]),
        lines: BTreeMap::from([(other, synthetic_line(other, &[0x90], "nop", &[root, other]))]),
        blocks: vec![Block {
            start: other,
            last: other,
            owners: BTreeSet::from([root, other]),
        }],
        data: BTreeMap::new(),
        edges: synthetic_edges(vec![]),
        gaps: BTreeMap::new(),
        symbols: String::new(),
        local_only: false,
        boundaries: BTreeMap::new(),
        jump_tables: vec![],
    };
    let traces = BTreeMap::from([(
        other,
        Trace {
            steps: vec![synthetic_nop_step(other)],
            skipped: 0,
        },
    )]);
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "missing entry".into(),
            site: None,
        }),
        summary: None,
        abi: None,
    };
    let pp = PartialPseudocode::derive(
        &graph,
        &traces,
        &Flow::Partial("missing entry".into()),
        &diag,
    )
    .expect("derive partial");

    assert_eq!(pp.rows[0].kind, PartialRowKind::Notice);
    assert_eq!(pp.rows[0].scope, PartialRowScope::Notice);
    assert!(pp.rows[0].origins.is_empty());
    assert!(pp.rows[0].text.contains("0x402000"));
    assert!(
        pp.rows.iter().all(|r| r.scope != PartialRowScope::Root),
        "missing entry must never produce Root-scoped rows"
    );
    assert!(
        pp.unresolved_sites
            .iter()
            .any(|s| s.va.is_none() && s.kind == PartialBarrierKind::AnalysisStop)
    );
}

#[test]
fn siteless_budget_stop_never_substitutes_root_va() {
    let root = 0x40_1000u64;
    let graph = Structure {
        root,
        functions: BTreeMap::from([(root, vec![])]),
        lines: BTreeMap::from([(root, synthetic_line(root, &[0x90], "nop", &[root]))]),
        blocks: vec![Block {
            start: root,
            last: root,
            owners: BTreeSet::from([root]),
        }],
        data: BTreeMap::new(),
        edges: synthetic_edges(vec![]),
        gaps: BTreeMap::new(),
        symbols: String::new(),
        local_only: false,
        boundaries: BTreeMap::new(),
        jump_tables: vec![],
    };
    let traces = BTreeMap::from([(
        root,
        Trace {
            steps: vec![synthetic_nop_step(root)],
            skipped: 0,
        },
    )]);
    let reason = "region exceeds 256 blocks or 4096 instructions";
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: reason.into(),
            site: None,
        }),
        summary: None,
        abi: None,
    };
    let pp = PartialPseudocode::derive(&graph, &traces, &Flow::Partial(reason.into()), &diag)
        .expect("derive partial");

    assert!(
        pp.unresolved_sites
            .iter()
            .any(|s| s.va.is_none() && s.kind == PartialBarrierKind::RegionBudget),
        "expected site-less RegionBudget unresolved site"
    );
    assert!(
        pp.unresolved_sites.iter().all(|s| s.va != Some(root)),
        "must never substitute root VA for a site-less budget stop"
    );
    let notice = pp
        .rows
        .iter()
        .find(|r| r.kind == PartialRowKind::Notice)
        .expect("expected Notice row for site-less budget stop");
    assert!(notice.origins.is_empty());
    assert_eq!(notice.scope, PartialRowScope::Notice);
}

#[test]
fn trace_skipped_abi_stop_and_indirect_jump_after_opaque_are_both_cited() {
    let root = 0x40_1000u64;
    let mid = 0x40_1002u64;
    let last = 0x40_1006u64;
    let graph = Structure {
        root,
        functions: BTreeMap::from([(root, vec![])]),
        lines: BTreeMap::from([
            (root, synthetic_line(root, &[0x0f, 0xa2], "cpuid", &[root])),
            (
                mid,
                synthetic_line(mid, &[0x90, 0x90, 0x90, 0x90], "nop4", &[root]),
            ),
            (
                last,
                synthetic_line(last, &[0xff, 0xe0], "jmp rax", &[root]),
            ),
        ]),
        blocks: vec![Block {
            start: root,
            last,
            owners: BTreeSet::from([root]),
        }],
        data: BTreeMap::new(),
        edges: synthetic_edges(vec![
            Edge {
                from: root,
                to: Some(mid),
                kind: Kind::Next,
            },
            Edge {
                from: mid,
                to: Some(last),
                kind: Kind::Next,
            },
            Edge {
                from: last,
                to: None,
                kind: Kind::Jump,
            },
        ]),
        gaps: BTreeMap::new(),
        symbols: String::new(),
        local_only: false,
        boundaries: BTreeMap::from([(
            last,
            BoundaryNote {
                kind: BoundaryKind::AmbiguousExit,
                target: None,
                provenance: "unresolved_indirect_jump".into(),
            },
        )]),
        jump_tables: vec![],
    };
    // Trace halted on the earlier opaque at `root`, skipping `mid` and `last`.
    let traces = BTreeMap::from([(
        root,
        Trace {
            steps: vec![synthetic_opaque_step(root, 2)],
            skipped: 2,
        },
    )]);
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "opaque effect at 0x401000".into(),
            site: Some(root),
        }),
        summary: Some(StopDiagnostic {
            reason: "summary blocked".into(),
            site: Some(root),
        }),
        abi: Some(StopDiagnostic {
            reason: "opaque effect at 0x401002".into(),
            site: Some(mid),
        }),
    };
    let pp = PartialPseudocode::derive(
        &graph,
        &traces,
        &Flow::Partial("opaque effect at 0x401000".into()),
        &diag,
    )
    .expect("derive partial");

    // `mid` (skipped by trace after opaque) must be pinned as a Barrier citing `mid`.
    assert!(
        pp.rows.iter().any(|r| {
            r.kind == PartialRowKind::Barrier
                && r.scope == PartialRowScope::Root
                && r.origins.iter().any(|s| s.va == mid)
                && r.text.contains("(abi)")
        }),
        "trace-skipped ABI stop at {mid:#x} must be pinned"
    );
    // `last` (unresolved indirect jump after earlier opaque in same block) must NOT be suppressed.
    assert!(
        pp.rows.iter().any(|r| {
            r.kind == PartialRowKind::Barrier
                && r.scope == PartialRowScope::Root
                && r.origins.iter().any(|s| s.va == last)
                && r.text.contains("unresolved_indirect_jump")
        }),
        "unresolved indirect jump at {last:#x} must not be suppressed by earlier barrier"
    );
}

#[test]
fn verify_sources_rejects_forged_ownership_and_invalid_notices() {
    // callee_va (lower) is called by root_va (higher), which ends in cpuid + ret.
    let mut code = Vec::new();
    let callee_va = ELF_TEXT_VA;
    code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]); // mov eax, 1; ret
    let root_va = ELF_TEXT_VA + code.len() as u64;
    let call_disp_at = code.len() + 1;
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    let next_ip = ELF_TEXT_VA + code.len() as u64;
    patch_rel32(&mut code, call_disp_at, next_ip, callee_va);
    let cpuid_va = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0x0f, 0xa2, 0xc3]); // cpuid; ret

    let elf = build_elf64(&code);
    let image = Image::parse(&elf).expect("parse ELF64");
    let baseline = image.explain(Some(Va(root_va))).expect("explain");
    baseline
        .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
        .expect("baseline must verify");
    let json = serde_json::to_string(&baseline).expect("serialize");

    let parse = || -> revium_analysis::semantics::Report {
        serde_json::from_str(&json).expect("deserialize")
    };

    // 1. Forge root ownership onto callee line and block.
    let mut r = parse();
    for line in r.graph.lines.values_mut() {
        if line.va == callee_va || line.va == callee_va + 5 {
            line.owners.insert(root_va);
        }
    }
    for blk in &mut r.graph.blocks {
        if blk.start == callee_va {
            blk.owners.insert(root_va);
        }
    }
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "forged root ownership on callee block must be rejected"
    );

    // 2. Strip root ownership from non-entry root line and block.
    let mut r = parse();
    r.graph.lines.get_mut(&cpuid_va).unwrap().owners.clear();
    r.graph
        .lines
        .get_mut(&cpuid_va)
        .unwrap()
        .owners
        .insert(callee_va);
    for blk in &mut r.graph.blocks {
        if blk.start <= cpuid_va && cpuid_va <= blk.last {
            blk.owners.remove(&root_va);
            blk.owners.insert(callee_va);
        }
    }
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "stripped root ownership must be rejected"
    );

    // 3. Mismatch block.owners vs line.owners.
    let mut r = parse();
    for blk in &mut r.graph.blocks {
        if blk.start == callee_va {
            blk.owners.insert(root_va);
        }
    }
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "block.owners != line.owners must be rejected"
    );

    // 4. Fake Notice row with non-empty origins.
    let mut r = parse();
    let pp = r.partial_pseudocode.as_mut().unwrap();
    pp.rows.push(revium_analysis::semantics::PartialRow {
        indent: 0,
        text: "/* notice: forged */".into(),
        origins: vec![Span {
            va: root_va,
            file: root_va - ELF_BASE,
            len: 5,
        }],
        kind: PartialRowKind::Notice,
        scope: PartialRowScope::Notice,
    });
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "notice row with non-empty origins must be rejected"
    );

    // 5. Fake Notice row with non-Notice scope.
    let mut r = parse();
    let pp = r.partial_pseudocode.as_mut().unwrap();
    pp.rows.push(revium_analysis::semantics::PartialRow {
        indent: 0,
        text: "/* notice: forged */".into(),
        origins: vec![],
        kind: PartialRowKind::Notice,
        scope: PartialRowScope::Root,
    });
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "notice row with non-Notice scope must be rejected"
    );

    // 6. Fake UnresolvedSite VA not present in graph.
    let mut r = parse();
    let pp = r.partial_pseudocode.as_mut().unwrap();
    pp.unresolved_sites
        .push(revium_analysis::semantics::UnresolvedSite {
            va: Some(0xdead_beef),
            kind: PartialBarrierKind::AnalysisStop,
            reason: "forged".into(),
        });
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "unresolved site VA outside graph must be rejected"
    );

    // 7. Forged PartialPseudocode.entry.
    let mut r = parse();
    r.partial_pseudocode.as_mut().unwrap().entry = callee_va;
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "mismatched partial_pseudocode.entry must be rejected"
    );

    // 8. Forged PartialRow.scope mismatch.
    let mut r = parse();
    let pp = r.partial_pseudocode.as_mut().unwrap();
    pp.rows[0].scope = PartialRowScope::Callee;
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "forged row.scope mismatch must be rejected"
    );
}

#[test]
fn m1_fixed_point_converges_for_3_stops_at_256_row_boundary() {
    // Construct a graph with total_body_rows == 256, 1 site-less notice, and
    // 3 distinct stops (`first`, `summary`, `abi`) sitting at body indices
    // 252, 253, 254. Previously `for _ in 0..4` stopped one iteration early and
    // evicted the `abi` stop without pinning it.
    let root = 0x40_1000u64;
    let mut lines = BTreeMap::new();
    let mut steps = Vec::new();
    // 1 block header + 255 instructions = 256 body rows total.
    for i in 0..255u64 {
        let va = root + i;
        lines.insert(va, synthetic_line(va, &[0x90], "nop", &[root]));
        steps.push(synthetic_nop_step(va));
    }
    let last_va = root + 254;
    let graph = Structure {
        root,
        functions: BTreeMap::from([(root, vec![])]),
        lines,
        blocks: vec![Block {
            start: root,
            last: last_va,
            owners: BTreeSet::from([root]),
        }],
        data: BTreeMap::new(),
        edges: synthetic_edges(vec![]),
        gaps: BTreeMap::new(),
        symbols: String::new(),
        local_only: false,
        boundaries: BTreeMap::new(),
        jump_tables: vec![],
    };
    let traces = BTreeMap::from([(root, Trace { steps, skipped: 0 })]);
    // Body index 0 = header; body index i+1 = instruction at root+i.
    let va_254 = root + 253; // body idx 254
    let va_253 = root + 252; // body idx 253
    let va_252 = root + 251; // body idx 252
    let diag = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "first stop".into(),
            site: Some(va_254),
        }),
        summary: Some(StopDiagnostic {
            reason: "summary stop".into(),
            site: Some(va_253),
        }),
        abi: Some(StopDiagnostic {
            reason: "abi stop".into(),
            site: Some(va_252),
        }),
    };
    // Top-level cancelled reason adds 1 site-less notice row, triggering the
    // exact 5-step eviction cascade across body rows 254, 253, and 252.
    let pp = PartialPseudocode::derive(
        &graph,
        &traces,
        &Flow::Partial("analysis cancelled".into()),
        &diag,
    )
    .expect("derive partial");
    assert!(pp.truncated);
    assert!(
        pp.rows.len() <= MAX_PARTIAL_ROWS,
        "rows.len() {} exceeded MAX_PARTIAL_ROWS",
        pp.rows.len()
    );
    for (label, target_va) in [("first", va_254), ("summary", va_253), ("abi", va_252)] {
        assert!(
            pp.rows
                .iter()
                .any(|r| r.kind != PartialRowKind::Notice
                    && r.origins.iter().any(|s| s.va == target_va)),
            "{label} stop at {target_va:#x} must remain cited after fixed-point convergence"
        );
    }
}

fn build_elf64_with_ro(code: &[u8], rodata: &[u8]) -> Vec<u8> {
    let ro_off = 0x2000usize;
    let ro_va = ELF_BASE + 0x2000;
    let text_sz = code.len().max(0x1000).next_multiple_of(0x1000);
    let ro_sz = rodata.len().max(0x100).next_multiple_of(0x1000);
    let shoff = ro_off + ro_sz;
    let phnum: u16 = 2;
    let shnum: u16 = 4;
    let mut b = vec![0u8; shoff + usize::from(shnum) * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, ELF_TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [
        (52, 64),
        (54, 56),
        (56, phnum),
        (58, 64),
        (60, shnum),
        (62, shnum - 1),
    ] {
        put16(&mut b, at, v);
    }
    // Segment 0: .text (R|X)
    put32(&mut b, 64, 1);
    put32(&mut b, 64 + 4, 5);
    put64(&mut b, 64 + 8, ELF_TEXT_OFF as u64);
    put64(&mut b, 64 + 16, ELF_TEXT_VA);
    put64(&mut b, 64 + 24, ELF_TEXT_VA);
    put64(&mut b, 64 + 32, text_sz as u64);
    put64(&mut b, 64 + 40, text_sz as u64);
    put64(&mut b, 64 + 48, 0x1000);
    // Segment 1: .rodata (R)
    put32(&mut b, 64 + 56, 1);
    put32(&mut b, 64 + 56 + 4, 4);
    put64(&mut b, 64 + 56 + 8, ro_off as u64);
    put64(&mut b, 64 + 56 + 16, ro_va);
    put64(&mut b, 64 + 56 + 24, ro_va);
    put64(&mut b, 64 + 56 + 32, ro_sz as u64);
    put64(&mut b, 64 + 56 + 40, ro_sz as u64);
    put64(&mut b, 64 + 56 + 48, 0x1000);

    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);
    b[ro_off..ro_off + rodata.len()].copy_from_slice(rodata);

    let sh1 = shoff + 64;
    put32(&mut b, sh1 + 4, 1);
    put64(&mut b, sh1 + 8, 6);
    put64(&mut b, sh1 + 16, ELF_TEXT_VA);
    put64(&mut b, sh1 + 24, ELF_TEXT_OFF as u64);
    put64(&mut b, sh1 + 32, text_sz as u64);
    put64(&mut b, sh1 + 48, 16);

    let sh2 = shoff + 128;
    put32(&mut b, sh2 + 4, 1);
    put64(&mut b, sh2 + 8, 2);
    put64(&mut b, sh2 + 16, ro_va);
    put64(&mut b, sh2 + 24, ro_off as u64);
    put64(&mut b, sh2 + 32, ro_sz as u64);
    put64(&mut b, sh2 + 48, 8);

    let sh3 = shoff + 192;
    put32(&mut b, sh3 + 4, 3);
    put64(&mut b, sh3 + 24, shoff as u64);
    put64(&mut b, sh3 + 32, 0);
    b
}

#[test]
fn m2_side_entry_reverted_jump_table_prunes_and_verifies() {
    let ro_va = ELF_BASE + 0x2000;
    // 0x00: cmp eax, 1 (3)
    // 0x03: ja default (2) -> 0x0d
    // 0x05: notrack jmp [rax*8 + ro_va] (8)
    // 0x0d: default -> ret (1)
    // 0x0e: case0 (unique target!) -> mov eax, 1; ret (6)
    // 0x14: case1 -> jmp 0x05 (2) (side-entry bypassing cmp/ja!)
    let mut code = Vec::new();
    code.extend_from_slice(&[0x83, 0xf8, 0x01]); // cmp eax, 1
    code.extend_from_slice(&[0x77, 0x08]); // ja +8 -> 0x0d
    code.extend_from_slice(&[0x3e, 0xff, 0x24, 0xc5]); // notrack jmp [rax*8 + disp32]
    code.extend_from_slice(&(ro_va as u32).to_le_bytes());
    let default_va = ELF_TEXT_VA + code.len() as u64;
    code.push(0xc3); // ret (default)
    let case0_va = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]); // mov eax, 1; ret
    let case1_va = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0xeb, 0xef]); // jmp -17 -> 0x05
    let _ = default_va;

    let mut ro = Vec::new();
    ro.extend_from_slice(&case0_va.to_le_bytes());
    ro.extend_from_slice(&case1_va.to_le_bytes());

    let elf = build_elf64_with_ro(&code, &ro);
    let image = Image::parse(&elf).expect("parse ELF64");
    let report = image.explain(Some(Va(ELF_TEXT_VA))).expect("explain");
    assert!(
        report.graph.jump_tables.is_empty(),
        "side-entry jump table must be reverted"
    );
    assert!(
        !report.graph.lines.contains_key(&case0_va),
        "unique case0 target from reverted jump table must be pruned"
    );
    assert!(
        !report.graph.lines.contains_key(&case1_va),
        "side-entry case1 target from reverted jump table must be pruned"
    );
    report
        .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
        .expect("report after side-entry jump table reversion must verify cleanly");
}

#[test]
fn m3_verify_sources_rejects_forged_gaps_blocks_and_functions() {
    // Simple Ready function with 2 sequential instructions (`mov eax, 1; ret`)
    // plus an alternate call target so we can also test block splitting/merging.
    let code = [0xb8, 0x01, 0x00, 0x00, 0x00, 0x90, 0xc3]; // mov eax, 1; nop; ret
    let elf = build_elf64(&code);
    let image = Image::parse(&elf).expect("parse ELF64");
    let baseline = image.explain(Some(Va(ELF_TEXT_VA))).expect("explain");
    baseline
        .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
        .expect("baseline must verify");
    let json = serde_json::to_string(&baseline).expect("serialize");
    let parse = || -> revium_analysis::semantics::Report {
        serde_json::from_str(&json).expect("deserialize")
    };

    // 1. Injected fake gap (would downgrade Ready -> Partial if unchecked).
    let mut r = parse();
    r.graph.gaps.insert(0x40_9999, "forged gap".into());
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "forged graph.gaps entry must be rejected"
    );

    // 2. Non-canonical block split (splitting one straight-line same-owner block into two).
    let mut r = parse();
    let owners = r.graph.blocks[0].owners.clone();
    r.graph.blocks = vec![
        Block {
            start: ELF_TEXT_VA,
            last: ELF_TEXT_VA,
            owners: owners.clone(),
        },
        Block {
            start: ELF_TEXT_VA + 5,
            last: ELF_TEXT_VA + 6,
            owners,
        },
    ];
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "non-canonical block split must be rejected"
    );

    // 3. Injected fake function table entry.
    let mut r = parse();
    r.graph.functions.insert(0x40_8888, vec!["fake".into()]);
    assert!(
        r.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "forged graph.functions key must be rejected"
    );
}

#[test]
fn s4_unresolved_sites_preserve_distinct_reasons_and_siteless_plus_known() {
    let root = 0x40_1000u64;
    let mid = 0x40_1001u64;
    let graph = Structure {
        root,
        functions: BTreeMap::from([(root, vec![])]),
        lines: BTreeMap::from([
            (root, synthetic_line(root, &[0x90], "nop", &[root])),
            (mid, synthetic_line(mid, &[0x90], "nop", &[root])),
        ]),
        blocks: vec![Block {
            start: root,
            last: mid,
            owners: BTreeSet::from([root]),
        }],
        data: BTreeMap::new(),
        edges: synthetic_edges(vec![Edge {
            from: root,
            to: Some(mid),
            kind: Kind::Next,
        }]),
        gaps: BTreeMap::new(),
        symbols: String::new(),
        local_only: false,
        boundaries: BTreeMap::new(),
        jump_tables: vec![],
    };
    let traces = BTreeMap::from([(
        root,
        Trace {
            steps: vec![synthetic_nop_step(root), synthetic_nop_step(mid)],
            skipped: 0,
        },
    )]);

    // (a) Distinct first/summary/abi reasons at the SAME VA must not collapse.
    let diag_same_va = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "first reason".into(),
            site: Some(root),
        }),
        summary: Some(StopDiagnostic {
            reason: "summary reason".into(),
            site: Some(root),
        }),
        abi: Some(StopDiagnostic {
            reason: "abi reason".into(),
            site: Some(root),
        }),
    };
    let pp_same = PartialPseudocode::derive(
        &graph,
        &traces,
        &Flow::Partial("first reason".into()),
        &diag_same_va,
    )
    .expect("derive");
    for expected in ["first reason", "summary reason", "abi reason"] {
        assert!(
            pp_same
                .unresolved_sites
                .iter()
                .any(|s| s.va == Some(root) && s.reason == expected),
            "expected distinct unresolved_site reason {expected:?} at {root:#x}: {:?}",
            pp_same.unresolved_sites
        );
    }

    // (b) Site-less first + known abi stop must both be retained without collapsing.
    let diag_mixed = FlowDiagnostics {
        resolved_by: None,
        first: Some(StopDiagnostic {
            reason: "region exceeds 256 blocks".into(),
            site: None,
        }),
        summary: None,
        abi: Some(StopDiagnostic {
            reason: "abi stopped at mid".into(),
            site: Some(mid),
        }),
    };
    let pp_mixed = PartialPseudocode::derive(
        &graph,
        &traces,
        &Flow::Partial("region exceeds 256 blocks".into()),
        &diag_mixed,
    )
    .expect("derive");
    assert!(
        pp_mixed
            .unresolved_sites
            .iter()
            .any(|s| s.va.is_none() && s.kind == PartialBarrierKind::RegionBudget)
    );
    assert!(
        pp_mixed
            .unresolved_sites
            .iter()
            .any(|s| s.va == Some(mid) && s.reason == "abi stopped at mid")
    );
}

#[test]
fn s5_verify_sources_rejects_invalid_local_only_flag() {
    // Leaf function with NO call edges and NO budget-fallback symbol marker.
    let code = [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
    let elf = build_elf64(&code);
    let image = Image::parse(&elf).expect("parse ELF64");
    let mut report = image.explain(Some(Va(ELF_TEXT_VA))).expect("explain");
    assert!(!report.graph.local_only);
    report.graph.local_only = true;
    assert!(
        report
            .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "local_only=true without calls or budget fallback marker must be rejected"
    );
}
