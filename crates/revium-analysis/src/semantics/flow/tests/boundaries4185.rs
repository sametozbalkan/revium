//! Unit and tamper tests for R4.18.5 function boundaries, traps, and noreturn proofs.
use super::*;
use crate::Image;
use crate::semantics::support::preview::arithmetic;
use crate::structure::{BoundaryKind, BoundaryNote, Kind};

/// ELF64:
/// +0x00: push rbx             (53)
/// +0x01: test edi, edi        (85 ff)
/// +0x03: jne .ok              (75 02 -> +0x07)
/// +0x05: ud2                  (0f 0b)
/// +0x07: mov eax, edi         (89 f8)
/// +0x09: pop rbx              (5b)
/// +0x0a: ret                  (c3)
/// +0x0b: dead beef            (trailing bytes that must never be walked)
const UD2_WITH_TRAILING: &[u8] = &[
    0x53, 0x85, 0xff, 0x75, 0x02, 0x0f, 0x0b, 0x89, 0xf8, 0x5b, 0xc3, 0xde, 0xad, 0xbe, 0xef,
];

/// ELF64 caller -> `sub_die` (`ud2`):
/// +0x00: push rbx             (53)
/// +0x01: test edi, edi        (85 ff)
/// +0x03: je .die              (74 05 -> +0x0a)
/// +0x05: mov eax, edi         (89 f8)
/// +0x07: pop rbx              (5b)
/// +0x08: ret                  (c3)
/// +0x09: nop                  (90)
/// +0x0a: call sub_die         (e8 05 00 00 00 -> +0x14)
/// +0x0f: dead beef 90         (garbage bytes immediately after noreturn call)
/// +0x14: ud2                  (0f 0b)
const CALL_PROVEN_NORETURN: &[u8] = &[
    0x53, 0x85, 0xff, 0x74, 0x05, 0x89, 0xf8, 0x5b, 0xc3, 0x90, 0xe8, 0x05, 0x00, 0x00, 0x00, 0xde,
    0xad, 0xbe, 0xef, 0x90, 0x0f, 0x0b,
];

#[test]
fn ud2_trap_resolves_ready_with_trap_exit_and_no_fallthrough() -> Result<()> {
    let bytes = arithmetic(false, UD2_WITH_TRAILING);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;
    let ud2_va = root + 0x05;

    let Flow::Ready(program) = &report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let trap_node = program
        .nodes
        .iter()
        .find(|n| n.exit == Exit::Trap)
        .expect("expected Exit::Trap node");
    assert_eq!(trap_node.end.va, ud2_va);
    assert_eq!(trap_node.end.len, 2);

    let note = report
        .graph
        .boundaries
        .get(&ud2_va)
        .expect("expected boundary note at ud2");
    assert_eq!(note.kind, BoundaryKind::Trap);
    assert_eq!(note.target, None);
    assert_eq!(note.provenance, "hardware_trap:ud2");

    let outgoing: Vec<_> = report.graph.outgoing(ud2_va).collect();
    assert!(
        outgoing
            .iter()
            .any(|e| e.kind == Kind::Trap && e.to.is_none())
    );
    assert!(!outgoing.iter().any(|e| e.kind == Kind::Next));
    assert!(
        !report.graph.lines.contains_key(&(root + 0x0b)),
        "trailing bytes after ret must not be walked"
    );

    let c_rows = program.c_like(false)?;
    assert!(
        c_rows.iter().any(|r| r.text.contains("trap();")),
        "expected trap(); in C-like output: {c_rows:?}"
    );
    Ok(())
}

#[test]
fn win64_int29_fastfail_trap_on_pe_only() -> Result<()> {
    let code = [0xcd, 0x29]; // int 0x29 (__fastfail on Win64)

    // PE32+: resolves Ready with Exit::Trap and BoundaryKind::Trap.
    let pe_bytes = arithmetic(true, &code);
    let pe_report = Image::parse(&pe_bytes)?.explain(None)?;
    pe_report.verify_sources(&pe_bytes)?;
    let pe_root = pe_report.graph.root;
    let Flow::Ready(pe_program) = &pe_report.flow else {
        panic!("expected Ready on PE32+ int 0x29, got {:?}", pe_report.flow);
    };
    assert!(
        pe_program
            .nodes
            .iter()
            .any(|n| n.exit == Exit::Trap && n.end.va == pe_root)
    );
    let pe_note = pe_report
        .graph
        .boundaries
        .get(&pe_root)
        .expect("expected BoundaryKind::Trap on PE32+ int 0x29");
    assert_eq!(pe_note.kind, BoundaryKind::Trap);
    assert_eq!(pe_note.target, None);
    assert_eq!(pe_note.provenance, "win64_fastfail:int29");
    let pe_out: Vec<_> = pe_report.graph.outgoing(pe_root).collect();
    assert!(
        pe_out
            .iter()
            .any(|e| e.kind == Kind::Trap && e.to.is_none())
    );
    assert!(!pe_out.iter().any(|e| e.kind == Kind::Next));

    // ELF64: exact same bytes must NOT be classified as a trap.
    let elf_bytes = arithmetic(false, &code);
    let elf_report = Image::parse(&elf_bytes)?.explain(None)?;
    elf_report.verify_sources(&elf_bytes)?;
    let elf_root = elf_report.graph.root;
    assert!(
        matches!(elf_report.flow, Flow::Partial(_)),
        "expected Partial on ELF64 int 0x29, got {:?}",
        elf_report.flow
    );
    assert_ne!(
        elf_report.graph.boundaries.get(&elf_root).map(|n| n.kind),
        Some(BoundaryKind::Trap),
        "ELF64 int 0x29 must not be tagged as Trap"
    );
    let elf_out: Vec<_> = elf_report.graph.outgoing(elf_root).collect();
    assert!(elf_out.iter().any(|e| e.kind == Kind::Unknown));
    assert!(!elf_out.iter().any(|e| e.kind == Kind::Trap));
    Ok(())
}

#[test]
fn ambiguous_int3_and_hlt_stay_partial_with_ambiguous_exit_boundary() -> Result<()> {
    for (opcode, expected_prov) in [
        (0xcc_u8, "ambiguous_instruction:int3"),
        (0xf4_u8, "ambiguous_instruction:hlt"),
    ] {
        let bytes = arithmetic(false, &[0x53, opcode]); // push rbx; int3 / hlt
        let report = Image::parse(&bytes)?.explain(None)?;
        report.verify_sources(&bytes)?;
        let stop_va = report.graph.root + 1;

        assert!(
            matches!(report.flow, Flow::Partial(_)),
            "expected Partial for {expected_prov}, got {:?}",
            report.flow
        );
        let outgoing: Vec<_> = report.graph.outgoing(stop_va).collect();
        assert!(
            outgoing
                .iter()
                .any(|e| e.kind == Kind::Unknown && e.to.is_none()),
            "expected Unknown(None) edge for {expected_prov}, got {outgoing:?}"
        );
        assert!(
            !outgoing.iter().any(|e| e.kind == Kind::Next),
            "ambiguous stop {expected_prov} must never emit Kind::Next"
        );
        let note = report
            .graph
            .boundaries
            .get(&stop_va)
            .expect("expected AmbiguousExit boundary note");
        assert_eq!(note.kind, BoundaryKind::AmbiguousExit);
        assert_eq!(note.target, None);
        assert_eq!(note.provenance, expected_prov);
    }
    Ok(())
}

#[test]
fn local_proven_noreturn_via_ud2_and_cycle_rejection() -> Result<()> {
    // 1. Callee unconditionally hits ud2 -> caller marks call as NoReturnProvenBody.
    let bytes = arithmetic(false, CALL_PROVEN_NORETURN);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;
    let call_va = root + 0x0a;
    let die_va = root + 0x14;

    let Flow::Ready(program) = &report.flow else {
        panic!(
            "expected Ready for proven noreturn caller, got {:?}",
            report.flow
        );
    };
    let nr_node = program
        .nodes
        .iter()
        .find(|n| n.exit == Exit::NoReturn)
        .expect("expected Exit::NoReturn node");
    assert_eq!(nr_node.end.va, call_va);
    assert_eq!(nr_node.end.len, 5);

    let note = report
        .graph
        .boundaries
        .get(&call_va)
        .expect("expected NoReturnProvenBody boundary at call site");
    assert_eq!(note.kind, BoundaryKind::NoReturnProvenBody);
    assert_eq!(note.target, Some(die_va));

    let call_out: Vec<_> = report.graph.outgoing(call_va).collect();
    assert!(
        !call_out.iter().any(|e| e.kind == Kind::Next),
        "proven noreturn call must not have a Kind::Next edge"
    );
    assert!(
        !report.graph.lines.contains_key(&(root + 0x0f)),
        "garbage bytes after proven noreturn call must not be decoded"
    );

    // 2. Pure self-loop callee (`jmp self`) must NOT be proven noreturn.
    let self_loop: &[u8] = &[
        0xe8, 0x0b, 0x00, 0x00, 0x00, // +0x00: call +0x10
        0xb8, 0x01, 0x00, 0x00, 0x00, // +0x05: mov eax, 1
        0xc3, // +0x0a: ret
        0x90, 0x90, 0x90, 0x90, 0x90, // +0x0b..+0x0f: pad
        0xeb, 0xfe, // +0x10: jmp +0x10 (self loop)
    ];
    let self_bytes = arithmetic(false, self_loop);
    let self_report = Image::parse(&self_bytes)?.explain(None)?;
    self_report.verify_sources(&self_bytes)?;
    let self_root = self_report.graph.root;
    assert_ne!(
        self_report.graph.boundaries.get(&self_root).map(|n| n.kind),
        Some(BoundaryKind::NoReturnProvenBody),
        "self-loop callee must never be marked NoReturnProvenBody"
    );
    assert!(
        self_report
            .graph
            .outgoing(self_root)
            .any(|e| e.kind == Kind::Next && e.to == Some(self_root + 5)),
        "self-loop call must preserve Kind::Next"
    );

    // 3. Two-node mutual cycle callee (`jmp b` / `jmp a`) must NOT be proven noreturn.
    let mutual_cycle: &[u8] = &[
        0xe8, 0x0b, 0x00, 0x00, 0x00, // +0x00: call +0x10
        0xb8, 0x01, 0x00, 0x00, 0x00, // +0x05: mov eax, 1
        0xc3, // +0x0a: ret
        0x90, 0x90, 0x90, 0x90, 0x90, // +0x0b..+0x0f: pad
        0xeb, 0x02, // +0x10: jmp +0x14
        0x90, 0x90, // +0x12..+0x13: pad
        0xeb, 0xfa, // +0x14: jmp +0x10
    ];
    let cycle_bytes = arithmetic(false, mutual_cycle);
    let cycle_report = Image::parse(&cycle_bytes)?.explain(None)?;
    cycle_report.verify_sources(&cycle_bytes)?;
    let cycle_root = cycle_report.graph.root;
    assert_ne!(
        cycle_report
            .graph
            .boundaries
            .get(&cycle_root)
            .map(|n| n.kind),
        Some(BoundaryKind::NoReturnProvenBody),
        "mutual-cycle callee must never be marked NoReturnProvenBody"
    );
    assert!(
        cycle_report
            .graph
            .outgoing(cycle_root)
            .any(|e| e.kind == Kind::Next && e.to == Some(cycle_root + 5)),
        "mutual-cycle call must preserve Kind::Next"
    );
    Ok(())
}

#[test]
fn returning_mixed_callee_never_marked_noreturn() -> Result<()> {
    // Caller:
    // +0x00: call +0x10            (e8 0b 00 00 00)
    // +0x05: add eax, 5            (83 c0 05)
    // +0x08: ret                   (c3)
    // +0x09..+0x0f: nop pad
    // Callee (returns on one path, traps on the other):
    // +0x10: test edi, edi         (85 ff)
    // +0x12: je +0x1a              (74 06)
    // +0x14: mov eax, 1            (b8 01 00 00 00)
    // +0x19: ret                   (c3)
    // +0x1a: ud2                   (0f 0b)
    let code: &[u8] = &[
        0xe8, 0x0b, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x05, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x85, 0xff, 0x74, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x0f, 0x0b,
    ];
    let bytes = arithmetic(false, code);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;

    assert_ne!(
        report.graph.boundaries.get(&root).map(|n| n.kind),
        Some(BoundaryKind::NoReturnProvenBody),
        "mixed returning/trapping callee must not be marked NoReturnProvenBody"
    );
    assert!(
        report
            .graph
            .outgoing(root)
            .any(|e| e.kind == Kind::Next && e.to == Some(root + 5)),
        "call to mixed returning callee must preserve Kind::Next"
    );
    assert!(
        matches!(report.flow, Flow::Ready(_)),
        "expected Ready for caller of mixed returning callee, got {:?}",
        report.flow
    );
    Ok(())
}

#[test]
fn verify_sources_rejects_tampered_boundaries() -> Result<()> {
    let bytes = arithmetic(false, UD2_WITH_TRAILING);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;
    let ud2_va = root + 0x05;
    let ret_va = root + 0x0a;
    let saved = report.graph.boundaries.clone();

    // Tamper 1: drop all boundary notes.
    report.graph.boundaries.clear();
    assert!(report.verify_sources(&bytes).is_err());

    // Tamper 2: change BoundaryKind::Trap to BoundaryKind::AmbiguousExit.
    report.graph.boundaries = saved.clone();
    report.graph.boundaries.get_mut(&ud2_va).unwrap().kind = BoundaryKind::AmbiguousExit;
    assert!(report.verify_sources(&bytes).is_err());

    // Tamper 3: forge a boundary note at a VA not present in graph.lines.
    report.graph.boundaries = saved.clone();
    let phantom_va = root + 0x0b;
    assert!(!report.graph.lines.contains_key(&phantom_va));
    report.graph.boundaries.insert(
        phantom_va,
        BoundaryNote {
            kind: BoundaryKind::Trap,
            target: None,
            provenance: "forged".into(),
        },
    );
    assert!(report.verify_sources(&bytes).is_err());

    // Tamper 4: forge a NoReturnImport boundary on a normal ret VA.
    report.graph.boundaries = saved.clone();
    assert!(report.graph.lines.contains_key(&ret_va));
    report.graph.boundaries.insert(
        ret_va,
        BoundaryNote {
            kind: BoundaryKind::NoReturnImport,
            target: Some(root + 0x100),
            provenance: "forged_import".into(),
        },
    );
    assert!(report.verify_sources(&bytes).is_err());

    // Restore original -> verification succeeds again.
    report.graph.boundaries = saved;
    report.verify_sources(&bytes)?;
    Ok(())
}

#[test]
fn program_validate_rejects_forged_noreturn_exit() -> Result<()> {
    // Case 1: valid Ready program whose last instruction is NOT an AbiCall.
    let bytes = arithmetic(false, &[0x89, 0xf8, 0xc3]); // mov eax, edi; ret
    let report = Image::parse(&bytes)?.explain(None)?;
    let Flow::Ready(mut program) = report.flow else {
        panic!("expected Ready program");
    };
    program.validate()?;
    program.nodes[0].exit = Exit::NoReturn;
    assert!(
        program.validate().is_err(),
        "validate must reject Exit::NoReturn without noreturn AbiCall"
    );

    // Case 2: real AbiCall with noreturn flipped to false must fail validate.
    let nr_bytes = arithmetic(false, CALL_PROVEN_NORETURN);
    let nr_report = Image::parse(&nr_bytes)?.explain(None)?;
    let Flow::Ready(mut nr_program) = nr_report.flow else {
        panic!("expected Ready noreturn program");
    };
    nr_program.validate()?;
    let nr_node = nr_program
        .nodes
        .iter_mut()
        .find(|n| n.exit == Exit::NoReturn)
        .expect("expected Exit::NoReturn node");
    let last = nr_node
        .body
        .last_mut()
        .expect("expected AbiCall assignment");
    match &mut last.expr {
        Op::AbiCall { noreturn, .. } => {
            assert!(*noreturn);
            *noreturn = false;
        }
        other => panic!("expected Op::AbiCall, got {other:?}"),
    }
    assert!(
        nr_program.validate().is_err(),
        "validate must reject Exit::NoReturn with Op::AbiCall {{ noreturn: false }}"
    );
    Ok(())
}

#[test]
fn c_like_and_ssa_render_noreturn_and_trap_with_source_links() -> Result<()> {
    // Trap rendering and origin spans.
    let trap_bytes = arithmetic(false, UD2_WITH_TRAILING);
    let trap_report = Image::parse(&trap_bytes)?.explain(None)?;
    trap_report.verify_sources(&trap_bytes)?;
    let trap_va = trap_report.graph.root + 0x05;
    let trap_line = &trap_report.graph.lines[&trap_va];
    let trap_span = Span {
        va: trap_va,
        file: trap_line.file,
        len: trap_line.bytes.len() as u8,
    };
    assert_eq!(trap_span.len, 2);
    let Flow::Ready(trap_prog) = &trap_report.flow else {
        panic!("expected Ready trap program");
    };
    let trap_c = trap_prog.c_like(false)?;
    let trap_c_row = trap_c
        .iter()
        .find(|r| r.text.contains("trap();"))
        .expect("expected trap(); in c_like");
    assert_eq!(trap_c_row.origins, vec![trap_span]);

    for (label, rows) in [
        ("explicit", trap_prog.rows(false)),
        ("structured", trap_prog.rows(true)),
    ] {
        let row = rows
            .iter()
            .find(|r| r.text.contains("trap()"))
            .unwrap_or_else(|| panic!("expected trap() in {label} SSA: {rows:?}"));
        assert_eq!(row.origins, vec![trap_span], "{label} trap origin mismatch");
    }

    // NoReturn rendering and origin spans.
    let nr_bytes = arithmetic(false, CALL_PROVEN_NORETURN);
    let nr_report = Image::parse(&nr_bytes)?.explain(None)?;
    nr_report.verify_sources(&nr_bytes)?;
    let call_va = nr_report.graph.root + 0x0a;
    let call_line = &nr_report.graph.lines[&call_va];
    let call_span = Span {
        va: call_va,
        file: call_line.file,
        len: call_line.bytes.len() as u8,
    };
    assert_eq!(call_span.len, 5);
    let Flow::Ready(nr_prog) = &nr_report.flow else {
        panic!("expected Ready noreturn program");
    };
    let nr_c = nr_prog.c_like(false)?;
    let nr_c_row = nr_c
        .iter()
        .find(|r| r.text.contains("/* noreturn */"))
        .expect("expected /* noreturn */ in c_like");
    assert_eq!(nr_c_row.origins, vec![call_span]);

    for (label, rows) in [
        ("explicit", nr_prog.rows(false)),
        ("structured", nr_prog.rows(true)),
    ] {
        let row = rows
            .iter()
            .find(|r| r.text.contains("noreturn"))
            .unwrap_or_else(|| panic!("expected noreturn in {label} SSA: {rows:?}"));
        assert_eq!(
            row.origins,
            vec![call_span],
            "{label} noreturn origin mismatch"
        );
    }
    Ok(())
}

#[test]
fn program_validate_rejects_forged_trap_exit() -> Result<()> {
    // S4: standalone Program::validate() rejects forged Exit::Trap on a normal
    // instruction block where `n.end.va` coincides with an arithmetic assignment.
    let bytes = arithmetic(false, &[0x89, 0xf8, 0xc3]); // mov eax, edi; ret
    let report = Image::parse(&bytes)?.explain(None)?;
    let Flow::Ready(mut program) = report.flow else {
        panic!("expected Ready program");
    };
    program.validate()?;
    program.nodes[0].exit = Exit::Trap;
    assert!(
        program.validate().is_err(),
        "validate must reject Exit::Trap with 1-byte end span"
    );
    program.nodes[0].end = program.nodes[0].body.last().unwrap().source;
    assert!(
        program.validate().is_err(),
        "validate must reject Exit::Trap coinciding with an arithmetic assignment"
    );
    Ok(())
}

#[test]
fn pe_noreturn_allowlist_rejects_custom_dll() {
    // S1: Standard OS/CRT DLLs allow Win32 noreturn imports; custom/third-party DLLs do not.
    assert!(
        crate::functions::BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
            "ExitProcess",
            Some("KERNEL32.dll"),
            true
        )
    );
    assert!(
        crate::functions::BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
            "abort",
            Some("ucrtbase.dll"),
            true
        )
    );
    assert!(
        !crate::functions::BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
            "ExitProcess",
            Some("custom_plugin.dll"),
            true
        )
    );
    assert!(
        !crate::functions::BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
            "ExitProcess",
            None,
            true
        )
    );
    assert!(
        !crate::functions::BoundaryIndex::is_standard_abi_noreturn_import_with_lib(
            "TerminateProcess",
            Some("KERNEL32.dll"),
            true
        )
    );
}

#[test]
fn verify_sources_rejects_forged_owner_not_in_functions() -> Result<()> {
    // M1: verify_call_listing rejects a forged owner VA not present in graph.functions.
    let bytes = arithmetic(false, UD2_WITH_TRAILING);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;
    report
        .graph
        .lines
        .get_mut(&root)
        .unwrap()
        .owners
        .insert(root + 0x9999);
    assert!(
        report.verify_sources(&bytes).is_err(),
        "verify_sources must reject line owner absent from graph.functions"
    );
    Ok(())
}

#[test]
fn mutual_cycle_with_no_exit_stays_unknown_and_preserves_continuation() -> Result<()> {
    // Pure mutual cycle A <-> B with no exit must stay Unknown.
    let code: &[u8] = &[
        // +0x00 caller:
        0x53, // push rbx
        0xe8, 0x07, 0x00, 0x00, 0x00, // call +0x0d (B)
        0x5b, // pop rbx
        0xc3, // ret
        // +0x08 A:
        0xe8, 0x00, 0x00, 0x00, 0x00, // call +0x0d (B)
        // +0x0d B:
        0xe8, 0xf6, 0xff, 0xff, 0xff, // call +0x08 (A)
        0xeb, 0xf9, // jmp +0x0d (B)
    ];
    let bytes = arithmetic(false, code);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let call_va = report.graph.root + 1;
    let resume_va = report.graph.root + 6;
    assert!(
        !matches!(
            report.graph.boundaries.get(&call_va).map(|b| b.kind),
            Some(BoundaryKind::NoReturnProvenBody | BoundaryKind::NoReturnImport)
        ),
        "mutual cycle must never be proven noreturn"
    );
    assert!(
        report
            .graph
            .outgoing(call_va)
            .any(|e| e.kind == Kind::Next && e.to == Some(resume_va)),
        "caller of cyclic callee must preserve Kind::Next continuation"
    );
    Ok(())
}
