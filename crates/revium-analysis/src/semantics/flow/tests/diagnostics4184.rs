//! Unit tests for R4.18.4 independent flow diagnostics and tamper detection.
use super::*;
use crate::Image;
use crate::semantics::support::preview::arithmetic;

#[test]
fn direct_ready_reports_direct_strategy_without_stop_diagnostics() -> Result<()> {
    let bytes = arithmetic(false, &[0x89, 0xf8, 0x83, 0xc0, 0x07, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    assert!(matches!(report.flow, Flow::Ready(_)));
    let diag = report.diagnostics.as_ref().expect("diagnostics present");
    assert_eq!(diag.resolved_by, Some(FlowStrategy::Direct));
    assert!(diag.first.is_none());
    assert!(diag.summary.is_none());
    assert!(diag.abi.is_none());
    Ok(())
}

#[test]
fn summary_bridge_ready_preserves_first_stop_only() -> Result<()> {
    // Caller calls the same pure leaf twice -> `Program::build` rejects shared
    // leaf block, while `summary_bridge` succeeds with verified CallSummary.
    // +0x00: call +0x10 (e8 0b 00 00 00)
    // +0x05: mov edi, eax  (89 c7)
    // +0x07: call +0x10 (e8 04 00 00 00)
    // +0x0c: ret           (c3)
    // +0x0d..+0x0f: nop padding (90 90 90)
    // +0x10: lea eax, [rdi+1] (8d 47 01); ret (c3)
    let code = [
        0xe8, 0x0b, 0x00, 0x00, 0x00, 0x89, 0xc7, 0xe8, 0x04, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90,
        0x90, 0x8d, 0x47, 0x01, 0xc3,
    ];
    let bytes = arithmetic(false, &code);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    assert!(matches!(report.flow, Flow::Ready(_)));
    let diag = report.diagnostics.as_ref().expect("diagnostics present");
    assert_eq!(diag.resolved_by, Some(FlowStrategy::SummaryBridge));
    assert!(diag.first.is_some());
    assert!(diag.summary.is_none());
    assert!(diag.abi.is_none());
    Ok(())
}

#[test]
fn partial_retains_independent_first_summary_and_abi_sites() -> Result<()> {
    // +0x00: jmp rax (ff e0) -> direct hits opaque at root, summary has
    // no direct calls (`site == None`), ABI hits unresolved edge at root.
    let bytes = arithmetic(false, &[0xff, 0xe0]);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;
    assert!(matches!(report.flow, Flow::Partial(_)));
    let diag = report.diagnostics.as_ref().expect("diagnostics present");
    assert_eq!(diag.resolved_by, None);
    let first = diag.first.as_ref().expect("first stop");
    assert_eq!(first.site, Some(root));
    let summary = diag.summary.as_ref().expect("summary stop");
    assert_eq!(summary.reason, "no direct calls to summarize");
    assert_eq!(summary.site, None);
    let abi = diag.abi.as_ref().expect("abi stop");
    assert_eq!(abi.reason, "unresolved caller edge");
    assert_eq!(abi.site, Some(root));
    Ok(())
}

#[test]
fn abi_frame_exit_imbalance_reports_exact_exit_site() -> Result<()> {
    // +0x00: push rbx (53)
    // +0x01: mov eax, 1 (b8 01 00 00 00)
    // +0x06: ret (c3) -> unbalanced exit at root + 6
    let bytes = arithmetic(false, &[0x53, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;
    assert!(matches!(report.flow, Flow::Partial(_)));
    let diag = report.diagnostics.as_ref().expect("diagnostics present");
    let abi = diag.abi.as_ref().expect("abi stop");
    assert_eq!(abi.reason, "unbalanced caller frame at exit");
    assert_eq!(abi.site, Some(root + 6));
    Ok(())
}

#[test]
fn verify_sources_rejects_tampered_diagnostics() -> Result<()> {
    let bytes = arithmetic(false, &[0xff, 0xe0]);
    let mut report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    let root = report.graph.root;

    // Tamper 1: drop diagnostics completely.
    let saved = report.diagnostics.take();
    assert!(report.verify_sources(&bytes).is_err());

    // Tamper 2: fabricate a site where None is required.
    let mut forged = saved.clone().unwrap();
    forged.summary.as_mut().unwrap().site = Some(root);
    report.diagnostics = Some(forged);
    assert!(report.verify_sources(&bytes).is_err());

    // Tamper 3: alter ABI stop site.
    let mut wrong_site = saved.clone().unwrap();
    wrong_site.abi.as_mut().unwrap().site = Some(root + 2);
    report.diagnostics = Some(wrong_site);
    assert!(report.verify_sources(&bytes).is_err());

    // Tamper 4: forge resolved_by on Partial report.
    let mut forged_resolved = saved.clone().unwrap();
    forged_resolved.resolved_by = Some(FlowStrategy::AbiCalls);
    report.diagnostics = Some(forged_resolved);
    assert!(report.verify_sources(&bytes).is_err());

    // Tamper 5: alter stop reason text.
    let mut wrong_reason = saved.clone().unwrap();
    wrong_reason.abi.as_mut().unwrap().reason = "forged reason".into();
    report.diagnostics = Some(wrong_reason);
    assert!(report.verify_sources(&bytes).is_err());

    // Restore original -> passes again.
    report.diagnostics = saved;
    report.verify_sources(&bytes)?;
    Ok(())
}

#[test]
fn abi_calls_ready_preserves_first_and_summary_stops() -> Result<()> {
    // cmp rsi, r8; cmovle rcx, r8; js neg; jg pos; jle le_arm -> requires ABI builder
    // (derived comparison branch / inherited jcc), so first & summary fail while abi succeeds.
    let code: &[u8] = &[
        0x4c, 0x39, 0xc6, // cmp rsi, r8
        0x49, 0x0f, 0x4e, 0xc8, // cmovle rcx, r8
        0x78, 0x08, // js +8 -> neg
        0x7f, 0x0a, // jg +10 -> pos
        0x7e, 0x0c, // jle +12 -> le_arm
        0x48, 0x89, 0xf8, // mov rax, rdi
        0xc3, // ret
        0x48, 0x89, 0xc8, // mov rax, rcx
        0xc3, // ret
        0x48, 0x89, 0xf8, // mov rax, rdi
        0xc3, // ret
        0x48, 0x89, 0xf0, // mov rax, rsi
        0xc3, // ret
    ];
    let bytes = arithmetic(false, code);
    let report = Image::parse(&bytes)?.explain(None)?;
    report.verify_sources(&bytes)?;
    assert!(matches!(report.flow, Flow::Ready(_)));
    let diag = report.diagnostics.as_ref().expect("diagnostics present");
    assert_eq!(diag.resolved_by, Some(FlowStrategy::AbiCalls));
    assert!(diag.first.is_some());
    assert!(diag.summary.is_some());
    assert!(diag.abi.is_none());
    Ok(())
}
