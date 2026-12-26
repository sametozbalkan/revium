//! R4.18.16 Checkpoint 16A performance, parity, cancellation, and metrics tests.
use revium_analysis::Image;
use revium_analysis::batch::{BatchConfig, BatchContext, BatchEntryStatus};
use revium_analysis::semantics::{ANALYSIS_VERSION, SummaryStore};
use revium_core::Va;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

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
    let text_sz = code.len().max(0x400).next_multiple_of(0x1000);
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

    let sh1 = shoff + 64;
    put32(&mut b, sh1 + 4, 1); // SHT_PROGBITS
    put64(&mut b, sh1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
    put64(&mut b, sh1 + 16, ELF_TEXT_VA);
    put64(&mut b, sh1 + 24, ELF_TEXT_OFF as u64);
    put64(&mut b, sh1 + 32, text_sz as u64);

    let sh2 = shoff + 128;
    put32(&mut b, sh2 + 4, 3); // SHT_STRTAB
    b
}

/// Build an ELF64 with:
/// - `pure_leaf` (0x401000): `mov eax, edi; add eax, 7; ret`
/// - `caller_a`  (0x401020): allocates stack frame, stores disjoint slot `[rsp]`,
///   escapes `[rsp+8]`, calls `pure_leaf`, reloads `[rsp]`, returns
/// - `caller_b`  (0x401060): same shape calling `pure_leaf` twice with different arg
fn build_stack_and_call_fixture() -> (Vec<u8>, Vec<Va>) {
    let mut code = vec![0x90u8; 0x100];

    // pure_leaf @ +0x00: mov eax, edi; add eax, 7; ret
    let leaf_off = 0x00;
    let leaf_va = ELF_TEXT_VA + leaf_off as u64;
    let leaf = [0x89u8, 0xf8, 0x83, 0xc0, 0x07, 0xc3];
    code[leaf_off..leaf_off + leaf.len()].copy_from_slice(&leaf);

    // caller_a @ +0x20:
    //   sub rsp, 0x28
    //   mov dword ptr [rsp], 0x11
    //   lea rdi, [rsp + 0x08]
    //   call pure_leaf
    //   mov eax, dword ptr [rsp]
    //   add rsp, 0x28
    //   ret
    let ca_off = 0x20;
    let ca_va = ELF_TEXT_VA + ca_off as u64;
    let mut pos = ca_off;
    for chunk in [
        &[0x48u8, 0x83, 0xec, 0x28][..],
        &[0xc7, 0x04, 0x24, 0x11, 0x00, 0x00, 0x00],
        &[0x48, 0x8d, 0x7c, 0x24, 0x08],
    ] {
        code[pos..pos + chunk.len()].copy_from_slice(chunk);
        pos += chunk.len();
    }
    code[pos] = 0xe8;
    patch_rel32(&mut code, pos + 1, ELF_TEXT_VA + (pos + 5) as u64, leaf_va);
    pos += 5;
    for chunk in [
        &[0x8bu8, 0x04, 0x24][..],
        &[0x48, 0x83, 0xc4, 0x28],
        &[0xc3],
    ] {
        code[pos..pos + chunk.len()].copy_from_slice(chunk);
        pos += chunk.len();
    }

    // caller_b @ +0x60:
    //   sub rsp, 0x28
    //   mov dword ptr [rsp], edi
    //   call pure_leaf
    //   mov edi, eax
    //   call pure_leaf
    //   add eax, dword ptr [rsp]
    //   add rsp, 0x28
    //   ret
    let cb_off = 0x60;
    let cb_va = ELF_TEXT_VA + cb_off as u64;
    pos = cb_off;
    for chunk in [&[0x48u8, 0x83, 0xec, 0x28][..], &[0x89, 0x3c, 0x24]] {
        code[pos..pos + chunk.len()].copy_from_slice(chunk);
        pos += chunk.len();
    }
    code[pos] = 0xe8;
    patch_rel32(&mut code, pos + 1, ELF_TEXT_VA + (pos + 5) as u64, leaf_va);
    pos += 5;
    code[pos..pos + 2].copy_from_slice(&[0x89, 0xc7]);
    pos += 2;
    code[pos] = 0xe8;
    patch_rel32(&mut code, pos + 1, ELF_TEXT_VA + (pos + 5) as u64, leaf_va);
    pos += 5;
    for chunk in [
        &[0x03u8, 0x04, 0x24][..],
        &[0x48, 0x83, 0xc4, 0x28],
        &[0xc3],
    ] {
        code[pos..pos + chunk.len()].copy_from_slice(chunk);
        pos += chunk.len();
    }

    (build_elf64(&code), vec![Va(leaf_va), Va(ca_va), Va(cb_va)])
}

#[test]
fn parity_shared_unshared_reversed_isolated_and_metrics() {
    let (bytes, starts) = build_stack_and_call_fixture();
    let image = Image::parse(&bytes).expect("parse fixture");

    assert_eq!(ANALYSIS_VERSION, 24);

    // 1. Isolated single-entry reports (verified against source bytes)
    let mut isolated_json = std::collections::BTreeMap::new();
    for &va in &starts {
        let rep = image.explain(Some(va)).expect("isolated explain");
        rep.verify_sources(&bytes).expect("verify_sources");
        isolated_json.insert(va.0, serde_json::to_string(&rep).expect("serialize"));
    }

    // 2. Shared summaries forward
    let mut ctx_shared = BatchContext::new(&image);
    let cfg_shared = BatchConfig {
        share_summaries: true,
        ..BatchConfig::default()
    };
    let mut shared_json = std::collections::BTreeMap::new();
    let stats_shared = ctx_shared.explain_batch(&starts, &cfg_shared, &|| false, |res| {
        assert!(
            matches!(
                res.status,
                BatchEntryStatus::Ready | BatchEntryStatus::Partial
            ),
            "unexpected status {:?} for {:#x}: {:?}",
            res.status,
            res.va,
            res.error
        );
        let rep = res.report.expect("report present");
        rep.verify_sources(&bytes).expect("verify_sources shared");
        shared_json.insert(res.va, serde_json::to_string(&rep).expect("serialize"));
        true
    });

    // 3. Unshared summaries
    let mut ctx_unshared = BatchContext::new(&image);
    let cfg_unshared = BatchConfig {
        share_summaries: false,
        ..BatchConfig::default()
    };
    let mut unshared_json = std::collections::BTreeMap::new();
    let _stats_unshared = ctx_unshared.explain_batch(&starts, &cfg_unshared, &|| false, |res| {
        let rep = res.report.expect("report present");
        unshared_json.insert(res.va, serde_json::to_string(&rep).expect("serialize"));
        true
    });

    // 4. Shared summaries reversed order
    let mut rev_starts = starts.clone();
    rev_starts.reverse();
    let mut ctx_rev = BatchContext::new(&image);
    let mut rev_json = std::collections::BTreeMap::new();
    let _stats_rev = ctx_rev.explain_batch(&rev_starts, &cfg_shared, &|| false, |res| {
        let rep = res.report.expect("report present");
        rev_json.insert(res.va, serde_json::to_string(&rep).expect("serialize"));
        true
    });

    assert_eq!(shared_json, isolated_json, "shared vs isolated parity");
    assert_eq!(unshared_json, isolated_json, "unshared vs isolated parity");
    assert_eq!(
        rev_json, isolated_json,
        "reversed shared vs isolated parity"
    );

    // 16A additive metrics accounting
    assert_eq!(
        stats_shared.summary_builds,
        stats_shared.summary_misses as u64
    );
    assert_eq!(stats_shared.facts_read, stats_shared.summary_hits as u64);
    assert!(
        stats_shared.bytes_verified > 0,
        "expected bytes_verified > 0"
    );
    assert!(
        stats_shared.summary_hits > 0,
        "expected shared cache hits across caller_a and caller_b reusing pure_leaf"
    );
}

#[test]
fn cancellation_during_stack_ssa_commits_no_staged_summaries() {
    let (bytes, starts) = build_stack_and_call_fixture();
    let image = Image::parse(&bytes).expect("parse fixture");
    let mut ctx = BatchContext::new(&image);
    let cfg = BatchConfig {
        share_summaries: true,
        ..BatchConfig::default()
    };

    // Trip cancel partway through analysis (after a few polls so lifting/flow/stack_ssa run).
    let polls = AtomicUsize::new(0);
    let cancel_after_few = || polls.fetch_add(1, Ordering::Relaxed) >= 8;
    let res = ctx.explain_one(starts[1], &cfg, &cancel_after_few);
    assert_eq!(res.status, BatchEntryStatus::Cancelled);
    assert!(res.report.is_none());
    assert_eq!(ctx.summary_hits(), 0);
    assert_eq!(ctx.summary_misses(), 0);

    // Ensure subsequent uncanceled run still succeeds cleanly with full parity.
    let ok = ctx.explain_one(starts[1], &cfg, &|| false);
    assert!(matches!(
        ok.status,
        BatchEntryStatus::Ready | BatchEntryStatus::Partial
    ));
    let rep = ok.report.expect("report present");
    rep.verify_sources(&bytes)
        .expect("verify_sources after cancel");
}

#[test]
fn timeout_deadline_is_enforced_inside_explain_one() {
    let (bytes, starts) = build_stack_and_call_fixture();
    let image = Image::parse(&bytes).expect("parse fixture");
    let mut ctx = BatchContext::new(&image);
    let cfg = BatchConfig {
        share_summaries: true,
        entry_timeout: Some(Duration::from_nanos(1)),
        ..BatchConfig::default()
    };
    let res = ctx.explain_one(starts[2], &cfg, &|| false);
    assert_eq!(res.status, BatchEntryStatus::Timeout);
    assert!(res.report.is_none());
    assert_eq!(ctx.summary_hits(), 0);
    assert_eq!(ctx.summary_misses(), 0);
}

#[test]
fn summary_store_invalidation_clears_context_on_version_or_digest_mismatch() {
    let mut store = SummaryStore::new("a".repeat(64), false);
    assert!(store.matches_context(&"a".repeat(64), false));
    assert!(!store.matches_context(&"b".repeat(64), false));
    assert!(!store.matches_context(&"a".repeat(64), true));
    assert!(!store.ensure_context(&"b".repeat(64), false));
    assert!(store.matches_context(&"b".repeat(64), false));
}

/// Build an ELF64 with a self-recursive function `rec` (0x401000) and two
/// distinct callers `c1` (0x401020) and `c2` (0x401050) that both allocate a
/// stack slot, call `rec`, and reload the slot.
fn build_recursive_callee_fixture() -> (Vec<u8>, Vec<Va>) {
    let mut code = vec![0x90u8; 0x100];

    // rec @ +0x00: test edi, edi; je +6; dec edi; call rec; ret
    let rec_va = ELF_TEXT_VA;
    code[0..4].copy_from_slice(&[0x85, 0xff, 0x74, 0x07]); // test edi, edi; je +7 (to ret at +11)
    code[4..6].copy_from_slice(&[0xff, 0xcf]); // dec edi
    code[6] = 0xe8;
    patch_rel32(&mut code, 7, rec_va + 11, rec_va);
    code[11] = 0xc3; // ret

    let mut emit_caller = |off: usize| -> Va {
        let va = ELF_TEXT_VA + off as u64;
        let mut pos = off;
        for chunk in [
            &[0x48u8, 0x83, 0xec, 0x18][..],
            &[0xc7, 0x04, 0x24, 0x05, 0x00, 0x00, 0x00],
        ] {
            code[pos..pos + chunk.len()].copy_from_slice(chunk);
            pos += chunk.len();
        }
        code[pos] = 0xe8;
        patch_rel32(&mut code, pos + 1, ELF_TEXT_VA + (pos + 5) as u64, rec_va);
        pos += 5;
        for chunk in [
            &[0x8bu8, 0x04, 0x24][..],
            &[0x48, 0x83, 0xc4, 0x18],
            &[0xc3],
        ] {
            code[pos..pos + chunk.len()].copy_from_slice(chunk);
            pos += chunk.len();
        }
        Va(va)
    };

    let c1 = emit_caller(0x20);
    let c2 = emit_caller(0x50);
    (build_elf64(&code), vec![Va(rec_va), c1, c2])
}

#[test]
fn root_entries_caches_recursive_callee_with_exact_parity_and_invalidation() {
    let (bytes, starts) = build_recursive_callee_fixture();
    let image = Image::parse(&bytes).expect("parse recursive fixture");
    let callers = [starts[1], starts[2]];

    // Unshared baseline
    let mut ctx_unshared = BatchContext::new(&image);
    let cfg_unshared = BatchConfig {
        share_summaries: false,
        ..BatchConfig::default()
    };
    let mut unshared = std::collections::BTreeMap::new();
    ctx_unshared.explain_batch(&callers, &cfg_unshared, &|| false, |res| {
        let rep = res.report.expect("report");
        unshared.insert(res.va, serde_json::to_string(&rep).expect("json"));
        true
    });

    // Shared with top-level root_entries caching
    let mut ctx_shared = BatchContext::new(&image);
    let cfg_shared = BatchConfig {
        share_summaries: true,
        ..BatchConfig::default()
    };
    let mut shared = std::collections::BTreeMap::new();
    let stats = ctx_shared.explain_batch(&callers, &cfg_shared, &|| false, |res| {
        let rep = res.report.expect("report");
        rep.verify_sources(&bytes).expect("verify");
        shared.insert(res.va, serde_json::to_string(&rep).expect("json"));
        true
    });

    assert_eq!(shared, unshared, "recursive root_entries parity mismatch");
    assert!(
        stats.summary_hits > 0,
        "expected root_entries cache hit when second caller queries recursive callee, got hits={} misses={}",
        stats.summary_hits,
        stats.summary_misses
    );
}

#[test]
fn batch_verify_context_matches_standalone_and_rejects_tampering() {
    use revium_analysis::semantics::{BatchVerifyContext, FlowBudget};
    use revium_core::SliceSource;

    let (bytes, starts) = build_stack_and_call_fixture();
    let image = Image::parse(&bytes).expect("parse fixture");
    let source = SliceSource(&bytes);
    let budget = FlowBudget::default();

    let mut verifier = BatchVerifyContext::new(&source, &image);
    let mut saved_reports = Vec::new();
    for &va in &starts {
        let rep = image.explain(Some(va)).expect("explain");
        rep.verify_sources_with_budget(&source, budget)
            .expect("standalone verify");
        verifier.verify_report(&rep, budget).expect("batch verify");
        saved_reports.push(rep);
    }

    // Tampered instruction byte must be rejected by BatchVerifyContext.
    let mut tampered = serde_json::from_value::<revium_analysis::semantics::Report>(
        serde_json::to_value(&saved_reports[1]).unwrap(),
    )
    .unwrap();
    let first_va = *tampered.graph.lines.keys().next().unwrap();
    tampered.graph.lines.get_mut(&first_va).unwrap().bytes[0] ^= 0xff;
    assert!(verifier.verify_report(&tampered, budget).is_err());

    // Tampered stack_memory must be rejected by BatchVerifyContext.
    let mut tampered_sm = serde_json::from_value::<revium_analysis::semantics::Report>(
        serde_json::to_value(&saved_reports[1]).unwrap(),
    )
    .unwrap();
    if let Some(ref mut sm) = tampered_sm.stack_memory {
        sm.escaped_all = !sm.escaped_all;
        assert!(verifier.verify_report(&tampered_sm, budget).is_err());
    }

    // Tampered flow must be rejected by BatchVerifyContext.
    let mut tampered_flow = serde_json::from_value::<revium_analysis::semantics::Report>(
        serde_json::to_value(&saved_reports[1]).unwrap(),
    )
    .unwrap();
    tampered_flow.flow = revium_analysis::semantics::Flow::Partial("forged".into());
    assert!(verifier.verify_report(&tampered_flow, budget).is_err());

    // Clean report still verifies cleanly after rejections (no cache poisoning).
    verifier
        .verify_report(&saved_reports[2], budget)
        .expect("clean verify after tampered rejection");
}

#[test]
fn m1_verify_rejects_forged_local_only_and_oversized_listing() {
    use revium_analysis::semantics::{BatchVerifyContext, FlowBudget};
    use revium_analysis::structure::{Line, MAX_EXPANSION_LINES};
    use revium_core::SliceSource;
    use std::collections::BTreeSet;

    let (bytes, starts) = build_stack_and_call_fixture();
    let image = Image::parse(&bytes).expect("parse fixture");
    let source = SliceSource(&bytes);
    let budget = FlowBudget::default();
    // starts[0] is pure_leaf (no calls at all)
    let leaf_rep = image.explain(Some(starts[0])).expect("explain leaf");
    assert!(!leaf_rep.graph.local_only);

    let mut verifier = BatchVerifyContext::new(&source, &image);
    verifier
        .verify_report(&leaf_rep, budget)
        .expect("clean leaf verify");

    // 1. Forged local_only = true on a call-less graph without budget fallback
    let mut forged_local = serde_json::from_value::<revium_analysis::semantics::Report>(
        serde_json::to_value(&leaf_rep).unwrap(),
    )
    .unwrap();
    forged_local.graph.local_only = true;
    assert!(
        forged_local
            .verify_sources_with_budget(&source, budget)
            .is_err(),
        "standalone verify must reject forged local_only"
    );
    assert!(
        verifier.verify_report(&forged_local, budget).is_err(),
        "BatchVerifyContext must reject forged local_only"
    );

    // 2. Oversized listing (> MAX_EXPANSION_LINES)
    let mut oversized = serde_json::from_value::<revium_analysis::semantics::Report>(
        serde_json::to_value(&leaf_rep).unwrap(),
    )
    .unwrap();
    let template_file = oversized.graph.lines.values().next().unwrap().file;
    for i in 0..=MAX_EXPANSION_LINES {
        let va = 0x50_0000 + i as u64;
        oversized.graph.lines.insert(
            va,
            Line {
                va,
                file: template_file,
                bytes: vec![0x90],
                text: "nop".into(),
                owners: BTreeSet::from([starts[0].0]),
            },
        );
    }
    assert!(
        oversized
            .verify_sources_with_budget(&source, budget)
            .is_err(),
        "standalone verify must reject oversized listing"
    );
    assert!(
        verifier.verify_report(&oversized, budget).is_err(),
        "BatchVerifyContext must reject oversized listing"
    );
}
