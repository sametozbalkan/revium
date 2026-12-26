//! R4.18.11 batch analysis & order-independent shared SummaryStore tests.
use revium_analysis::Image;
use revium_analysis::batch::{BatchConfig, BatchContext, BatchEntryStatus};
use revium_analysis::semantics::{ANALYSIS_VERSION, Flow, FlowBudget, Report, SummaryBudget};
use revium_analysis::structure::ExpansionBudget;
use revium_core::Va;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const ELF_BASE: u64 = 0x40_0000;
const ELF_RO_OFF: usize = 0x200;
const ELF_RO_VA: u64 = ELF_BASE + 0x200;
const ELF_TEXT_OFF: usize = 0x1000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x1000;

const PE_BASE: u64 = 0x1_4000_0000;
const PE_TEXT_RVA: u64 = 0x1000;
const PE_TEXT_OFF: usize = 0x200;
const PE_TEXT_VA: u64 = PE_BASE + PE_TEXT_RVA;

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn patch_rel32(buf: &mut [u8], call_disp_at: usize, next_ip: u64, target: u64) {
    let disp = i32::try_from(target as i128 - next_ip as i128).expect("rel32 fits");
    buf[call_disp_at..call_disp_at + 4].copy_from_slice(&disp.to_le_bytes());
}

fn build_elf64(rodata: &[u8], code: &[u8]) -> Vec<u8> {
    let text_sz = code.len().max(0x400).next_multiple_of(0x1000);
    let shoff = ELF_TEXT_OFF + text_sz;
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

    let ro_sz = rodata.len() as u64;
    let segs: [(u32, u64, u64, u64, u64); 2] = [
        (4, ELF_RO_OFF as u64, ELF_RO_VA, ro_sz, ro_sz),
        (
            5,
            ELF_TEXT_OFF as u64,
            ELF_TEXT_VA,
            text_sz as u64,
            text_sz as u64,
        ),
    ];
    for (i, (flags, off, va, filesz, memsz)) in segs.into_iter().enumerate() {
        let p = 64 + i * 56;
        put32(&mut b, p, 1);
        put32(&mut b, p + 4, flags);
        put64(&mut b, p + 8, off);
        put64(&mut b, p + 16, va);
        put64(&mut b, p + 24, va);
        put64(&mut b, p + 32, filesz);
        put64(&mut b, p + 40, memsz);
        put64(&mut b, p + 48, 0x1000);
    }
    b[ELF_RO_OFF..ELF_RO_OFF + rodata.len()].copy_from_slice(rodata);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    // Minimal section headers: NULL, .rodata, .text, .shstrtab (empty).
    let sh1 = shoff + 64;
    put32(&mut b, sh1 + 4, 1); // SHT_PROGBITS
    put64(&mut b, sh1 + 8, 2); // SHF_ALLOC
    put64(&mut b, sh1 + 16, ELF_RO_VA);
    put64(&mut b, sh1 + 24, ELF_RO_OFF as u64);
    put64(&mut b, sh1 + 32, ro_sz);

    let sh2 = shoff + 128;
    put32(&mut b, sh2 + 4, 1);
    put64(&mut b, sh2 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
    put64(&mut b, sh2 + 16, ELF_TEXT_VA);
    put64(&mut b, sh2 + 24, ELF_TEXT_OFF as u64);
    put64(&mut b, sh2 + 32, text_sz as u64);

    let sh3 = shoff + 192;
    put32(&mut b, sh3 + 4, 3); // SHT_STRTAB
    put64(&mut b, sh3 + 24, shoff as u64);
    put64(&mut b, sh3 + 32, 0);
    b
}

fn build_pe64(code: &[u8]) -> Vec<u8> {
    let raw_sz = code.len().max(0x200).next_multiple_of(0x200);
    let mut b = vec![0u8; PE_TEXT_OFF + raw_sz];
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x84, 0x8664); // AMD64
    put16(&mut b, 0x86, 1); // 1 section
    put16(&mut b, 0x94, 0xf0); // OptionalHeader64 size
    put16(&mut b, 0x96, 0x22); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let opt = 0x98;
    put16(&mut b, opt, 0x20b); // PE32+
    put32(&mut b, opt + 16, PE_TEXT_RVA as u32); // AddressOfEntryPoint
    put64(&mut b, opt + 24, PE_BASE); // ImageBase
    put32(&mut b, opt + 32, 0x1000); // SectionAlignment
    put32(&mut b, opt + 36, 0x200); // FileAlignment
    put32(&mut b, opt + 56, 0x2000); // SizeOfImage
    put32(&mut b, opt + 60, 0x200); // SizeOfHeaders
    put32(&mut b, opt + 108, 16); // NumberOfRvaAndSizes

    let sec = opt + 0xf0;
    b[sec..sec + 5].copy_from_slice(b".text");
    put32(&mut b, sec + 8, raw_sz as u32);
    put32(&mut b, sec + 12, PE_TEXT_RVA as u32);
    put32(&mut b, sec + 16, raw_sz as u32);
    put32(&mut b, sec + 20, PE_TEXT_OFF as u32);
    put32(&mut b, sec + 36, 0x6000_0020); // CNT_CODE | MEM_EXECUTE | MEM_READ
    b[PE_TEXT_OFF..PE_TEXT_OFF + code.len()].copy_from_slice(code);
    b
}

/// Emit a small multi-function code region with:
/// - `shared_leaf`: `push rbx; mov eax, edi; add eax, 5; pop rbx; ret` (SysV) / ecx (Win64)
/// - `caller1`: calls `shared_leaf` twice, adds results
/// - `caller2`: calls `shared_leaf` once, adds 11
/// - `nested_mid`: calls `shared_leaf`
/// - `caller3`: calls `nested_mid`
/// - `rec_a` <-> `rec_b`: mutual recursion
/// - `branch_fn`: diamond branch
/// - `partial_fn`: opaque `cpuid; ret`
/// - `noreturn_trap`: `ud2`
/// - `trap_caller1` / `trap_caller2`: both call `noreturn_trap`
struct FixtureLayout {
    code: Vec<u8>,
    starts: Vec<u64>,
    shared_leaf: u64,
    caller1: u64,
    caller2: u64,
    caller3: u64,
    rec_a: u64,
    rec_b: u64,
    partial_fn: u64,
}

fn emit_fixture(base_va: u64, pe: bool) -> FixtureLayout {
    let mut code = Vec::new();
    let cur_va = |c: &[u8]| base_va + c.len() as u64;
    let push_call = |c: &mut Vec<u8>| {
        let disp_at = c.len() + 1;
        c.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        disp_at
    };

    // shared_leaf: push rbx; mov eax, arg0; add eax, 5; pop rbx; ret
    let shared_leaf = cur_va(&code);
    code.push(0x53); // push rbx
    if pe {
        code.extend_from_slice(&[0x89, 0xc8]); // mov eax, ecx
    } else {
        code.extend_from_slice(&[0x89, 0xf8]); // mov eax, edi
    }
    code.extend_from_slice(&[0x83, 0xc0, 0x05]); // add eax, 5
    code.push(0x5b); // pop rbx
    code.push(0xc3); // ret

    // caller1: push rbx; mov ebx, arg0; call shared_leaf; add ebx, eax; call shared_leaf; add eax, ebx; pop rbx; ret
    let caller1 = cur_va(&code);
    code.push(0x53);
    if pe {
        code.extend_from_slice(&[0x89, 0xcb]); // mov ebx, ecx
    } else {
        code.extend_from_slice(&[0x89, 0xfb]); // mov ebx, edi
    }
    let c1a = push_call(&mut code);
    let c1a_next = cur_va(&code);
    code.extend_from_slice(&[0x01, 0xc3]); // add ebx, eax
    let c1b = push_call(&mut code);
    let c1b_next = cur_va(&code);
    code.extend_from_slice(&[0x01, 0xd8]); // add eax, ebx
    code.push(0x5b);
    code.push(0xc3);
    patch_rel32(&mut code, c1a, c1a_next, shared_leaf);
    patch_rel32(&mut code, c1b, c1b_next, shared_leaf);

    // caller2: call shared_leaf; add eax, 11; ret
    let caller2 = cur_va(&code);
    let c2 = push_call(&mut code);
    let c2_next = cur_va(&code);
    code.extend_from_slice(&[0x83, 0xc0, 0x0b]); // add eax, 11
    code.push(0xc3);
    patch_rel32(&mut code, c2, c2_next, shared_leaf);

    // nested_mid: call shared_leaf; add eax, 2; ret
    let nested_mid = cur_va(&code);
    let nm = push_call(&mut code);
    let nm_next = cur_va(&code);
    code.extend_from_slice(&[0x83, 0xc0, 0x02]);
    code.push(0xc3);
    patch_rel32(&mut code, nm, nm_next, shared_leaf);

    // caller3: call nested_mid; add eax, 3; ret
    let caller3 = cur_va(&code);
    let c3 = push_call(&mut code);
    let c3_next = cur_va(&code);
    code.extend_from_slice(&[0x83, 0xc0, 0x03]);
    code.push(0xc3);
    patch_rel32(&mut code, c3, c3_next, nested_mid);

    // mutual recursion: rec_a <-> rec_b
    let rec_a = cur_va(&code);
    let ra_disp = push_call(&mut code);
    let ra_next = cur_va(&code);
    code.push(0xc3);

    let rec_b = cur_va(&code);
    let rb_disp = push_call(&mut code);
    let rb_next = cur_va(&code);
    code.push(0xc3);
    patch_rel32(&mut code, ra_disp, ra_next, rec_b);
    patch_rel32(&mut code, rb_disp, rb_next, rec_a);

    // branch_fn: test arg0, arg0; je +3; mov eax, 1; ret; xor eax, eax; ret
    let branch_fn = cur_va(&code);
    if pe {
        code.extend_from_slice(&[0x85, 0xc9]); // test ecx, ecx
    } else {
        code.extend_from_slice(&[0x85, 0xff]); // test edi, edi
    }
    code.extend_from_slice(&[0x74, 0x06]); // je else
    code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
    code.push(0xc3);
    code.extend_from_slice(&[0x31, 0xc0]); // xor eax, eax
    code.push(0xc3);

    // partial_fn: cpuid; ret (opaque instruction)
    let partial_fn = cur_va(&code);
    code.extend_from_slice(&[0x0f, 0xa2, 0xc3]);

    // noreturn_trap: ud2
    let noreturn_trap = cur_va(&code);
    code.extend_from_slice(&[0x0f, 0x0b]);

    // trap_caller1 / trap_caller2: call noreturn_trap
    let trap_caller1 = cur_va(&code);
    let tc1 = push_call(&mut code);
    let tc1_next = cur_va(&code);
    code.push(0xc3);
    patch_rel32(&mut code, tc1, tc1_next, noreturn_trap);

    let trap_caller2 = cur_va(&code);
    let tc2 = push_call(&mut code);
    let tc2_next = cur_va(&code);
    code.push(0xc3);
    patch_rel32(&mut code, tc2, tc2_next, noreturn_trap);

    let starts = vec![
        shared_leaf,
        caller1,
        caller2,
        nested_mid,
        caller3,
        rec_a,
        rec_b,
        branch_fn,
        partial_fn,
        trap_caller1,
        trap_caller2,
    ];
    FixtureLayout {
        code,
        starts,
        shared_leaf,
        caller1,
        caller2,
        caller3,
        rec_a,
        rec_b,
        partial_fn,
    }
}

fn canonical_report_json(report: &Report, pe: bool) -> serde_json::Value {
    let c_like = match &report.flow {
        Flow::Ready(p) => p.c_like(pe).ok(),
        Flow::Partial(_) => None,
    };
    let c_valid = match &report.flow {
        Flow::Ready(p) => p.c_valid(pe).ok().map(|v| v.source),
        Flow::Partial(_) => None,
    };
    serde_json::json!({
        "report": report,
        "c_like": c_like,
        "c_valid": c_valid,
    })
}

fn check_parity_for_image(bytes: &[u8], fx: &FixtureLayout, pe: bool) {
    let image = Image::parse(bytes).unwrap();
    let cfg_shared = BatchConfig {
        local: false,
        share_summaries: true,
        ..BatchConfig::default()
    };
    let cfg_isolated = BatchConfig {
        local: false,
        share_summaries: false,
        ..BatchConfig::default()
    };

    // Baseline isolated single-entry runs.
    let mut expected: BTreeMap<u64, (BatchEntryStatus, serde_json::Value)> = BTreeMap::new();
    for &va in &fx.starts {
        let rep = image
            .explain_with_budget_cancellable(
                Some(Va(va)),
                false,
                ExpansionBudget::default(),
                FlowBudget::default(),
                &|| false,
            )
            .unwrap();
        let status = match &rep.flow {
            Flow::Ready(_) => BatchEntryStatus::Ready,
            Flow::Partial(_) => BatchEntryStatus::Partial,
        };
        expected.insert(va, (status, canonical_report_json(&rep, pe)));
    }

    let vas: Vec<Va> = fx.starts.iter().copied().map(Va).collect();
    let mut rev_vas = vas.clone();
    rev_vas.reverse();

    // Cold forward shared, warm forward shared, cold reverse shared, warm reverse shared,
    // and unshared cache-bypassed.
    let mut ctx_fwd = BatchContext::new(&image);
    let mut fwd_cold = BTreeMap::new();
    let stats_fwd_cold = ctx_fwd.explain_batch(&vas, &cfg_shared, &|| false, |r| {
        fwd_cold.insert(
            r.va,
            (r.status, canonical_report_json(&r.report.unwrap(), pe)),
        );
        true
    });
    assert_eq!(stats_fwd_cold.processed, vas.len());
    assert!(stats_fwd_cold.first_result_ms <= stats_fwd_cold.total_ms);
    assert_eq!(fwd_cold, expected, "shared forward cold parity mismatch");
    assert!(
        stats_fwd_cold.summary_hits > 0,
        "expected shared summary hits across callers (pe={pe})"
    );
    assert!(
        stats_fwd_cold.returnability_hits > 0,
        "expected shared returnability hits across trap callers (pe={pe})"
    );

    let hits_before_warm = ctx_fwd.summary_hits();
    let mut fwd_warm = BTreeMap::new();
    let stats_fwd_warm = ctx_fwd.explain_batch(&vas, &cfg_shared, &|| false, |r| {
        fwd_warm.insert(
            r.va,
            (r.status, canonical_report_json(&r.report.unwrap(), pe)),
        );
        true
    });
    assert_eq!(fwd_warm, expected, "shared forward warm parity mismatch");
    assert!(
        stats_fwd_warm.summary_hits > hits_before_warm,
        "warm rerun must record additional summary hits (pe={pe})"
    );

    let mut ctx_rev = BatchContext::new(&image);
    let mut rev_cold = BTreeMap::new();
    let _ = ctx_rev.explain_batch(&rev_vas, &cfg_shared, &|| false, |r| {
        rev_cold.insert(
            r.va,
            (r.status, canonical_report_json(&r.report.unwrap(), pe)),
        );
        true
    });
    assert_eq!(rev_cold, expected, "shared reverse cold parity mismatch");

    let mut ctx_bypass = BatchContext::new(&image);
    let mut bypass = BTreeMap::new();
    let stats_bypass = ctx_bypass.explain_batch(&vas, &cfg_isolated, &|| false, |r| {
        assert_eq!(r.summary_hits, 0, "bypassed run must have 0 summary hits");
        bypass.insert(
            r.va,
            (r.status, canonical_report_json(&r.report.unwrap(), pe)),
        );
        true
    });
    assert_eq!(stats_bypass.summary_hits, 0);
    assert_eq!(bypass, expected, "cache-bypassed parity mismatch");
}

#[test]
fn analysis_version_remains_20() {
    assert_eq!(ANALYSIS_VERSION, 20);
}

#[test]
fn elf64_and_pe64_batch_exact_parity_forward_reverse_cold_warm_bypassed() {
    let elf_fx = emit_fixture(ELF_TEXT_VA, false);
    let elf_bytes = build_elf64(b"rodata\0", &elf_fx.code);
    check_parity_for_image(&elf_bytes, &elf_fx, false);

    let pe_fx = emit_fixture(PE_TEXT_VA, true);
    let pe_bytes = build_pe64(&pe_fx.code);
    check_parity_for_image(&pe_bytes, &pe_fx, true);
}

#[test]
fn hazard_a_more_than_32_distinct_callees_never_exhausts_shared_cache() {
    // 36 distinct callers calling 36 distinct leaf callees (> default max_callees = 32).
    const N: usize = 36;
    let mut code = Vec::new();
    let mut callers = Vec::with_capacity(N);
    let mut leaf_vas = Vec::with_capacity(N);
    let mut call_patches = Vec::with_capacity(N);

    for i in 0..N {
        callers.push(ELF_TEXT_VA + code.len() as u64);
        let disp_at = code.len() + 1;
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        let next_ip = ELF_TEXT_VA + code.len() as u64;
        code.extend_from_slice(&[0x83, 0xc0, (i as u8) + 1]); // add eax, i+1
        code.push(0xc3);
        call_patches.push((disp_at, next_ip));
    }
    for i in 0..N {
        let leaf_va = ELF_TEXT_VA + code.len() as u64;
        leaf_vas.push(leaf_va);
        code.push(0x53); // push rbx
        code.extend_from_slice(&[0xb8, (i as u8) + 10, 0, 0, 0]); // mov eax, i+10
        code.push(0x5b); // pop rbx
        code.push(0xc3); // ret
    }
    for i in 0..N {
        patch_rel32(&mut code, call_patches[i].0, call_patches[i].1, leaf_vas[i]);
    }

    let bytes = build_elf64(b"ro\0", &code);
    let image = Image::parse(&bytes).unwrap();
    let vas: Vec<Va> = callers.iter().copied().map(Va).collect();
    let mut ctx = BatchContext::new(&image);
    let cfg = BatchConfig {
        local: false,
        share_summaries: true,
        summary_budget: SummaryBudget::default(),
        ..BatchConfig::default()
    };

    let stats = ctx.explain_batch(&vas, &cfg, &|| false, |res| {
        assert_eq!(
            res.status,
            BatchEntryStatus::Ready,
            "caller at {:#x} unexpectedly failed: {:?}",
            res.va,
            res.error
        );
        let iso = image
            .explain_with_budget_cancellable(
                Some(Va(res.va)),
                false,
                ExpansionBudget::default(),
                FlowBudget::default(),
                &|| false,
            )
            .unwrap();
        assert_eq!(
            canonical_report_json(&res.report.unwrap(), false),
            canonical_report_json(&iso, false)
        );
        true
    });
    assert_eq!(stats.ready, N);
    assert_eq!(stats.error, 0);
}

#[test]
fn hazard_b_budget_key_prevents_tight_budget_poisoning() {
    let fx = emit_fixture(ELF_TEXT_VA, false);
    let bytes = build_elf64(b"ro\0", &fx.code);
    let image = Image::parse(&bytes).unwrap();
    let mut ctx = BatchContext::new(&image);

    // Run caller1 with a tiny max_lines = 1 summary budget (cannot summarize shared_leaf).
    let tight = BatchConfig {
        summary_budget: SummaryBudget {
            max_lines: 1,
            max_blocks: 1,
            ..SummaryBudget::default()
        },
        ..BatchConfig::default()
    };
    let tight_res = ctx.explain_one(Va(fx.caller1), &tight, &|| false);
    let default_cfg = BatchConfig::default();
    let default_res = ctx.explain_one(Va(fx.caller1), &default_cfg, &|| false);
    let iso = image.explain(Some(Va(fx.caller1))).unwrap();

    assert_eq!(default_res.status, BatchEntryStatus::Ready);
    assert_eq!(
        canonical_report_json(&default_res.report.unwrap(), false),
        canonical_report_json(&iso, false),
        "tight summary budget poisoned default-budget entry"
    );
    let _ = tight_res;
}

#[test]
fn hazard_c_mutual_recursion_is_order_independent() {
    let fx = emit_fixture(ELF_TEXT_VA, false);
    let bytes = build_elf64(b"ro\0", &fx.code);
    let image = Image::parse(&bytes).unwrap();
    let cfg = BatchConfig::default();

    let mut ctx_ab = BatchContext::new(&image);
    let r_a1 = ctx_ab.explain_one(Va(fx.rec_a), &cfg, &|| false);
    let r_b1 = ctx_ab.explain_one(Va(fx.rec_b), &cfg, &|| false);

    let mut ctx_ba = BatchContext::new(&image);
    let r_b2 = ctx_ba.explain_one(Va(fx.rec_b), &cfg, &|| false);
    let r_a2 = ctx_ba.explain_one(Va(fx.rec_a), &cfg, &|| false);

    assert_eq!(
        canonical_report_json(&r_a1.report.unwrap(), false),
        canonical_report_json(&r_a2.report.unwrap(), false)
    );
    assert_eq!(
        canonical_report_json(&r_b1.report.unwrap(), false),
        canonical_report_json(&r_b2.report.unwrap(), false)
    );
}

#[test]
fn hazard_e_errors_cancellation_timeout_and_eviction_do_not_contaminate() {
    let fx = emit_fixture(ELF_TEXT_VA, false);
    let bytes = build_elf64(b"rodata\0", &fx.code);
    let image = Image::parse(&bytes).unwrap();
    let cfg = BatchConfig::default();
    let mut ctx = BatchContext::new(&image);

    // Unmapped VA & non-executable .rodata VA yield Error and do not poison next entry.
    let unmapped = ctx.explain_one(Va(0xdead_beef), &cfg, &|| false);
    assert_eq!(unmapped.status, BatchEntryStatus::Error);
    assert!(unmapped.report.is_none());
    assert!(unmapped.error.is_some());

    let non_exec = ctx.explain_one(Va(ELF_RO_VA), &cfg, &|| false);
    assert_eq!(non_exec.status, BatchEntryStatus::Error);
    assert!(non_exec.report.is_none());

    // Global cancellation yields Cancelled without error string or poisoning.
    let cancel_flag = AtomicBool::new(true);
    let cancelled = ctx.explain_one(Va(fx.caller1), &cfg, &|| {
        cancel_flag.load(Ordering::Relaxed)
    });
    assert_eq!(cancelled.status, BatchEntryStatus::Cancelled);
    assert!(cancelled.report.is_none());
    assert!(cancelled.error.is_none());
    cancel_flag.store(false, Ordering::Relaxed);

    // Tiny timeout yields Timeout (or completes immediately if sub-microsecond) and never poisons next entry.
    let timeout_cfg = BatchConfig {
        entry_timeout: Some(Duration::from_nanos(1)),
        ..BatchConfig::default()
    };
    let timed = ctx.explain_one(Va(fx.caller2), &timeout_cfg, &|| false);
    assert!(matches!(
        timed.status,
        BatchEntryStatus::Timeout | BatchEntryStatus::Ready
    ));
    if timed.status == BatchEntryStatus::Timeout {
        assert!(timed.report.is_none());
        assert!(timed.error.is_some());
    }

    // Subsequent normal entry must still match isolated run identically.
    let after = ctx.explain_one(Va(fx.caller1), &cfg, &|| false);
    let iso = image.explain(Some(Va(fx.caller1))).unwrap();
    assert_eq!(after.status, BatchEntryStatus::Ready);
    assert_eq!(
        canonical_report_json(&after.report.unwrap(), false),
        canonical_report_json(&iso, false)
    );

    // Cache eviction with max_cache_entries = 1 preserves exact semantic parity.
    let mut ctx_evict = BatchContext::new(&image);
    let evict_cfg = BatchConfig {
        max_cache_entries: 1,
        share_summaries: true,
        ..BatchConfig::default()
    };
    let vas = [
        Va(fx.caller1),
        Va(fx.caller2),
        Va(fx.caller3),
        Va(fx.shared_leaf),
        Va(fx.partial_fn),
    ];
    let stats = ctx_evict.explain_batch(&vas, &evict_cfg, &|| false, |res| {
        let iso = image.explain(Some(Va(res.va))).unwrap();
        assert_eq!(
            canonical_report_json(&res.report.unwrap(), false),
            canonical_report_json(&iso, false)
        );
        true
    });
    assert!(
        stats.summary_evictions > 0,
        "expected FIFO evictions with cap=1"
    );

    // Early stop via callback returning false leaves remaining entries unprocessed.
    let mut seen = 0usize;
    let stop_stats = ctx.explain_batch(&vas, &cfg, &|| false, |_| {
        seen += 1;
        seen < 2
    });
    assert_eq!(seen, 2);
    assert_eq!(stop_stats.requested, vas.len());
    assert_eq!(stop_stats.processed, 2);
}

#[test]
fn m1_transitive_graph_never_reused_as_local_in_summary_bridge() {
    // Lower-VA callee `A` calls 32 distinct leaves; higher-VA root `R` calls `A`.
    // In batch mode (local=false), `R` walks `A` and leaves transitively; passing
    // that transitive graph as `prebuilt_graph` into `analyze_interprocedural_staged`
    // would make `summary_bridge` scan all 32 leaf calls inside `R` and hit budget.
    const LEAVES: usize = 32;
    let mut code = Vec::new();
    let mut leaf_vas = Vec::with_capacity(LEAVES);
    let mut call_patches = Vec::with_capacity(LEAVES);

    // Lower-VA callee A
    let callee_a = ELF_TEXT_VA + code.len() as u64;
    for _ in 0..LEAVES {
        let disp_at = code.len() + 1;
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        let next_ip = ELF_TEXT_VA + code.len() as u64;
        call_patches.push((disp_at, next_ip));
    }
    code.push(0xc3);

    // 32 simple leaves returning eax = 1
    for _ in 0..LEAVES {
        leaf_vas.push(ELF_TEXT_VA + code.len() as u64);
        code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    }
    for i in 0..LEAVES {
        patch_rel32(&mut code, call_patches[i].0, call_patches[i].1, leaf_vas[i]);
    }

    // Higher-VA root R: push rbx; call A; pop rbx; ret
    let root_r = ELF_TEXT_VA + code.len() as u64;
    code.push(0x53);
    let disp_r = code.len() + 1;
    code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    let next_r = ELF_TEXT_VA + code.len() as u64;
    code.push(0x5b);
    code.push(0xc3);
    patch_rel32(&mut code, disp_r, next_r, callee_a);

    let bytes = build_elf64(b"ro\0", &code);
    let image = Image::parse(&bytes).unwrap();
    let iso = image.explain(Some(Va(root_r))).unwrap();
    let mut ctx = BatchContext::new(&image);
    let batch = ctx.explain_one(Va(root_r), &BatchConfig::default(), &|| false);

    assert_eq!(
        batch.status,
        if matches!(iso.flow, Flow::Ready(_)) {
            BatchEntryStatus::Ready
        } else {
            BatchEntryStatus::Partial
        }
    );
    assert_eq!(
        canonical_report_json(&batch.report.unwrap(), false),
        canonical_report_json(&iso, false),
        "M1: batch explain_one(R) must match isolated explain(R)"
    );
}

#[test]
fn m2_evicted_nested_dependency_recomputes_cleanly() {
    // caller3 -> nested_mid -> shared_leaf. With max_cache_entries = 1, FIFO eviction
    // drops `shared_leaf` and `nested_mid` while retaining `caller3`. The second run
    // of `caller3` MUST detect missing dependencies, recompute, and stay Ready.
    let fx = emit_fixture(ELF_TEXT_VA, false);
    let bytes = build_elf64(b"ro\0", &fx.code);
    let image = Image::parse(&bytes).unwrap();
    let iso = image.explain(Some(Va(fx.caller3))).unwrap();
    assert!(matches!(iso.flow, Flow::Ready(_)));

    let mut ctx = BatchContext::new(&image);
    let cfg = BatchConfig {
        max_cache_entries: 1,
        share_summaries: true,
        ..BatchConfig::default()
    };
    let mut run_idx = 0usize;
    let stats = ctx.explain_batch(&[Va(fx.caller3), Va(fx.caller3)], &cfg, &|| false, |res| {
        run_idx += 1;
        assert_eq!(
            res.status,
            BatchEntryStatus::Ready,
            "M2: run {run_idx} failed with {:?}",
            res.error
        );
        assert_eq!(
            canonical_report_json(&res.report.unwrap(), false),
            canonical_report_json(&iso, false),
            "M2: run {run_idx} mismatched isolated output"
        );
        true
    });
    assert_eq!(stats.ready, 2);
    assert!(stats.summary_evictions > 0);
}

#[test]
fn m3_returnability_depth_limit_and_mutual_recursion_parity() {
    // Part 1: Depth-8 chain F0 -> F1 -> ... -> F7 -> F8 (ud2).
    // Isolated F0 hits MAX_PROOF_DEPTH = 8 (Unknown), while isolated F7 proves noreturn.
    let mut code = Vec::new();
    let mut f = Vec::new();
    let mut patches = Vec::new();
    for _ in 0..8 {
        f.push(ELF_TEXT_VA + code.len() as u64);
        let disp_at = code.len() + 1;
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        let next_ip = ELF_TEXT_VA + code.len() as u64;
        code.push(0xc3);
        patches.push((disp_at, next_ip));
    }
    let f8 = ELF_TEXT_VA + code.len() as u64;
    code.extend_from_slice(&[0x0f, 0x0b]); // ud2
    for i in 0..8 {
        let target = if i == 7 { f8 } else { f[i + 1] };
        patch_rel32(&mut code, patches[i].0, patches[i].1, target);
    }

    let bytes = build_elf64(b"ro\0", &code);
    let image = Image::parse(&bytes).unwrap();
    let cfg = BatchConfig::default();

    let iso_f0 = canonical_report_json(&image.explain(Some(Va(f[0]))).unwrap(), false);
    let iso_f7 = canonical_report_json(&image.explain(Some(Va(f[7]))).unwrap(), false);

    let mut ctx_07 = BatchContext::new(&image);
    let r0_a = ctx_07.explain_one(Va(f[0]), &cfg, &|| false);
    let r7_a = ctx_07.explain_one(Va(f[7]), &cfg, &|| false);
    assert_eq!(canonical_report_json(&r0_a.report.unwrap(), false), iso_f0);
    assert_eq!(canonical_report_json(&r7_a.report.unwrap(), false), iso_f7);

    let mut ctx_70 = BatchContext::new(&image);
    let r7_b = ctx_70.explain_one(Va(f[7]), &cfg, &|| false);
    let r0_b = ctx_70.explain_one(Va(f[0]), &cfg, &|| false);
    assert_eq!(canonical_report_json(&r7_b.report.unwrap(), false), iso_f7);
    assert_eq!(canonical_report_json(&r0_b.report.unwrap(), false), iso_f0);

    // Part 2: Asymmetric mutual recursion A: call B; ud2 / B: call A; ret.
    let mut rec_code = Vec::new();
    let rec_a = ELF_TEXT_VA + rec_code.len() as u64;
    let disp_a = rec_code.len() + 1;
    rec_code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    let next_a = ELF_TEXT_VA + rec_code.len() as u64;
    rec_code.extend_from_slice(&[0x0f, 0x0b]); // ud2

    let rec_b = ELF_TEXT_VA + rec_code.len() as u64;
    let disp_b = rec_code.len() + 1;
    rec_code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
    let next_b = ELF_TEXT_VA + rec_code.len() as u64;
    rec_code.push(0xc3); // ret

    patch_rel32(&mut rec_code, disp_a, next_a, rec_b);
    patch_rel32(&mut rec_code, disp_b, next_b, rec_a);

    let rec_bytes = build_elf64(b"ro\0", &rec_code);
    let rec_img = Image::parse(&rec_bytes).unwrap();
    let iso_a = canonical_report_json(&rec_img.explain(Some(Va(rec_a))).unwrap(), false);
    let iso_b = canonical_report_json(&rec_img.explain(Some(Va(rec_b))).unwrap(), false);

    let mut ctx_ab = BatchContext::new(&rec_img);
    let ra1 = ctx_ab.explain_one(Va(rec_a), &cfg, &|| false);
    let rb1 = ctx_ab.explain_one(Va(rec_b), &cfg, &|| false);
    assert_eq!(canonical_report_json(&ra1.report.unwrap(), false), iso_a);
    assert_eq!(canonical_report_json(&rb1.report.unwrap(), false), iso_b);

    let mut ctx_ba = BatchContext::new(&rec_img);
    let rb2 = ctx_ba.explain_one(Va(rec_b), &cfg, &|| false);
    let ra2 = ctx_ba.explain_one(Va(rec_a), &cfg, &|| false);
    assert_eq!(canonical_report_json(&rb2.report.unwrap(), false), iso_b);
    assert_eq!(canonical_report_json(&ra2.report.unwrap(), false), iso_a);
}
