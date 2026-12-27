//! R4.18.18 integration tests: XMM/GPR summaries, void-vs-scratch return
//! classification, frame-private stack & entry-RSP-relative saved slots,
//! byte-range Mod/Ref, bounded RO indirect calls, SCC recursion fail-closed,
//! tail-call forwarding, and dependency-tracked SummaryStore invalidation.

use revium_analysis::Image;
use revium_analysis::semantics::{
    ANALYSIS_VERSION, CallSummary, MemAnchor, ModRefKind, ModRefSummary, RegClass,
    ReturnEvidenceKind, ReturnKind, SummaryBudget, SummaryContextKey, SummaryStatus, SummaryStore,
    resolve_bounded_indirect_call,
};
use revium_core::Va;

const ELF_BASE: u64 = 0x40_0000;
const ELF_RO_OFF: usize = 0x200;
const ELF_RO_VA: u64 = ELF_BASE + 0x200;
const ELF_RW_OFF: usize = 0x400;
const ELF_RW_VA: u64 = ELF_BASE + 0x400;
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

/// Build an ELF64 image with `.rodata` (R), `.data` (RW), and `.text` (RX).
fn build_elf64_ro_rw(rodata: &[u8], rwdata: &[u8], code: &[u8]) -> Vec<u8> {
    let text_sz = code.len().max(0x400).next_multiple_of(0x1000);
    let shoff = ELF_TEXT_OFF + text_sz;
    let phnum: u16 = 3;
    let shnum: u16 = 1;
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
        (62, 0),
    ] {
        put16(&mut b, at, v);
    }

    let ro_sz = rodata.len().max(8) as u64;
    let rw_sz = rwdata.len().max(8) as u64;
    let segs: [(u32, u64, u64, u64, u64); 3] = [
        (4, ELF_RO_OFF as u64, ELF_RO_VA, ro_sz, ro_sz), // PF_R
        (6, ELF_RW_OFF as u64, ELF_RW_VA, rw_sz, rw_sz), // PF_R | PF_W
        (
            5,
            ELF_TEXT_OFF as u64,
            ELF_TEXT_VA,
            text_sz as u64,
            text_sz as u64,
        ), // PF_R | PF_X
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
    b[ELF_RW_OFF..ELF_RW_OFF + rwdata.len()].copy_from_slice(rwdata);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);
    b
}

/// Helper: root at ELF_TEXT_VA calls callee at ELF_TEXT_VA + 0x10 and returns.
fn call_single_callee(callee_code: &[u8]) -> (Vec<u8>, u64) {
    let mut code = vec![0x90u8; 0x10 + callee_code.len()];
    code[0] = 0xe8;
    patch_rel32(&mut code, 1, ELF_TEXT_VA + 5, ELF_TEXT_VA + 0x10);
    code[5] = 0xc3;
    code[0x10..0x10 + callee_code.len()].copy_from_slice(callee_code);
    (build_elf64_ro_rw(&[], &[], &code), ELF_TEXT_VA + 0x10)
}

fn find_summary(image: &Image<'_>, root: u64, callee: u64) -> CallSummary {
    let rep = image
        .analyze_interprocedural(Some(Va(root)), SummaryBudget::default())
        .expect("interprocedural analysis");
    rep.summaries
        .into_iter()
        .find(|s| s.callee == callee)
        .expect("missing callee summary")
}

#[test]
fn analysis_version_bumped_to_25() {
    assert_eq!(ANALYSIS_VERSION, 25);
}

#[test]
fn xmm_inputs_and_returns_and_self_zero_negative() {
    // addsd xmm0, xmm1; ret
    let (bytes, callee) = call_single_callee(&[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    assert_eq!(s.return_kind, ReturnKind::Xmm64);
    assert_eq!(s.return_evidence, ReturnEvidenceKind::AllExitsDefined);
    assert_eq!(
        s.return_value
            .as_ref()
            .map(|r| (r.register.as_str(), r.width_bits, r.verified)),
        Some(("xmm0", 64, true))
    );
    assert!(
        s.inputs
            .iter()
            .any(|i| i.reg_class == RegClass::Xmm && i.slot == 0 && i.argument_position == Some(1))
    );
    assert!(
        s.inputs
            .iter()
            .any(|i| i.reg_class == RegClass::Xmm && i.slot == 1 && i.argument_position == Some(2))
    );
    assert_ne!(s.clobbered_xmms & 1, 0);
    assert_eq!(s.preserved_xmms & 1, 0);
    assert_ne!(s.preserved_xmms & (1 << 6), 0);

    // Unused ABI slot negative: xorps xmm0, xmm0; ret -> xmm0 is NOT an input!
    let (bytes2, callee2) = call_single_callee(&[0x0f, 0x57, 0xc0, 0xc3]);
    let img2 = Image::parse(&bytes2).unwrap();
    let s2 = find_summary(&img2, ELF_TEXT_VA, callee2);
    assert_eq!(s2.status, SummaryStatus::Verified);
    assert!(
        s2.inputs.is_empty(),
        "xorps xmm0, xmm0 must not create input: {:?}",
        s2.inputs
    );
    assert_eq!(s2.return_kind, ReturnKind::Xmm64);

    // Unused GPR ABI slot negative: mov eax, esi; ret -> rdi is NOT an input!
    let (bytes3, callee3) = call_single_callee(&[0x89, 0xf0, 0xc3]);
    let img3 = Image::parse(&bytes3).unwrap();
    let s3 = find_summary(&img3, ELF_TEXT_VA, callee3);
    assert_eq!(s3.status, SummaryStatus::Verified);
    assert_eq!(s3.inputs.len(), 1);
    assert_eq!(s3.inputs[0].register, "rsi");
    assert_eq!(s3.inputs[0].argument_position, Some(2));
}

#[test]
fn void_vs_live_scratch_return_distinction() {
    // M4: From callee bytes alone, `mov rax, [rdi]; mov [rsi], rax; ret` is
    // indistinguishable from `*p = v; return v;`, so standalone summary keeps
    // `ReturnKind::Gpr { width_bits: 64 }`. Caller-local output-trial refinement
    // in `report.rs` downgrades it to `Void` ONLY for callers that ignore `rax`.
    let (bytes, callee) = call_single_callee(&[
        0x48, 0x8b, 0x07, // mov rax, [rdi]
        0x48, 0x89, 0x06, // mov [rsi], rax
        0xc3,
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    assert_eq!(s.return_kind, ReturnKind::Gpr { width_bits: 64 });
    assert!(s.return_value.is_some());
    assert!(s.clobbered_regs.iter().any(|r| r == "rax"));

    // Same for XMM: `movsd xmm0, [rdi]; movsd [rsi], xmm0; ret` keeps Xmm64
    // when callee bytes alone are inspected (or caller consumes xmm0).
    let (bytes2, callee2) = call_single_callee(&[
        0xf2, 0x0f, 0x10, 0x07, // movsd xmm0, [rdi]
        0xf2, 0x0f, 0x11, 0x06, // movsd [rsi], xmm0
        0xc3,
    ]);
    let img2 = Image::parse(&bytes2).unwrap();
    let s2 = find_summary(&img2, ELF_TEXT_VA, callee2);
    assert_eq!(s2.status, SummaryStatus::Verified);
    assert_eq!(s2.return_kind, ReturnKind::Xmm64);
    assert!(s2.return_value.is_some());
    assert!(s2.clobbered_regs.iter().any(|r| r == "xmm0"));
}

#[test]
fn frame_private_spills_and_entry_rsp_relative_saved_slots() {
    // sub rsp, 0x20
    // mov [rsp+0x10], rbx
    // mov dword ptr [rsp], 7
    // mov rbx, rdi
    // mov eax, ebx
    // mov rbx, [rsp+0x10]
    // add rsp, 0x20
    // ret
    let (bytes, callee) = call_single_callee(&[
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
        0x48, 0x89, 0x5c, 0x24, 0x10, // mov [rsp+0x10], rbx
        0xc7, 0x04, 0x24, 0x07, 0x00, 0x00, 0x00, // mov dword [rsp], 7
        0x48, 0x89, 0xfb, // mov rbx, rdi
        0x89, 0xd8, // mov eax, ebx
        0x48, 0x8b, 0x5c, 0x24, 0x10, // mov rbx, [rsp+0x10]
        0x48, 0x83, 0xc4, 0x20, // add rsp, 0x20
        0xc3,
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    assert_eq!(s.rsp_delta, Some(0));
    assert!(
        s.modref.is_pure(),
        "frame-private spill must stay pure: {:?}",
        s.modref
    );
    assert_eq!(s.memory.kind, "None");
    assert_ne!(s.preserved_gprs & (1 << 3), 0, "rbx must be preserved");
    assert_eq!(s.return_kind, ReturnKind::Gpr { width_bits: 32 });

    // Contrary case: overlapping overwrite of [rsp+0x10] MUST invalidate rbx preservation!
    let (bad_bytes, bad_callee) = call_single_callee(&[
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
        0x48, 0x89, 0x5c, 0x24, 0x10, // mov [rsp+0x10], rbx
        0xc7, 0x44, 0x24, 0x10, 0x01, 0x00, 0x00,
        0x00, // mov dword [rsp+0x10], 1 (clobbers save!)
        0x48, 0x89, 0xfb, // mov rbx, rdi
        0x89, 0xd8, // mov eax, ebx
        0x48, 0x8b, 0x5c, 0x24, 0x10, // mov rbx, [rsp+0x10]
        0x48, 0x83, 0xc4, 0x20, // add rsp, 0x20
        0xc3,
    ]);
    let bad_img = Image::parse(&bad_bytes).unwrap();
    let bad_s = find_summary(&bad_img, ELF_TEXT_VA, bad_callee);
    assert_eq!(
        bad_s.preserved_gprs & (1 << 3),
        0,
        "overwritten save slot must NOT preserve rbx"
    );
}

#[test]
fn modref_byte_ranges_overflow_and_unknown_load_closure() {
    // mov eax, [rdi+4]; mov [rsi+8], eax; ret
    let (bytes, callee) = call_single_callee(&[
        0x8b, 0x47, 0x04, // mov eax, [rdi+4]
        0x89, 0x46, 0x08, // mov [rsi+8], eax
        0xc3,
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    assert!(!s.modref.unknown_mem_ref);
    assert!(!s.modref.unknown_mem_mod);
    assert!(s.modref.ranges.iter().any(|r| {
        r.anchor
            == MemAnchor::ArgPtr {
                slot: 7,
                arg_pos: Some(1),
            }
            && r.offset_lo == 4
            && r.offset_hi == 8
            && r.kind == ModRefKind::Ref
    }));
    assert!(s.modref.ranges.iter().any(|r| {
        r.anchor
            == MemAnchor::ArgPtr {
                slot: 6,
                arg_pos: Some(2),
            }
            && r.offset_lo == 8
            && r.offset_hi == 12
            && r.kind == ModRefKind::Mod
    }));
    assert!(!s.modref.modifies_arg_range(6, 0, 64));
    assert!(s.modref.modifies_arg_range(6, 8, 32));
    // Alias-safe check conservatively treats distinct ArgPtr write as potentially aliasing rdi.
    assert!(s.modref.may_modify_arg(7, 4, 32));

    // Unproven indexed load MUST set unknown_mem_ref (closes silent drop gap!).
    let (idx_bytes, idx_callee) = call_single_callee(&[
        0x8b, 0x04, 0xb7, // mov eax, [rdi + rsi*4]
        0xc3,
    ]);
    let idx_img = Image::parse(&idx_bytes).unwrap();
    let idx_s = find_summary(&idx_img, ELF_TEXT_VA, idx_callee);
    assert!(idx_s.modref.unknown_mem_ref);
    assert_eq!(idx_s.memory.kind, "UnknownBarrier");

    // Signed offset overflow widens conservatively to unknown barrier.
    let mut mr = ModRefSummary::none();
    mr.record_access(
        MemAnchor::ArgPtr {
            slot: 7,
            arg_pos: Some(1),
        },
        i64::MAX - 2,
        64,
        ModRefKind::Mod,
        0x1000,
        true,
    );
    assert!(mr.unknown_mem_mod);
    assert!(mr.may_modify_arg(7, 0, 32));
}

#[test]
fn bounded_ro_indirect_calls_vs_writable_data_negative() {
    let target1 = ELF_TEXT_VA + 0x40;
    let target2 = ELF_TEXT_VA + 0x50;
    let mut ro = vec![0u8; 24];
    ro[0..8].copy_from_slice(&target1.to_le_bytes()); // single RO slot at ELF_RO_VA
    ro[8..16].copy_from_slice(&target1.to_le_bytes()); // 2-entry RO table at ELF_RO_VA + 8
    ro[16..24].copy_from_slice(&target2.to_le_bytes());

    let mut rw = vec![0u8; 8];
    rw[0..8].copy_from_slice(&target1.to_le_bytes()); // writable .data slot at ELF_RW_VA

    let mut code = vec![0x90u8; 0x80];
    // Root 1 (+0x00): call qword ptr [rip + ELF_RO_VA] ; ret
    code[0] = 0xff;
    code[1] = 0x15;
    patch_rel32(&mut code, 2, ELF_TEXT_VA + 6, ELF_RO_VA);
    code[6] = 0xc3;

    // Root 2 (+0x10): and edi, 1; lea rax, [rip + ELF_RO_VA+8]; call qword ptr [rax + rdi*8]; ret
    let r2 = ELF_TEXT_VA + 0x10;
    code[0x10..0x13].copy_from_slice(&[0x83, 0xe7, 0x01]); // and edi, 1
    code[0x13..0x16].copy_from_slice(&[0x48, 0x8d, 0x05]); // lea rax, [rip+disp]
    patch_rel32(&mut code, 0x16, r2 + 10, ELF_RO_VA + 8);
    code[0x1a..0x1d].copy_from_slice(&[0xff, 0x14, 0xf8]); // call qword ptr [rax + rdi*8]
    code[0x1d] = 0xc3;

    // Root 3 (+0x20): writable .data call qword ptr [rip + ELF_RW_VA]; ret (MUST stay unresolved!)
    let r3 = ELF_TEXT_VA + 0x20;
    code[0x20] = 0xff;
    code[0x21] = 0x15;
    patch_rel32(&mut code, 0x22, r3 + 6, ELF_RW_VA);
    code[0x26] = 0xc3;

    // target1 (+0x40): mov eax, 1; ret
    code[0x40..0x46].copy_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    // target2 (+0x50): mov eax, 2; ret
    code[0x50..0x56].copy_from_slice(&[0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);

    let bytes = build_elf64_ro_rw(&ro, &rw, &code);
    let img = Image::parse(&bytes).unwrap();

    // 1-target RO slot
    let ip1 = img
        .analyze_interprocedural(Some(Va(ELF_TEXT_VA)), SummaryBudget::default())
        .unwrap();
    assert_eq!(ip1.calls.len(), 1);
    assert!(ip1.calls[0].verified);
    assert_eq!(ip1.calls[0].target, Some(target1));
    assert_eq!(ip1.calls[0].bounded_targets, vec![target1]);

    // 2-target RO table
    let ip2 = img
        .analyze_interprocedural(Some(Va(r2)), SummaryBudget::default())
        .unwrap();
    assert_eq!(ip2.calls.len(), 1);
    assert!(ip2.calls[0].verified);
    assert_eq!(ip2.calls[0].target, None);
    assert_eq!(ip2.calls[0].bounded_targets, vec![target1, target2]);
    assert!(!ip2.calls[0].memory_barrier);

    // Writable .data slot MUST stay unresolved
    let ip3 = img
        .analyze_interprocedural(Some(Va(r3)), SummaryBudget::default())
        .unwrap();
    assert_eq!(ip3.calls.len(), 1);
    assert!(!ip3.calls[0].verified);
    assert!(ip3.calls[0].memory_barrier);
    assert!(ip3.calls[0].preserved_regs.is_empty());

    // Direct helper check on writable call
    let g3 = img.function_structure(Some(Va(r3))).unwrap();
    let l3 = revium_analysis::semantics::llil::lift_graph(&g3).unwrap();
    let res3 = resolve_bounded_indirect_call(&img, &g3, &l3, r3, r3, false);
    assert!(!res3.complete);
}

#[test]
fn mutual_recursion_scc_fails_closed() {
    // root (+0x00) calls A (+0x10); A calls B (+0x20); B calls A (+0x10)
    let mut code = vec![0x90u8; 0x30];
    code[0] = 0xe8;
    patch_rel32(&mut code, 1, ELF_TEXT_VA + 5, ELF_TEXT_VA + 0x10);
    code[5] = 0xc3;

    code[0x10] = 0xe8;
    patch_rel32(&mut code, 0x11, ELF_TEXT_VA + 0x15, ELF_TEXT_VA + 0x20);
    code[0x15] = 0xc3;

    code[0x20] = 0xe8;
    patch_rel32(&mut code, 0x21, ELF_TEXT_VA + 0x25, ELF_TEXT_VA + 0x10);
    code[0x25] = 0xc3;

    let bytes = build_elf64_ro_rw(&[], &[], &code);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, ELF_TEXT_VA + 0x10);
    assert_eq!(s.status, SummaryStatus::Recursive);
    assert_eq!(s.preserved_gprs, 0);
    assert_eq!(s.preserved_xmms, 0);
    assert_eq!(s.clobbered_gprs, 0xffff);
    assert_eq!(s.clobbered_xmms, 0xffff);
    assert!(s.preserved_regs.is_empty());
    assert!(s.modref.unknown_mem_mod);
    assert!(s.modref.unknown_mem_ref);
}

#[test]
fn tail_call_composition_and_store_context_invalidation() {
    // root (+0x00) calls wrapper (+0x10)
    // wrapper (+0x10): jmp leaf (+0x20)
    // leaf (+0x20): mov eax, edi; add eax, 5; ret
    // Note: without a separate symbol/boundary at leaf, Structure may inline leaf
    // into wrapper (yielding AllExitsDefined); both prove exact Gpr(32) return!
    let mut code = vec![0x90u8; 0x30];
    code[0] = 0xe8;
    patch_rel32(&mut code, 1, ELF_TEXT_VA + 5, ELF_TEXT_VA + 0x10);
    code[5] = 0xc3;

    code[0x10] = 0xe9; // jmp rel32 to leaf
    patch_rel32(&mut code, 0x11, ELF_TEXT_VA + 0x15, ELF_TEXT_VA + 0x20);

    code[0x20..0x26].copy_from_slice(&[0x89, 0xf8, 0x83, 0xc0, 0x05, 0xc3]);

    let bytes = build_elf64_ro_rw(&[], &[], &code);
    let img = Image::parse(&bytes).unwrap();

    let fresh = img
        .analyze_interprocedural(Some(Va(ELF_TEXT_VA)), SummaryBudget::default())
        .unwrap();
    let ctx = SummaryContextKey::new(img.sha256(), false).with_options(42, 1);
    let mut store = SummaryStore::with_context(ctx);
    let warm1 = img
        .analyze_interprocedural_with_store(
            Some(Va(ELF_TEXT_VA)),
            SummaryBudget::default(),
            &mut store,
        )
        .unwrap();
    let warm2 = img
        .analyze_interprocedural_with_store(
            Some(Va(ELF_TEXT_VA)),
            SummaryBudget::default(),
            &mut store,
        )
        .unwrap();
    assert_eq!(fresh, warm1);
    assert_eq!(fresh.summaries, warm2.summaries);

    let wrapper = fresh
        .summaries
        .iter()
        .find(|s| s.callee == ELF_TEXT_VA + 0x10)
        .expect("wrapper summary");
    assert_eq!(wrapper.status, SummaryStatus::Verified);
    assert_eq!(wrapper.return_kind, ReturnKind::Gpr { width_bits: 32 });
    assert!(matches!(
        wrapper.return_evidence,
        ReturnEvidenceKind::TailForwarded | ReturnEvidenceKind::AllExitsDefined
    ));
    assert_ne!(wrapper.deps_digest, 0);

    // Changing overlay_revision clears cached summaries cleanly.
    let next_ctx = SummaryContextKey::new(img.sha256(), false).with_options(42, 2);
    assert!(!store.ensure_full_context(next_ctx));
    assert!(store.is_empty());
}

#[test]
fn reads_caller_stack_distinguishes_caller_stack_from_chained_heap_read() {
    // Caller-stack red-zone read: mov eax, [rsp - 8]; ret
    let (bytes1, c1) = call_single_callee(&[0x8b, 0x44, 0x24, 0xf8, 0xc3]);
    let img1 = Image::parse(&bytes1).unwrap();
    let s1 = find_summary(&img1, ELF_TEXT_VA, c1);
    assert_eq!(s1.status, SummaryStatus::Verified);
    assert!(s1.modref.unknown_mem_ref);
    assert!(!s1.modref.unknown_mem_mod);
    assert!(s1.modref.reads_caller_stack);

    // Chained heap/pointer read: mov rdx, [rdi + 0x20]; mov rax, [rdx]; ret
    let (bytes2, c2) = call_single_callee(&[
        0x48, 0x8b, 0x57, 0x20, // mov rdx, [rdi+0x20]
        0x48, 0x8b, 0x02, // mov rax, [rdx]
        0xc3,
    ]);
    let img2 = Image::parse(&bytes2).unwrap();
    let s2 = find_summary(&img2, ELF_TEXT_VA, c2);
    assert_eq!(s2.status, SummaryStatus::Verified);
    assert!(s2.modref.unknown_mem_ref);
    assert!(!s2.modref.unknown_mem_mod);
    assert!(
        !s2.modref.reads_caller_stack,
        "chained heap read must not set reads_caller_stack"
    );
}

#[test]
fn setcc_movzx_ro_table_indirect_call_and_missing_movzx_negative() {
    let target1 = ELF_TEXT_VA + 0x50;
    let target2 = ELF_TEXT_VA + 0x60;
    let mut ro = vec![0u8; 16];
    ro[0..8].copy_from_slice(&target1.to_le_bytes());
    ro[8..16].copy_from_slice(&target2.to_le_bytes());

    let mut code = vec![0x90u8; 0x80];
    // Root 1 (+0x00):
    // test edi, edi
    // sete r11b
    // movzx r11d, r11b
    // lea r10, [rip + ELF_RO_VA]
    // call qword ptr [r10 + r11*8]
    // ret
    code[0x00..0x02].copy_from_slice(&[0x85, 0xff]); // test edi, edi
    code[0x02..0x06].copy_from_slice(&[0x41, 0x0f, 0x94, 0xc3]); // sete r11b
    code[0x06..0x0a].copy_from_slice(&[0x45, 0x0f, 0xb6, 0xdb]); // movzx r11d, r11b
    code[0x0a..0x0d].copy_from_slice(&[0x4c, 0x8d, 0x15]); // lea r10, [rip+disp]
    patch_rel32(&mut code, 0x0d, ELF_TEXT_VA + 0x11, ELF_RO_VA);
    code[0x11..0x15].copy_from_slice(&[0x43, 0xff, 0x14, 0xda]); // call qword ptr [r10 + r11*8]
    code[0x15] = 0xc3;

    // Root 2 (+0x20): missing movzx -> upper bits of r11 unproven -> MUST stay unresolved!
    let r2 = ELF_TEXT_VA + 0x20;
    code[0x20..0x22].copy_from_slice(&[0x85, 0xff]); // test edi, edi
    code[0x22..0x26].copy_from_slice(&[0x41, 0x0f, 0x94, 0xc3]); // sete r11b
    code[0x26..0x29].copy_from_slice(&[0x4c, 0x8d, 0x15]); // lea r10, [rip+disp]
    patch_rel32(&mut code, 0x29, r2 + 13, ELF_RO_VA);
    code[0x2d..0x31].copy_from_slice(&[0x43, 0xff, 0x14, 0xda]); // call qword ptr [r10 + r11*8]
    code[0x31] = 0xc3;

    // target1 (+0x50): mov eax, 10; ret
    code[0x50..0x56].copy_from_slice(&[0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3]);
    // target2 (+0x60): mov eax, 20; ret
    code[0x60..0x66].copy_from_slice(&[0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3]);

    let bytes = build_elf64_ro_rw(&ro, &[], &code);
    let img = Image::parse(&bytes).unwrap();

    let ip1 = img
        .analyze_interprocedural(Some(Va(ELF_TEXT_VA)), SummaryBudget::default())
        .unwrap();
    assert_eq!(ip1.calls.len(), 1);
    assert!(ip1.calls[0].verified);
    assert_eq!(ip1.calls[0].bounded_targets, vec![target1, target2]);

    let ip2 = img
        .analyze_interprocedural(Some(Va(r2)), SummaryBudget::default())
        .unwrap();
    assert_eq!(ip2.calls.len(), 1);
    assert!(!ip2.calls[0].verified);
    assert!(ip2.calls[0].memory_barrier);
}

#[test]
fn output_trial_refines_unconsumed_side_effecting_returns_without_store_pollution() {
    let ro = 1.5f64.to_le_bytes();
    let mut code = vec![0x90u8; 0x90];
    let caller_drop_gpr = ELF_TEXT_VA;
    let caller_use_gpr = ELF_TEXT_VA + 0x10;
    let caller_drop_xmm = ELF_TEXT_VA + 0x20;
    let callee_gpr = ELF_TEXT_VA + 0x40;
    let callee_xmm = ELF_TEXT_VA + 0x60;

    // caller_drop_gpr (+0x00): call callee_gpr; mov eax, [rbx]; ret
    code[0x00] = 0xe8;
    patch_rel32(&mut code, 0x01, caller_drop_gpr + 5, callee_gpr);
    code[0x05..0x08].copy_from_slice(&[0x8b, 0x03, 0xc3]);

    // caller_use_gpr (+0x10): call callee_gpr; add eax, 1; ret
    code[0x10] = 0xe8;
    patch_rel32(&mut code, 0x11, caller_use_gpr + 5, callee_gpr);
    code[0x15..0x19].copy_from_slice(&[0x83, 0xc0, 0x01, 0xc3]);

    // caller_drop_xmm (+0x20): call callee_xmm; mov eax, [rbx]; ret
    code[0x20] = 0xe8;
    patch_rel32(&mut code, 0x21, caller_drop_xmm + 5, callee_xmm);
    code[0x25..0x28].copy_from_slice(&[0x8b, 0x03, 0xc3]);

    // callee_gpr (+0x40): mov [rdi], esi; mov eax, esi; add eax, 0x55; ret
    code[0x40..0x48].copy_from_slice(&[0x89, 0x37, 0x89, 0xf0, 0x83, 0xc0, 0x55, 0xc3]);

    // callee_xmm (+0x60): mov [rdi+4], esi; movsd xmm0, [rip+ELF_RO_VA]; ret
    code[0x60..0x63].copy_from_slice(&[0x89, 0x77, 0x04]);
    code[0x63..0x67].copy_from_slice(&[0xf2, 0x0f, 0x10, 0x05]);
    patch_rel32(&mut code, 0x67, callee_xmm + 11, ELF_RO_VA);
    code[0x6b] = 0xc3;

    let bytes = build_elf64_ro_rw(&ro, &[], &code);
    let img = Image::parse(&bytes).unwrap();
    let mut store = SummaryStore::new(img.sha256(), false);

    // Caller A drops GPR return -> refined to Void locally, rax stays clobbered.
    let rep_a = img
        .analyze_interprocedural_with_store(
            Some(Va(caller_drop_gpr)),
            SummaryBudget::default(),
            &mut store,
        )
        .unwrap();
    let sum_a = rep_a
        .summaries
        .iter()
        .find(|s| s.callee == callee_gpr)
        .unwrap();
    assert_eq!(sum_a.return_kind, ReturnKind::Void);
    assert!(sum_a.return_value.is_none());
    assert!(sum_a.clobbered_regs.iter().any(|r| r == "rax"));
    assert!(rep_a.calls[0].result.is_none());

    // Caller B consumes GPR return -> still sees Gpr(32) from the SAME shared store!
    let rep_b = img
        .analyze_interprocedural_with_store(
            Some(Va(caller_use_gpr)),
            SummaryBudget::default(),
            &mut store,
        )
        .unwrap();
    let sum_b = rep_b
        .summaries
        .iter()
        .find(|s| s.callee == callee_gpr)
        .unwrap();
    assert_eq!(sum_b.return_kind, ReturnKind::Gpr { width_bits: 32 });
    assert!(sum_b.return_value.is_some());
    assert!(rep_b.calls[0].result.is_some());

    // Caller C drops XMM return -> refined to Void locally, xmm0 stays clobbered.
    let rep_c = img
        .analyze_interprocedural_with_store(
            Some(Va(caller_drop_xmm)),
            SummaryBudget::default(),
            &mut store,
        )
        .unwrap();
    let sum_c = rep_c
        .summaries
        .iter()
        .find(|s| s.callee == callee_xmm)
        .unwrap();
    assert_eq!(sum_c.return_kind, ReturnKind::Void);
    assert!(sum_c.return_value.is_none());
    assert!(sum_c.clobbered_regs.iter().any(|r| r == "xmm0"));
    assert!(rep_c.calls[0].result.is_none());
}

#[test]
fn pointer_return_inspected_via_mem_compare_is_not_misclassified_as_void() {
    // mov rax, [rdi + 0x18]; cmp byte ptr [rax + 9], 0x44; jne +2; ret; add rax, 0x10; ret
    let (bytes, callee) = call_single_callee(&[
        0x48, 0x8b, 0x47, 0x18, // mov rax, [rdi + 0x18]
        0x80, 0x78, 0x09, 0x44, // cmp byte ptr [rax + 9], 0x44
        0x75, 0x01, // jne +1 (to add rax, 0x10)
        0xc3, // ret
        0x48, 0x83, 0xc0, 0x10, // add rax, 0x10
        0xc3, // ret
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    assert_eq!(s.return_kind, ReturnKind::Gpr { width_bits: 64 });
    assert!(s.return_value.is_some());

    // M4: Pure void store (`mov [rdi], esi; ret`) stays Void without caller context.
    let (void_bytes, void_callee) = call_single_callee(&[
        0x89, 0x37, // mov [rdi], esi
        0xc3, // ret
    ]);
    let void_img = Image::parse(&void_bytes).unwrap();
    let void_s = find_summary(&void_img, ELF_TEXT_VA, void_callee);
    assert_eq!(void_s.status, SummaryStatus::Verified);
    assert_eq!(void_s.return_kind, ReturnKind::Void);
    assert!(void_s.return_value.is_none());

    // Stored-value `*p = v; return v;` (`mov rax, [rdi]; mov [rsi], rax; ret`)
    // keeps `Gpr(64)` when caller uses `rax` and becomes `Void` only in a caller
    // that discards `rax`.
    let (sv_bytes, sv_callee) = call_single_callee(&[
        0x48, 0x8b, 0x07, // mov rax, [rdi]
        0x48, 0x89, 0x06, // mov [rsi], rax
        0xc3, // ret
    ]);
    let sv_img = Image::parse(&sv_bytes).unwrap();
    let sv_s = find_summary(&sv_img, ELF_TEXT_VA, sv_callee);
    assert_eq!(sv_s.status, SummaryStatus::Verified);
    assert_eq!(sv_s.return_kind, ReturnKind::Gpr { width_bits: 64 });
    assert!(sv_s.return_value.is_some());
}

#[test]
fn self_sbb_after_defined_cf_does_not_fabricate_input() {
    // cmp esi, 1; sbb eax, eax; ret  (computes -CF independent of prior eax)
    let (bytes, callee) = call_single_callee(&[
        0x83, 0xfe, 0x01, // cmp esi, 1
        0x19, 0xc0, // sbb eax, eax
        0xc3, // ret
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    let input_names: Vec<&str> = s.inputs.iter().map(|i| i.register.as_str()).collect();
    assert_eq!(input_names, vec!["rsi"]);
    assert_eq!(s.return_kind, ReturnKind::Gpr { width_bits: 32 });
    assert!(s.return_value.is_some());
}

#[test]
fn m2_indirect_rejects_partial_lane_bounds_and_unguarded_jump_pred() {
    let t1 = ELF_TEXT_VA + 0x90;
    let t2 = ELF_TEXT_VA + 0xa0;
    let mut ro = vec![0u8; 16];
    ro[0..8].copy_from_slice(&t1.to_le_bytes());
    ro[8..16].copy_from_slice(&t2.to_le_bytes());

    let mut code = vec![0x90u8; 0xc0];
    // Case A (+0x00): `and dil, 1; lea r10, [rip+ro]; call [r10+rdi*8]; ret` (8-bit mask leaves upper bits!)
    code[0x00..0x04].copy_from_slice(&[0x40, 0x80, 0xe7, 0x01]); // and dil, 1
    code[0x04..0x07].copy_from_slice(&[0x4c, 0x8d, 0x15]);
    patch_rel32(&mut code, 0x07, ELF_TEXT_VA + 0x0b, ELF_RO_VA);
    code[0x0b..0x0f].copy_from_slice(&[0x41, 0xff, 0x14, 0xfa]); // call [r10 + rdi*8]
    code[0x0f] = 0xc3;

    // Case B (+0x20): `xor al, al; lea r10, [rip+ro]; call [r10+rax*8]; ret`
    let r_b = ELF_TEXT_VA + 0x20;
    code[0x20..0x22].copy_from_slice(&[0x30, 0xc0]); // xor al, al
    code[0x22..0x25].copy_from_slice(&[0x4c, 0x8d, 0x15]);
    patch_rel32(&mut code, 0x25, r_b + 9, ELF_RO_VA);
    code[0x29..0x2e].copy_from_slice(&[0x41, 0xff, 0x14, 0xc2, 0xc3]); // call [r10+rax*8]; ret

    // Case C (+0x40): `test edi, edi; sete ah; movzx eax, ah; lea r10, [rip+ro]; call [r10+rax*8]; ret`
    let r_c = ELF_TEXT_VA + 0x40;
    code[0x40..0x42].copy_from_slice(&[0x85, 0xff]); // test edi, edi
    code[0x42..0x45].copy_from_slice(&[0x0f, 0x94, 0xc4]); // sete ah
    code[0x45..0x48].copy_from_slice(&[0x0f, 0xb6, 0xc4]); // movzx eax, ah
    code[0x48..0x4b].copy_from_slice(&[0x4c, 0x8d, 0x15]);
    patch_rel32(&mut code, 0x4b, r_c + 15, ELF_RO_VA);
    code[0x4f..0x54].copy_from_slice(&[0x41, 0xff, 0x14, 0xc2, 0xc3]);

    // Case D (+0x60): `cmp rdi, 2; jb call_blk; jmp call_blk; call_blk: lea r10, [rip+ro]; call [r10+rdi*8]; ret`
    // (`call_blk` has BOTH `Taken` and `Jump` predecessors!)
    let r_d = ELF_TEXT_VA + 0x60;
    code[0x60..0x64].copy_from_slice(&[0x48, 0x83, 0xff, 0x02]); // cmp rdi, 2
    code[0x64..0x66].copy_from_slice(&[0x72, 0x02]); // jb +2 -> +0x68
    code[0x66..0x68].copy_from_slice(&[0xeb, 0x00]); // jmp +0 -> +0x68
    code[0x68..0x6b].copy_from_slice(&[0x4c, 0x8d, 0x15]);
    patch_rel32(&mut code, 0x6b, r_d + 15, ELF_RO_VA);
    code[0x6f..0x73].copy_from_slice(&[0x41, 0xff, 0x14, 0xfa]); // call [r10 + rdi*8]
    code[0x73] = 0xc3;

    // t1 (+0x90) & t2 (+0xa0)
    code[0x90..0x96].copy_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    code[0xa0..0xa6].copy_from_slice(&[0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);

    let bytes = build_elf64_ro_rw(&ro, &[], &code);
    let img = Image::parse(&bytes).unwrap();
    for (name, root) in [
        ("and_dil", ELF_TEXT_VA),
        ("xor_al_al", r_b),
        ("sete_ah", r_c),
        ("jump_pred", r_d),
    ] {
        let ip = img
            .analyze_interprocedural(Some(Va(root)), SummaryBudget::default())
            .unwrap();
        assert_eq!(ip.calls.len(), 1, "{name}");
        assert!(!ip.calls[0].verified, "{name} must stay unverified");
        assert!(
            ip.calls[0].memory_barrier,
            "{name} must keep memory barrier"
        );
    }
}

#[test]
fn m3_partial_8bit_sbb_and_xor_retain_live_in_rax() {
    // cmp esi, 1; sbb al, al; add eax, 1; ret -> rax MUST remain an input!
    let (bytes, callee) = call_single_callee(&[
        0x83, 0xfe, 0x01, // cmp esi, 1
        0x18, 0xc0, // sbb al, al
        0x83, 0xc0, 0x01, // add eax, 1
        0xc3,
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    assert!(
        s.inputs.iter().any(|i| i.register == "rax"),
        "8-bit sbb al, al preserves upper bits of rax: {:?}",
        s.inputs
    );
    assert_eq!(s.return_kind, ReturnKind::Gpr { width_bits: 32 });

    // xor al, al; ret -> rax MUST remain an input AND return_kind stays Unresolved!
    let (bytes2, callee2) = call_single_callee(&[0x30, 0xc0, 0xc3]);
    let img2 = Image::parse(&bytes2).unwrap();
    let s2 = find_summary(&img2, ELF_TEXT_VA, callee2);
    assert!(
        s2.inputs.iter().any(|i| i.register == "rax"),
        "8-bit xor al, al must retain live-in rax: {:?}",
        s2.inputs
    );
    assert_eq!(s2.return_kind, ReturnKind::Unresolved);
    assert!(s2.return_value.is_none());
}

#[test]
fn m5_rbp_frame_read_sets_reads_caller_stack() {
    // push rbp; mov rbp, rsp; mov eax, [rbp + 16]; pop rbp; ret
    let (bytes, callee) = call_single_callee(&[
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x8b, 0x45, 0x10, // mov eax, [rbp + 16]
        0x5d, // pop rbp
        0xc3, // ret
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(s.status, SummaryStatus::Verified);
    assert!(s.modref.reads_caller_stack);
    assert!(s.modref.unknown_mem_ref);
}

#[test]
fn m6_add_rsp_invalidates_saved_slots_below_new_top() {
    // sub rsp, 0x10; mov [rsp], rbx; add rsp, 0x10; push rax; mov rbx, [rsp-8]; ret
    // Simpler: sub rsp, 0x10; mov [rsp], rbx; add rsp, 0x10; sub rsp, 0x10; mov rbx, [rsp]; add rsp, 0x10; ret
    let (bytes, callee) = call_single_callee(&[
        0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
        0x48, 0x89, 0x1c, 0x24, // mov [rsp], rbx  (saved at entry_off = -16)
        0x48, 0x83, 0xc4, 0x10, // add rsp, 0x10   (must invalidate -16!)
        0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
        0x48, 0x8b, 0x1c, 0x24, // mov rbx, [rsp]  (NOT a valid restore!)
        0x48, 0x83, 0xc4, 0x10, // add rsp, 0x10
        0xc3,
    ]);
    let img = Image::parse(&bytes).unwrap();
    let s = find_summary(&img, ELF_TEXT_VA, callee);
    assert_eq!(
        s.preserved_gprs & (1 << 3),
        0,
        "add rsp, 16 must invalidate saved_slots[-16] so rbx is not preserved"
    );
}
