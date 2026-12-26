//! R4.18.15 focused tests for fixed-offset stack Memory SSA, per-object escape
//! tracking, new core stack IR ops (`StackAddr`, `StoreImm64`, `StackLoadBarrier`),
//! overlap/diamond/loop/unknown-SP soundness, and `verify_sources_with_budget`
//! tamper rejection.

use revium_analysis::Image;
use revium_analysis::semantics::{
    ANALYSIS_VERSION, Flow, FlowBudget, MemoryBarrierKind, MemoryUseStatus, MemoryVersionKind, Op,
    Report, StackObjectStatus,
};
use revium_core::{SliceSource, Va};

const ELF_TEXT_VA: u64 = 0x401000;
const PE_TEXT_VA: u64 = 0x1_4000_1000;

fn elf64(text: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x2000];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&ELF_TEXT_VA.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    let o = 64;
    buf[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[o + 4..o + 8].copy_from_slice(&5u32.to_le_bytes());
    buf[o + 8..o + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[o + 16..o + 24].copy_from_slice(&ELF_TEXT_VA.to_le_bytes());
    buf[o + 24..o + 32].copy_from_slice(&ELF_TEXT_VA.to_le_bytes());
    buf[o + 32..o + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[o + 40..o + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[0x1000..0x1000 + text.len()].copy_from_slice(text);
    buf
}

fn pe64(text: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x800];
    let pe_off = 0x80usize;
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    buf[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes());
    buf[pe_off + 20..pe_off + 22].copy_from_slice(&0xf0u16.to_le_bytes());
    buf[pe_off + 22..pe_off + 24].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = pe_off + 24;
    buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes());
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sec = opt + 0xf0;
    buf[sec..sec + 5].copy_from_slice(b".text");
    buf[sec + 8..sec + 12].copy_from_slice(&(text.len() as u32).to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    buf[0x200..0x200 + text.len()].copy_from_slice(text);
    buf
}

fn patch_rel32(code: &mut [u8], imm_off: usize, next_ip: usize, target: usize) {
    let rel = (target as isize - next_ip as isize) as i32;
    code[imm_off..imm_off + 4].copy_from_slice(&rel.to_le_bytes());
}

fn explain_verified(bytes: &[u8], start: u64) -> Report {
    let image = Image::parse(bytes).expect("parse");
    let report = image.explain(Some(Va(start))).expect("explain");
    report
        .verify_sources_with_budget(&SliceSource(bytes), FlowBudget::default())
        .expect("verify_sources_with_budget");
    report
}

fn find_obj(
    sm: &revium_analysis::semantics::StackMemoryReport,
    start: i32,
) -> &revium_analysis::semantics::StackObject {
    sm.objects
        .iter()
        .find(|o| o.start == start)
        .unwrap_or_else(|| panic!("missing object at {start:+}, got: {:?}", sm.objects))
}

#[test]
fn analysis_version_bumped_to_23() {
    assert_eq!(ANALYSIS_VERSION, 23);
}

#[test]
fn disjoint_lower_spill_survives_higher_lea_and_call_elf_and_pe() {
    // Shape of lua str_len (0x421dc0):
    //   sub rsp, 0x28          (48 83 ec 28)   sp = -0x28
    //   mov [rsp+0x08], rdi    (48 89 7c 24 08)  -> [-0x20, -0x18) DISJOINT non-escaped
    //   mov [rsp+0x10], rdx    (48 89 54 24 10)  -> [-0x18, -0x10) ESCAPED
    //   lea rdx, [rsp+0x10]    (48 8d 54 24 10)  -> EscapeLea at -0x18
    //   call callee            (e8 xx xx xx xx)
    //   mov rsi, [rsp+0x10]    (48 8b 74 24 10)  -> post-call read of escaped (StackLoadBarrier / Clobbered!)
    //   mov rax, [rsp+0x08]    (48 8b 44 24 08)  -> post-call read of disjoint (Reload / Resolved!)
    //   add rsp, 0x28          (48 83 c4 28)
    //   ret                    (c3)
    // callee at +0x40: mov dword ptr [rdx], 42; ret
    let mut code = vec![
        0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10, 0x48,
        0x8d, 0x54, 0x24, 0x10, 0xe8, 0x00, 0x00, 0x00, 0x00, // call at +19, next_ip = +24
        0x48, 0x8b, 0x74, 0x24, 0x10, // +24
        0x48, 0x8b, 0x44, 0x24, 0x08, // +29
        0x48, 0x83, 0xc4, 0x28, // +34
        0xc3, // +38
    ];
    code.resize(0x40, 0x90);
    // callee writes to [rdx] (non-pure!)
    code.extend_from_slice(&[0xc7, 0x02, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
    patch_rel32(&mut code, 20, 24, 0x40);

    // ELF64 check
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let Flow::Ready(ref prog) = rep.flow else {
        panic!("expected ELF Flow::Ready, got {:?}", rep.flow);
    };
    let mut saw_addr = false;
    let mut saw_barrier_load = false;
    let mut saw_disjoint_reload = false;
    for n in &prog.nodes {
        for a in &n.body {
            match a.expr {
                Op::StackAddr { offset: -0x18 } => saw_addr = true,
                Op::StackLoadBarrier { offset: -0x18, .. } => saw_barrier_load = true,
                Op::Reload { offset: -0x20, .. } => saw_disjoint_reload = true,
                _ => {}
            }
        }
    }
    assert!(saw_addr, "expected Op::StackAddr(-0x18) in ELF Flow::Ready");
    assert!(
        saw_barrier_load,
        "expected Op::StackLoadBarrier(-0x18) for post-call escaped slot"
    );
    assert!(
        saw_disjoint_reload,
        "expected Op::Reload(-0x20) surviving higher escape + call"
    );

    let sm = rep.stack_memory.as_ref().expect("stack_memory present");
    assert_eq!(sm.abi, "sysv_amd64");
    assert!(sm.frame_balanced);
    assert!(!sm.escaped_all);
    assert_eq!(sm.escaped_min_offset, Some(-0x18));

    let lower = find_obj(sm, -0x20);
    assert!(lower.survives_barriers);
    assert_eq!(lower.provenance, "disjoint_below_escaped_object");
    assert!(matches!(
        lower.status,
        StackObjectStatus::LocalPromoted | StackObjectStatus::LocalTracked
    ));
    let lower_use = sm
        .uses
        .iter()
        .find(|u| u.offset == -0x20)
        .expect("lower use");
    assert_eq!(lower_use.status, MemoryUseStatus::Resolved);

    let escaped = find_obj(sm, -0x18);
    assert_eq!(escaped.status, StackObjectStatus::Escaped);
    assert_eq!(escaped.provenance, "escaped_via_lea");
    assert!(!escaped.survives_barriers);
    let esc_use = sm
        .uses
        .iter()
        .find(|u| u.offset == -0x18)
        .expect("escaped use");
    assert_eq!(esc_use.status, MemoryUseStatus::Clobbered);

    // PE32+ check (Win64 with shadow space >= 0x20 below locals)
    let mut pe_code = vec![
        0x48, 0x83, 0xec, 0x38, // sp = -0x38
        0x48, 0x89, 0x4c, 0x24, 0x20, // [-0x18, -0x10) DISJOINT
        0x48, 0x89, 0x54, 0x24, 0x28, // [-0x10, -0x08) ESCAPED
        0x48, 0x8d, 0x54, 0x24, 0x28, // EscapeLea at -0x10
        0xe8, 0x00, 0x00, 0x00, 0x00, // call at +19, next_ip = +24
        0x48, 0x8b, 0x54, 0x24, 0x28, // post-call read escaped
        0x48, 0x8b, 0x44, 0x24, 0x20, // post-call read disjoint
        0x48, 0x83, 0xc4, 0x38, 0xc3,
    ];
    pe_code.resize(0x40, 0x90);
    pe_code.extend_from_slice(&[0xc7, 0x02, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
    patch_rel32(&mut pe_code, 20, 24, 0x40);
    let pe = pe64(&pe_code);
    let pe_rep = explain_verified(&pe, PE_TEXT_VA);
    let pe_sm = pe_rep.stack_memory.as_ref().expect("PE stack_memory");
    assert_eq!(pe_sm.abi, "win64");
    assert!(pe_sm.frame_balanced);
    assert!(!pe_sm.escaped_all);
    assert_eq!(pe_sm.escaped_min_offset, Some(-0x10));
    assert!(find_obj(pe_sm, -0x18).survives_barriers);
    assert_eq!(
        find_obj(pe_sm, -0x18).provenance,
        "disjoint_below_escaped_object"
    );
    assert_eq!(find_obj(pe_sm, -0x10).status, StackObjectStatus::Escaped);
}

#[test]
fn rbp_frame_escape_and_disjoint_spill() {
    // push rbp; mov rbp, rsp; sub rsp, 0x20  (bp = -8, sp = -0x28)
    // mov [rbp-0x10], rdi   -> [-0x18, -0x10) DISJOINT
    // mov [rbp-0x08], rsi   -> [-0x10, -0x08) ESCAPED
    // lea rsi, [rbp-0x08]   -> EscapeLea at -0x10
    // call callee
    // mov rax, [rbp-0x10]   -> Resolved, survives
    // add rsp, 0x20; pop rbp; ret
    let mut code = vec![
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
        0x48, 0x89, 0x7d, 0xf0, // mov [rbp-0x10], rdi
        0x48, 0x89, 0x75, 0xf8, // mov [rbp-0x08], rsi
        0x48, 0x8d, 0x75, 0xf8, // lea rsi, [rbp-0x08]
        0xe8, 0x00, 0x00, 0x00, 0x00, // call at +20, next = +25
        0x48, 0x8b, 0x45, 0xf0, // mov rax, [rbp-0x10]
        0x48, 0x83, 0xc4, 0x20, 0x5d, 0xc3,
    ];
    code.resize(0x40, 0x90);
    code.extend_from_slice(&[0xc7, 0x06, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    patch_rel32(&mut code, 21, 25, 0x40);
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    assert!(sm.frame_balanced);
    assert!(!sm.escaped_all);
    assert_eq!(sm.escaped_min_offset, Some(-0x10));
    assert!(find_obj(sm, -0x18).survives_barriers);
    assert_eq!(
        find_obj(sm, -0x18).provenance,
        "disjoint_below_escaped_object"
    );
    assert_eq!(find_obj(sm, -0x10).status, StackObjectStatus::Escaped);
}

#[test]
fn store_imm64_sign_extends_negative_immediate() {
    // sub rsp, 0x10
    // mov qword ptr [rsp+0x08], -5   (48 c7 44 24 08 fb ff ff ff)
    // mov rax, [rsp+0x08]
    // add rsp, 0x10; ret
    let code = vec![
        0x48, 0x83, 0xec, 0x10, 0x48, 0xc7, 0x44, 0x24, 0x08, 0xfb, 0xff, 0xff, 0xff, 0x48, 0x8b,
        0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x10, 0xc3,
    ];
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let Flow::Ready(ref prog) = rep.flow else {
        panic!("expected Flow::Ready, got {:?}", rep.flow);
    };
    let mut saw_store_neg5 = false;
    for n in &prog.nodes {
        for a in &n.body {
            if let Op::StoreImm64 {
                offset: -8,
                value: -5,
            } = a.expr
            {
                saw_store_neg5 = true;
            }
        }
    }
    assert!(
        saw_store_neg5,
        "expected Op::StoreImm64 {{ offset: -8, value: -5 }}"
    );
}

#[test]
fn adjacent_struct_fields_both_escaped_by_base_lea() {
    // Shape of luaK_int TValue:
    //   sub rsp, 0x28
    //   mov [rsp+0x00], rdi      // [-0x28, -0x20) disjoint below
    //   mov [rsp+0x10], rdx      // [-0x18, -0x10) struct value field
    //   mov byte [rsp+0x18], 3   // [-0x10, -0x0f) adjacent tag byte
    //   lea rdx, [rsp+0x10]      // escapes >= -0x18 (BOTH value and tag!)
    //   call callee
    //   mov rax, [rsp+0x00]      // disjoint survives
    //   movzx eax, byte [rsp+0x18] // adjacent tag is Clobbered!
    //   add rsp, 0x28; ret
    let mut code = vec![
        0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x3c, 0x24, 0x48, 0x89, 0x54, 0x24, 0x10, 0xc6, 0x44,
        0x24, 0x18, 0x03, 0x48, 0x8d, 0x54, 0x24, 0x10, 0xe8, 0x00, 0x00, 0x00,
        0x00, // call at +23, next = +28
        0x48, 0x8b, 0x04, 0x24, 0x0f, 0xb6, 0x44, 0x24, 0x18, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    code.resize(0x40, 0x90);
    code.extend_from_slice(&[0xc6, 0x42, 0x08, 0x09, 0xc3]);
    patch_rel32(&mut code, 24, 28, 0x40);
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    assert!(find_obj(sm, -0x28).survives_barriers);
    assert_eq!(find_obj(sm, -0x18).status, StackObjectStatus::Escaped);
    assert_eq!(find_obj(sm, -0x10).status, StackObjectStatus::Escaped);
    let tag_use = sm
        .uses
        .iter()
        .find(|u| u.offset == -0x10)
        .expect("tag read");
    assert_eq!(tag_use.status, MemoryUseStatus::Clobbered);
}

#[test]
fn partial_overlap_emits_barrier_and_never_resolves() {
    // sub rsp, 0x18
    // mov [rsp+0x08], rdi      // [-0x10, -0x08) 8-byte store
    // mov eax, [rsp+0x08]      // [-0x10, -0x0c) 4-byte overlapping read
    // add rsp, 0x18; ret
    let code = vec![
        0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83,
        0xc4, 0x18, 0xc3,
    ];
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    assert!(
        sm.barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::PartialOverlap)
    );
    assert!(sm.objects.iter().any(|o| o.id == "stack_obj_m10_4"));
    assert!(sm.objects.iter().any(|o| o.id == "stack_obj_m10_8"));
    assert!(
        sm.objects
            .iter()
            .all(|o| o.status == StackObjectStatus::Overlapping)
    );
    let rd = sm
        .uses
        .iter()
        .find(|u| u.width_bits == 32)
        .expect("4B read");
    assert_eq!(rd.status, MemoryUseStatus::PartialOverlap);
}

#[test]
fn diamond_clean_and_dirty_phi_joins() {
    // Clean diamond:
    //   sub rsp, 0x18
    //   test edi, edi
    //   je +7 (else)
    //   mov dword [rsp+8], 1; jmp +5 (join)
    //   else: mov dword [rsp+8], 2
    //   join: mov eax, [rsp+8]; add rsp, 0x18; ret
    let clean = vec![
        0x48, 0x83, 0xec, 0x18, 0x85, 0xff, 0x74, 0x0a, 0xc7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00,
        0x00, 0xeb, 0x08, 0xc7, 0x44, 0x24, 0x08, 0x02, 0x00, 0x00, 0x00, 0x8b, 0x44, 0x24, 0x08,
        0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    let rep_clean = explain_verified(&elf64(&clean), ELF_TEXT_VA);
    let sm_c = rep_clean.stack_memory.as_ref().expect("clean stack_memory");
    assert!(
        sm_c.versions
            .iter()
            .any(|v| v.kind == MemoryVersionKind::Phi && !v.has_clobber_incoming)
    );
    let u_c = sm_c.uses.first().expect("join read");
    assert_eq!(u_c.status, MemoryUseStatus::Resolved);

    // Dirty diamond: one arm escapes + calls, other arm stores 2
    let mut dirty = vec![
        0x48, 0x83, 0xec, 0x18, // +0
        0x85, 0xff, // +4
        0x74, 0x0c, // +6 -> +20 (else)
        0x48, 0x8d, 0x54, 0x24, 0x08, // +8: lea rdx, [rsp+8]
        0xe8, 0x00, 0x00, 0x00, 0x00, // +13: call callee (next=+18)
        0xeb, 0x08, // +18 -> +28 (join)
        0xc7, 0x44, 0x24, 0x08, 0x02, 0x00, 0x00, 0x00, // +20: else
        0x8b, 0x44, 0x24, 0x08, // +28: join read
        0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    dirty.resize(0x40, 0x90);
    dirty.extend_from_slice(&[0xc7, 0x02, 0x07, 0x00, 0x00, 0x00, 0xc3]);
    patch_rel32(&mut dirty, 14, 18, 0x40);
    let rep_dirty = explain_verified(&elf64(&dirty), ELF_TEXT_VA);
    let sm_d = rep_dirty.stack_memory.as_ref().expect("dirty stack_memory");
    assert!(
        sm_d.versions
            .iter()
            .any(|v| v.kind == MemoryVersionKind::Phi && v.has_clobber_incoming)
    );
    let u_d = sm_d.uses.first().expect("dirty join read");
    assert_eq!(u_d.status, MemoryUseStatus::Clobbered);
}

#[test]
fn escape_sp_copy_unknown_index_and_unknown_sp_invalidate_all() {
    // 1. mov rsi, rsp -> EscapeSpCopy
    let sp_copy = vec![
        0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x89,
        0xe6, // mov rsi, rsp
        0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    let sm_sp = explain_verified(&elf64(&sp_copy), ELF_TEXT_VA)
        .stack_memory
        .expect("sp_copy stack_memory");
    assert!(sm_sp.escaped_all);
    assert!(
        sm_sp
            .barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::EscapeSpCopy)
    );
    assert!(sm_sp.objects.iter().all(|o| !o.survives_barriers));

    // 2. Indexed stack write: mov [rsp+rax*1+0x8], ecx -> UnknownIndex
    let idx_wr = vec![
        0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x89, 0x4c, 0x04,
        0x08, // mov [rsp+rax+8], ecx
        0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    let sm_idx = explain_verified(&elf64(&idx_wr), ELF_TEXT_VA)
        .stack_memory
        .expect("idx stack_memory");
    assert!(sm_idx.escaped_all);
    assert!(
        sm_idx
            .barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::UnknownIndex)
    );
    assert!(sm_idx.objects.iter().all(|o| !o.survives_barriers));

    // 3. Unbalanced SP: sub rsp, rax -> UnknownSp
    let dyn_sp = vec![
        0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x29,
        0xc4, // sub rsp, rax
        0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    let sm_dyn = explain_verified(&elf64(&dyn_sp), ELF_TEXT_VA)
        .stack_memory
        .expect("dyn_sp stack_memory");
    assert!(!sm_dyn.frame_balanced);
    assert!(
        sm_dyn
            .barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::UnknownSp)
    );
    assert!(sm_dyn.objects.iter().all(|o| !o.survives_barriers));
}

#[test]
fn verify_sources_rejects_tampered_stack_memory_report() {
    let code = vec![
        0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x8b, 0x44, 0x24, 0x08, 0x48,
        0x83, 0xc4, 0x10, 0xc3,
    ];
    let elf = elf64(&code);
    let mut rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_mut().expect("stack_memory");
    sm.escaped_all = true;
    assert!(
        rep.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "tampered stack_memory.escaped_all must fail verification"
    );

    let mut rep2 = explain_verified(&elf, ELF_TEXT_VA);
    rep2.stack_memory = None;
    assert!(
        rep2.verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "dropped stack_memory must fail verification"
    );
}

#[test]
fn pure_verified_leaf_call_preserves_stack_while_writing_callee_clobbers() {
    // sub rsp, 0x28
    // mov [rsp+0x08], rdi      // [-0x20, -0x18) disjoint lower spill
    // mov [rsp+0x10], rdx      // [-0x18, -0x10) escaped object
    // lea rdx, [rsp+0x10]      // EscapeLea at -0x18 (does NOT clobber by itself)
    // call pure_leaf           // pure reg-only leaf -> NO UnknownCall barrier!
    // mov r8, [rsp+0x10]       // read after pure_leaf -> STILL Resolved!
    // call writer              // writes [rdx] -> UnknownCall barrier!
    // mov rsi, [rsp+0x10]      // read after writer -> Clobbered!
    // mov rax, [rsp+0x08]      // disjoint lower -> STILL Resolved & survives!
    // add rsp, 0x28; ret
    let mut code = vec![
        0x48, 0x83, 0xec, 0x28, // +0
        0x48, 0x89, 0x7c, 0x24, 0x08, // +4
        0x48, 0x89, 0x54, 0x24, 0x10, // +9
        0x48, 0x8d, 0x54, 0x24, 0x10, // +14
        0xe8, 0x00, 0x00, 0x00, 0x00, // +19: call pure_leaf (next=+24)
        0x4c, 0x8b, 0x44, 0x24, 0x10, // +24: read escaped after pure_leaf
        0xe8, 0x00, 0x00, 0x00, 0x00, // +29: call writer (next=+34)
        0x48, 0x8b, 0x74, 0x24, 0x10, // +34: read escaped after writer
        0x48, 0x8b, 0x44, 0x24, 0x08, // +39: read disjoint lower
        0x48, 0x83, 0xc4, 0x28, // +44
        0xc3, // +48
    ];
    code.resize(0x40, 0x90);
    // pure_leaf at +0x40: mov eax, edi; add eax, 7; ret
    code.extend_from_slice(&[0x89, 0xf8, 0x83, 0xc0, 0x07, 0xc3]);
    code.resize(0x60, 0x90);
    // writer at +0x60: mov dword ptr [rdx], 42; ret
    code.extend_from_slice(&[0xc7, 0x02, 0x2a, 0x00, 0x00, 0x00, 0xc3]);
    patch_rel32(&mut code, 20, 24, 0x40);
    patch_rel32(&mut code, 30, 34, 0x60);

    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");

    let pure_call_va = ELF_TEXT_VA + 19;
    let writer_call_va = ELF_TEXT_VA + 29;
    assert!(
        !sm.barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::UnknownCall && b.site == pure_call_va),
        "pure register-only leaf call must not emit UnknownCall barrier: {:?}",
        sm.barriers
    );
    assert!(
        sm.barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::UnknownCall && b.site == writer_call_va),
        "memory-writing callee must emit UnknownCall barrier: {:?}",
        sm.barriers
    );

    let after_pure_use = sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 24)
        .expect("read after pure_leaf");
    assert_eq!(after_pure_use.status, MemoryUseStatus::Resolved);

    let after_writer_use = sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 34)
        .expect("read after writer");
    assert_eq!(after_writer_use.status, MemoryUseStatus::Clobbered);

    let lower_use = sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 39)
        .expect("disjoint lower read");
    assert_eq!(lower_use.status, MemoryUseStatus::Resolved);
    assert!(find_obj(sm, -0x20).survives_barriers);
}

#[test]
fn m1_downward_stack_ptr_arithmetic_escalates_to_escaped_all() {
    // sub rsp, 0x28
    // mov [rsp+0x08], rdi      // [-0x20, -0x18) lower slot
    // lea rax, [rsp+0x10]      // -0x18
    // add rax, -8              // downward arithmetic -> MUST escalate escaped_all!
    // mov rdi, rax
    // call writer
    // mov rax, [rsp+0x08]      // MUST be Clobbered, NEVER Resolved!
    // add rsp, 0x28; ret
    let mut code = vec![
        0x48, 0x83, 0xec, 0x28, // +0
        0x48, 0x89, 0x7c, 0x24, 0x08, // +4
        0x48, 0x8d, 0x44, 0x24, 0x10, // +9
        0x48, 0x83, 0xc0, 0xf8, // +14: add rax, -8
        0x48, 0x89, 0xc7, // +18: mov rdi, rax
        0xe8, 0x00, 0x00, 0x00, 0x00, // +21: call writer (next=+26)
        0x48, 0x8b, 0x44, 0x24, 0x08, // +26: read [rsp+0x08]
        0x48, 0x83, 0xc4, 0x28, // +31
        0xc3, // +35
    ];
    code.resize(0x40, 0x90);
    code.extend_from_slice(&[0xc7, 0x07, 0x09, 0x00, 0x00, 0x00, 0xc3]);
    patch_rel32(&mut code, 22, 26, 0x40);
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    assert!(
        sm.escaped_all,
        "downward add on StackAddr must escalate escaped_all"
    );
    let lower = find_obj(sm, -0x20);
    assert!(!lower.survives_barriers);
    let u = sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 26)
        .expect("lower read");
    assert_eq!(u.status, MemoryUseStatus::Clobbered);
}

#[test]
fn m2_loop_backedge_escape_and_call_clobbers_header_phi() {
    // sub rsp, 0x18
    // mov [rsp+0x08], rdi      // [-0x10, -0x08)
    // loop (+9):
    //   mov rax, [rsp+0x08]    // header read BEFORE escape/call on back-edge!
    //   test esi, esi
    //   je exit (+29)
    //   dec esi
    //   lea rdx, [rsp+0x08]
    //   call writer
    //   jmp loop (+9)
    // exit (+29):
    //   add rsp, 0x18; ret
    let mut code = vec![
        0x48, 0x83, 0xec, 0x18, // +0
        0x48, 0x89, 0x7c, 0x24, 0x08, // +4
        // loop (+9):
        0x48, 0x8b, 0x44, 0x24, 0x08, // +9
        0x85, 0xf6, // +14
        0x74, 0x0e, // +16 -> +32 (exit)
        0xff, 0xce, // +18: dec esi
        0x48, 0x8d, 0x54, 0x24, 0x08, // +20: lea rdx, [rsp+0x08]
        0xe8, 0x00, 0x00, 0x00, 0x00, // +25: call writer (next=+30)
        0xeb, 0xe9, // +30 -> +9 (loop)
        // exit (+32):
        0x48, 0x83, 0xc4, 0x18, // +32
        0xc3, // +36
    ];
    code.resize(0x40, 0x90);
    code.extend_from_slice(&[0xc7, 0x02, 0x55, 0x00, 0x00, 0x00, 0xc3]);
    patch_rel32(&mut code, 26, 30, 0x40);
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    assert!(
        sm.versions
            .iter()
            .any(|v| v.kind == MemoryVersionKind::Phi && v.has_clobber_incoming),
        "loop header phi must mark has_clobber_incoming on back-edge clobber: {:?}",
        sm.versions
    );
    let hdr_use = sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 9)
        .expect("header read");
    assert_eq!(hdr_use.status, MemoryUseStatus::Clobbered);
}

#[test]
fn m3_program_validate_rejects_forged_stack_load_barrier_and_post_escape_write_reload() {
    use revium_analysis::semantics::Program;

    // Case A: StackLoadBarrier referencing a VerifiedSummary call must be rejected.
    let forged_verified_json = serde_json::json!({
        "nodes": [{
            "start": 0x401000,
            "dominators": [0x401000],
            "phis": [],
            "body": [
                {
                    "output": { "id": 0, "ty": "Address64", "slot": 0 },
                    "source": { "va": 0x401000, "file": 0x1000, "len": 4 },
                    "expr": { "StackAddr": { "offset": -8 } }
                },
                {
                    "output": { "id": 1, "ty": "Wide64", "slot": 0 },
                    "source": { "va": 0x401004, "file": 0x1004, "len": 5 },
                    "expr": {
                        "AbiCall": {
                            "target": 0x402000,
                            "args": [null, null, null, null, null, null],
                            "arg_count": 0,
                            "wide_args": 0,
                            "wide_return": true,
                            "clobbered_mask": 1,
                            "provenance": "verified_summary"
                        }
                    }
                },
                {
                    "output": { "id": 2, "ty": "Wide64", "slot": 0 },
                    "source": { "va": 0x401009, "file": 0x1009, "len": 4 },
                    "expr": {
                        "StackLoadBarrier": {
                            "offset": -8,
                            "width": "Qword",
                            "barrier": { "Def": 1 }
                        }
                    }
                }
            ],
            "exit": { "Return": { "Def": 2 } },
            "end": { "va": 0x40100d, "file": 0x100d, "len": 1 }
        }]
    });
    let forged_verified: Program =
        serde_json::from_value(forged_verified_json).expect("deserialize forged_verified");
    assert!(
        forged_verified.validate().is_err(),
        "StackLoadBarrier referencing VerifiedSummary call must fail Program::validate"
    );

    // Case B: Reload of escaped slot after WriteField64 indirect store must be rejected.
    let forged_reload_json = serde_json::json!({
        "nodes": [{
            "start": 0x401000,
            "dominators": [0x401000],
            "phis": [],
            "body": [
                {
                    "output": { "id": 0, "ty": "Wide64", "slot": 137 },
                    "source": { "va": 0x401000, "file": 0x1000, "len": 4 },
                    "expr": { "Store64": { "offset": -8, "source": { "Input": 7 } } }
                },
                {
                    "output": { "id": 1, "ty": "Address64", "slot": 0 },
                    "source": { "va": 0x401004, "file": 0x1004, "len": 4 },
                    "expr": { "StackAddr": { "offset": -8 } }
                },
                {
                    "output": { "id": 2, "ty": "Wide64", "slot": 142 },
                    "source": { "va": 0x401008, "file": 0x1008, "len": 4 },
                    "expr": {
                        "WriteField64": {
                            "base": { "Def": 1 },
                            "offset": 0,
                            "source": { "Input": 6 }
                        }
                    }
                },
                {
                    "output": { "id": 3, "ty": "Wide64", "slot": 0 },
                    "source": { "va": 0x40100c, "file": 0x100c, "len": 4 },
                    "expr": {
                        "Reload": {
                            "offset": -8,
                            "base": -8,
                            "source": { "Def": 0 },
                            "width": "Qword"
                        }
                    }
                }
            ],
            "exit": { "Return": { "Def": 3 } },
            "end": { "va": 0x401010, "file": 0x1010, "len": 1 }
        }]
    });
    let forged_reload: Program =
        serde_json::from_value(forged_reload_json).expect("deserialize forged_reload");
    assert!(
        forged_reload.validate().is_err(),
        "Reload after escaped WriteField64 must fail Program::validate"
    );
}

#[test]
fn m4_leaf_self_escape_indirect_store_does_not_forward_stale_value() {
    // Leaf function (SysV red zone):
    //   mov [rsp-8], rdi
    //   lea rax, [rsp-8]
    //   mov [rax], rsi
    //   mov rax, [rsp-8]
    //   ret
    let code = vec![
        0x48, 0x89, 0x7c, 0x24, 0xf8, 0x48, 0x8d, 0x44, 0x24, 0xf8, 0x48, 0x89, 0x30, 0x48, 0x8b,
        0x44, 0x24, 0xf8, 0xc3,
    ];
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    let rd = sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 13)
        .expect("read after indirect store");
    assert_eq!(rd.status, MemoryUseStatus::Clobbered);
    assert!(
        !matches!(rep.flow, Flow::Ready(_)),
        "leaf function with indirect store to escaped stack slot must not falsely forward stale rdi"
    );
}

#[test]
fn m5_wide_avx_stack_write_emits_barrier_and_invalidates_overlapped_object() {
    // sub rsp, 0x28
    // mov [rsp+0x08], rdi         // [-0x20, -0x18)
    // vmovdqu ymmword [rsp], ymm0 // c5 fe 7f 04 24 -> 32B write [-0x28, -0x08) overlapping [-0x20, -0x18)!
    // mov rax, [rsp+0x08]         // MUST NOT be Resolved!
    // add rsp, 0x28; ret
    let code = vec![
        0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x7c, 0x24, 0x08, 0xc5, 0xfe, 0x7f, 0x04, 0x24, 0x48,
        0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    assert!(
        sm.barriers.iter().any(|b| b.site == ELF_TEXT_VA + 9),
        "32-byte AVX stack write must emit a barrier: {:?}",
        sm.barriers
    );
    let obj = find_obj(sm, -0x20);
    assert!(!obj.survives_barriers);
    let u = sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 14)
        .expect("read after vmovdqu");
    assert_ne!(u.status, MemoryUseStatus::Resolved);
}

#[test]
fn m6_zero_barrier_clean_function_has_survives_barriers_true() {
    let code = vec![
        0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x8b, 0x44, 0x24, 0x08, 0x48,
        0x83, 0xc4, 0x10, 0xc3,
    ];
    let elf = elf64(&code);
    let rep = explain_verified(&elf, ELF_TEXT_VA);
    let sm = rep.stack_memory.as_ref().expect("stack_memory");
    assert!(sm.barriers.is_empty());
    let obj = find_obj(sm, -0x08);
    assert!(
        obj.survives_barriers,
        "clean zero-barrier local object must have survives_barriers == true"
    );
}

#[test]
fn stack_load_clears_ptr_taint_and_stack_store_of_tainted_ptr_escalates() {
    // Part 1 (g5.elf.ind_after_esc shape):
    //   sub rsp, 0x18              (sp = -0x18)
    //   mov [rsp+0x08], rdi        ([-0x10, -0x08) disjoint lower)
    //   mov [rsp+0x10], rdx        ([-0x08,  0x00) escaped)
    //   lea rax, [rsp+0x10]        (RAX = Fixed(-8))
    //   mov [rax], rsi             (IndirectStore invalidates >= -8, keeps -0x10)
    //   mov rax, [rsp+0x08]        (MUST clear RAX taint before continue!)
    //   add rax, rcx               (MUST NOT trigger EscapeSpCopy!)
    //   add rsp, 0x18; ret
    let ok_code = vec![
        0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10, 0x48,
        0x8d, 0x44, 0x24, 0x10, 0x48, 0x89, 0x30, 0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x01, 0xc8,
        0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    let ok_sm = explain_verified(&elf64(&ok_code), ELF_TEXT_VA)
        .stack_memory
        .expect("stack_memory");
    assert!(
        !ok_sm.escaped_all,
        "reloaded RAX must not retain stale stack-pointer taint"
    );
    assert!(
        !ok_sm
            .barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::EscapeSpCopy),
        "unexpected EscapeSpCopy barrier: {:?}",
        ok_sm.barriers
    );
    assert!(find_obj(&ok_sm, -0x10).survives_barriers);
    let rd = ok_sm
        .uses
        .iter()
        .find(|u| u.site == ELF_TEXT_VA + 22)
        .expect("disjoint reload");
    assert_eq!(rd.status, MemoryUseStatus::Resolved);

    // Part 2: storing a tainted stack pointer into a stack slot MUST escalate escaped_all!
    //   sub rsp, 0x18
    //   mov [rsp+0x08], rdi
    //   lea rax, [rsp+0x10]
    //   mov [rsp+0x08], rax        (stores tainted StackAddr into stack slot -> escaped_all!)
    //   add rsp, 0x18; ret
    let esc_code = vec![
        0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x8d, 0x44, 0x24, 0x10, 0x48,
        0x89, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    let esc_sm = explain_verified(&elf64(&esc_code), ELF_TEXT_VA)
        .stack_memory
        .expect("stack_memory");
    assert!(
        esc_sm.escaped_all,
        "storing tainted StackAddr into stack slot must escalate escaped_all"
    );
    assert!(
        esc_sm
            .barriers
            .iter()
            .any(|b| b.kind == MemoryBarrierKind::EscapeSpCopy)
    );
}
