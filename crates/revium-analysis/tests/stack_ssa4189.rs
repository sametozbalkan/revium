//! R4.18.9 focused integration, negative/fail-closed, non-folding, and tamper
//! tests for local stack SSA (`mem2reg`), `rbp` frame normalization, and visible
//! ELF64 GCC `-fstack-protector` stack-canary guard modeling (`fs:[0x28]`).
use revium_analysis::Image;
use revium_analysis::semantics::{Flow, FlowBudget, Op, Report};
use revium_core::{SliceSource, Va};

const TEXT_VA: u64 = 0x401000;
const PLT_VA: u64 = 0x401800;
const GOT_VA: u64 = 0x403000;

/// Minimal valid ELF64 x86-64 image with a single executable PT_LOAD segment
/// containing `text` at `TEXT_VA`.
fn elf64(text: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x2000];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELF64
    buf[5] = 1; // little-endian
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&TEXT_VA.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD RW/X -> RX
    let o = 64;
    buf[o..o + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf[o + 4..o + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    buf[o + 8..o + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    buf[o + 16..o + 24].copy_from_slice(&TEXT_VA.to_le_bytes()); // p_vaddr
    buf[o + 24..o + 32].copy_from_slice(&TEXT_VA.to_le_bytes()); // p_paddr
    buf[o + 32..o + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[o + 40..o + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[0x1000..0x1000 + text.len()].copy_from_slice(text);
    buf
}

/// Minimal valid PE32+ x86-64 image with `.text` at `0x140001000`.
fn pe64(text: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x800];
    let pe_off = 0x80usize;
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    // COFF header
    buf[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    buf[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    buf[pe_off + 20..pe_off + 22].copy_from_slice(&0xf0u16.to_le_bytes()); // SizeOfOptionalHeader
    buf[pe_off + 22..pe_off + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // characteristics
    // Optional header PE32+
    let opt = pe_off + 24;
    buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    buf[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes()); // ImageBase
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Section header `.text`
    let sec = opt + 0xf0;
    buf[sec..sec + 5].copy_from_slice(b".text");
    buf[sec + 8..sec + 12].copy_from_slice(&(text.len() as u32).to_le_bytes()); // VirtualSize
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CNT_CODE | MEM_EXECUTE | MEM_READ
    buf[0x200..0x200 + text.len()].copy_from_slice(text);
    buf
}

fn explain_local(bytes: &[u8], start: u64) -> Report {
    let image = Image::parse(bytes).expect("parse image");
    let report = image.explain_local(Some(Va(start))).expect("explain_local");
    report
        .verify_sources_with_budget(&SliceSource(bytes), FlowBudget::default())
        .expect("verify_sources_with_budget");
    report
}

fn c_like_text(report: &Report, pe: bool) -> String {
    let Flow::Ready(ref prog) = report.flow else {
        panic!("expected Flow::Ready, got {:?}", report.flow);
    };
    prog.c_like(pe)
        .expect("c_like")
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn o0_diamond_rbp_local_promotes_to_ready_with_stack_phi() {
    // push rbp; mov rbp, rsp; mov [rbp-4], edi; test edi, edi; je else;
    // mov dword ptr [rbp-4], 10; jmp join;
    // else: mov dword ptr [rbp-4], 20;
    // join: mov eax, [rbp-4]; pop rbp; ret
    let code = [
        0x55, // 0: push rbp
        0x48, 0x89, 0xe5, // 1: mov rbp, rsp
        0x89, 0x7d, 0xfc, // 4: mov [rbp-4], edi
        0x85, 0xff, // 7: test edi, edi
        0x74, 0x09, // 9: je +9 -> 0x14
        0xc7, 0x45, 0xfc, 10, 0, 0, 0, // 0x0b: mov dword ptr [rbp-4], 10
        0xeb, 0x07, // 0x12: jmp +7 -> 0x1b
        0xc7, 0x45, 0xfc, 20, 0, 0, 0, // 0x14: mov dword ptr [rbp-4], 20
        0x8b, 0x45, 0xfc, // 0x1b: mov eax, [rbp-4]
        0x5d, // 0x1e: pop rbp
        0xc3, // 0x1f: ret
    ];
    let bytes = elf64(&code);
    let report = explain_local(&bytes, TEXT_VA);
    let Flow::Ready(ref prog) = report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    assert!(
        prog.nodes
            .iter()
            .flat_map(|n| &n.phis)
            .any(|p| p.output.slot.0 >= 17 && p.output.slot.0 <= 141),
        "expected a promoted stack-slot Phi in diamond merge"
    );
    let _ = c_like_text(&report, false);
}

#[test]
fn pe64_rsp_local_diamond_promotes_to_ready() {
    // sub rsp, 0x18; mov [rsp+8], ecx; test ecx, ecx; je else;
    // mov dword ptr [rsp+8], 3; jmp join;
    // else: mov dword ptr [rsp+8], 7;
    // join: mov eax, [rsp+8]; add rsp, 0x18; ret
    let code = [
        0x48, 0x83, 0xec, 0x18, // 0: sub rsp, 0x18
        0x89, 0x4c, 0x24, 0x08, // 4: mov [rsp+8], ecx
        0x85, 0xc9, // 8: test ecx, ecx
        0x74, 0x0a, // 0x0a: je +10 -> 0x16
        0xc7, 0x44, 0x24, 0x08, 3, 0, 0, 0, // 0x0c: mov dword ptr [rsp+8], 3
        0xeb, 0x08, // 0x14: jmp +8 -> 0x1e
        0xc7, 0x44, 0x24, 0x08, 7, 0, 0, 0, // 0x16: mov dword ptr [rsp+8], 7
        0x8b, 0x44, 0x24, 0x08, // 0x1e: mov eax, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, // 0x22: add rsp, 0x18
        0xc3, // 0x26: ret
    ];
    let bytes = pe64(&code);
    let report = explain_local(&bytes, 0x0001_4000_1000);
    let Flow::Ready(ref prog) = report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    assert!(
        prog.nodes
            .iter()
            .flat_map(|n| &n.phis)
            .any(|p| p.output.slot.0 >= 17 && p.output.slot.0 <= 141),
        "expected a promoted stack-slot Phi on PE32+"
    );
    let _ = c_like_text(&report, true);
}

#[test]
fn o0_loop_stack_mem2reg_with_zero_trip_exit() {
    // sum = 0; i = 0; while (i < edi) { sum += i; i += 1; } return sum;
    // push rbp; mov rbp, rsp; mov [rbp-4], 0 (sum); mov [rbp-8], 0 (i);
    // header: mov eax, [rbp-8]; cmp eax, edi; jge done;
    // body: add [rbp-4], eax; add dword ptr [rbp-8], 1; jmp header;
    // done: mov eax, [rbp-4]; pop rbp; ret
    let code = [
        0x55, // 0: push rbp
        0x48, 0x89, 0xe5, // 1: mov rbp, rsp
        0xc7, 0x45, 0xfc, 0, 0, 0, 0, // 4: mov dword ptr [rbp-4], 0
        0xc7, 0x45, 0xf8, 0, 0, 0, 0, // 0x0b: mov dword ptr [rbp-8], 0
        // header (0x12):
        0x8b, 0x45, 0xf8, // 0x12: mov eax, [rbp-8]
        0x39, 0xf8, // 0x15: cmp eax, edi
        0x7d, 0x09, // 0x17: jge +9 -> 0x22
        // body (0x19):
        0x01, 0x45, 0xfc, // 0x19: add [rbp-4], eax
        0x83, 0x45, 0xf8, 0x01, // 0x1c: add dword ptr [rbp-8], 1
        0xeb, 0xf0, // 0x20: jmp -16 -> 0x12
        // done (0x22):
        0x8b, 0x45, 0xfc, // 0x22: mov eax, [rbp-4]
        0x5d, // 0x25: pop rbp
        0xc3, // 0x26: ret
    ];
    let bytes = elf64(&code);
    let report = explain_local(&bytes, TEXT_VA);
    let Flow::Ready(ref prog) = report.flow else {
        panic!("expected Ready for -O0 loop mem2reg, got {:?}", report.flow);
    };
    let stack_phis: usize = prog
        .nodes
        .iter()
        .flat_map(|n| &n.phis)
        .filter(|p| p.output.slot.0 >= 17 && p.output.slot.0 <= 141)
        .count();
    assert!(
        stack_phis >= 2,
        "expected loop-header phis for both [rbp-4] and [rbp-8], got {stack_phis}"
    );
    let _ = c_like_text(&report, false);
}

#[test]
fn negative_stack_escape_overlap_indexed_uninit_and_rbp_clobber() {
    // 1. Escaped `lea rdi, [rbp-4]` inside loop -> must stay Partial.
    let escaped = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0xc7, 0x45, 0xfc, 0, 0, 0, 0, // mov dword ptr [rbp-4], 0
        // loop (0x0b):
        0x48, 0x8d, 0x7d, 0xfc, // lea rdi, [rbp-4]
        0x83, 0x45, 0xfc, 0x01, // add dword ptr [rbp-4], 1
        0x83, 0xee, 0x01, // sub esi, 1
        0x75, 0xf3, // jne -13 -> 0x0b
        0x8b, 0x45, 0xfc, // mov eax, [rbp-4]
        0x5d, 0xc3,
    ];
    let r = explain_local(&elf64(&escaped), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "escaped stack local in loop must stay Partial: {:?}",
        r.flow
    );

    // 2. Overlapping 64-bit write at [rbp-8] and 32-bit write at [rbp-4] in loop -> Partial.
    let overlap = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x89, 0x7d, 0xf8, // mov [rbp-8], rdi
        // loop (0x08):
        0x83, 0x45, 0xfc, 0x01, // add dword ptr [rbp-4], 1
        0x83, 0xee, 0x01, // sub esi, 1
        0x75, 0xf7, // jne -9 -> 0x08
        0x48, 0x8b, 0x45, 0xf8, // mov rax, [rbp-8]
        0x5d, 0xc3,
    ];
    let r = explain_local(&elf64(&overlap), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "overlapping 64/32 stack access in loop must stay Partial: {:?}",
        r.flow
    );

    // 3. Dynamic indexed stack access `[rbp + rcx*4 - 0x10]` -> Partial.
    let indexed = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
        0xc7, 0x45, 0xf0, 1, 0, 0, 0, // mov dword ptr [rbp-0x10], 1
        0x8b, 0x44, 0x8d, 0xf0, // mov eax, [rbp+rcx*4-0x10]
        0xc9, // leave
        0xc3, // ret
    ];
    let r = explain_local(&elf64(&indexed), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "indexed stack access must stay Partial: {:?}",
        r.flow
    );

    // 4. Uninitialized zero-trip loop read -> Partial.
    let uninit = [
        0x55, // 0x00: push rbp
        0x48, 0x89, 0xe5, // 0x01: mov rbp, rsp
        0x85, 0xff, // 0x04: test edi, edi
        0x74, 0x08, // 0x06: je +8 -> 0x10 (done, reads uninitialized [rbp-4]!)
        // loop (0x08):
        0x89, 0x7d, 0xfc, // 0x08: mov [rbp-4], edi
        0x83, 0xef, 0x01, // 0x0b: sub edi, 1
        0x75, 0xf8, // 0x0e: jne -8 -> 0x08
        // done (0x10):
        0x8b, 0x45, 0xfc, // 0x10: mov eax, [rbp-4]
        0x5d, 0xc3, // 0x13: pop rbp; ret
    ];
    let r = explain_local(&elf64(&uninit), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "uninitialized zero-trip loop stack read must stay Partial: {:?}",
        r.flow
    );

    // 5. `rbp` overwritten as scratch (`mov rbp, rdi`) after `mov rbp, rsp` clears frame pointer:
    //    `[rbp-4]` MUST be modeled as a pointer field write on `rdi`, NOT a stack slot!
    let rbp_clobber = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x89, 0xfd, // mov rbp, rdi (clobbers frame pointer!)
        0xc7, 0x45, 0xfc, 1, 0, 0, 0, // mov [rbp-4], 1 (pointer write now, not stack!)
        0x5d, 0xc3,
    ];
    let r = explain_local(&elf64(&rbp_clobber), TEXT_VA);
    match r.flow {
        Flow::Ready(ref prog) => {
            assert!(
                prog.nodes
                    .iter()
                    .flat_map(|n| &n.body)
                    .all(|a| !(17..=141).contains(&a.output.slot.0)),
                "clobbered rbp must NOT be normalized to a stack slot: {prog:?}"
            );
            assert!(
                prog.nodes.iter().flat_map(|n| &n.body).any(|a| matches!(
                    a.expr,
                    Op::FieldWriteImm {
                        offset: -4,
                        bits: 32,
                        imm: 1,
                        ..
                    }
                )),
                "clobbered rbp write should model as pointer FieldWriteImm: {prog:?}"
            );
        }
        Flow::Partial(_) => {}
    }
}

#[test]
fn o2_loop_stack_spill_across_verified_call() {
    // Caller spills loop counter/accumulator to [rsp+8] across a direct call
    // to a pure balanced helper inside a natural loop.
    // 0: sub rsp, 0x18 (48 83 ec 18) [4]
    // 4: mov [rsp+8], edi (89 7c 24 08) [4]
    // 8: mov dword ptr [rsp+4], 0 (c7 44 24 04 00 00 00 00) [8]
    // 16 (0x10) header:
    //   mov eax, [rsp+8] (8b 44 24 08) [4]
    //   test eax, eax (85 c0) [2]
    //   je done (0x2c -> +0x14 = 0x14) (74 14) [2]
    //   mov edi, eax (89 c7) [2]
    //   call helper (0x40 -> rel = 0x40 - 0x1f = 0x21) (e8 21 00 00 00) [5]
    //   add [rsp+4], eax (01 44 24 04) [4]
    //   sub dword ptr [rsp+8], 1 (83 6c 24 08 01) [5]
    //   jmp header (0x10 - 0x2a = -0x1a = e6) (eb e6) [2]
    // 42 (0x2a)? Wait let's compute exact offsets cleanly:
    // 0x00: sub rsp, 0x18         (4) -> 0x04
    // 0x04: mov [rsp+8], edi      (4) -> 0x08
    // 0x08: mov dword [rsp+4], 0  (8) -> 0x10
    // 0x10: mov eax, [rsp+8]      (4) -> 0x14
    // 0x14: test eax, eax         (2) -> 0x16
    // 0x16: je +0x16 -> 0x2e      (2) -> 0x18
    // 0x18: mov edi, eax          (2) -> 0x1a
    // 0x1a: call helper (0x40)    (5) -> 0x1f  (rel = 0x40 - 0x1f = 0x21)
    // 0x1f: add [rsp+4], eax      (4) -> 0x23
    // 0x23: sub dword [rsp+8], 1  (5) -> 0x28
    // 0x28: jmp -0x1a -> 0x10     (2) -> 0x2a
    // 0x2a: nop                   (1) -> 0x2b
    // 0x2b: nop                   (1) -> 0x2c
    // 0x2c: nop                   (1) -> 0x2d
    // 0x2d: nop                   (1) -> 0x2e
    // 0x2e: mov eax, [rsp+4]      (4) -> 0x32
    // 0x32: add rsp, 0x18         (4) -> 0x36
    // 0x36: ret                   (1) -> 0x37
    let mut code = vec![
        0x48, 0x83, 0xec, 0x18, 0x89, 0x7c, 0x24, 0x08, 0xc7, 0x44, 0x24, 0x04, 0, 0, 0, 0, 0x8b,
        0x44, 0x24, 0x08, 0x85, 0xc0, 0x74, 0x16, 0x89, 0xc7, 0xe8, 0x21, 0, 0, 0, 0x01, 0x44,
        0x24, 0x04, 0x83, 0x6c, 0x24, 0x08, 0x01, 0xeb, 0xe6, 0x90, 0x90, 0x90, 0x90, 0x8b, 0x44,
        0x24, 0x04, 0x48, 0x83, 0xc4, 0x18, 0xc3,
    ];
    while code.len() < 0x40 {
        code.push(0x90);
    }
    // helper (0x40): lea eax, [rdi+rdi+1]; ret
    code.extend_from_slice(&[0x8d, 0x44, 0x3f, 0x01, 0xc3]);
    let bytes = elf64(&code);
    let report = explain_local(&bytes, TEXT_VA);
    let Flow::Ready(ref prog) = report.flow else {
        panic!(
            "expected Ready for -O2 loop stack spill across call, got {:?}",
            report.flow
        );
    };
    let stack_phis = prog
        .nodes
        .iter()
        .flat_map(|n| &n.phis)
        .filter(|p| p.output.slot.0 >= 17 && p.output.slot.0 <= 141)
        .count();
    assert!(
        stack_phis >= 2,
        "expected 2 loop stack phis, got {stack_phis}"
    );
    let _ = c_like_text(&report, false);
}

#[test]
fn visible_elf64_canary_sub_and_xor_stay_visible_and_non_folding() {
    // ELF64 function with GCC `-fstack-protector` `sub rax, fs:[0x28]; jne fail`
    // where fail returns a distinct value (non-`__stack_chk_fail` must stay visible!).
    // sub rsp, 0x18; mov rax, fs:[0x28]; mov [rsp+8], rax; mov eax, edi; add eax, 1;
    // mov rdx, [rsp+8]; sub rdx, fs:[0x28]; jne fail; add rsp, 0x18; ret;
    // fail: mov eax, 0xdead; add rsp, 0x18; ret
    let code_sub = [
        0x48, 0x83, 0xec, 0x18, // 0: sub rsp, 0x18
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // 4: mov rax, fs:[0x28]
        0x48, 0x89, 0x44, 0x24, 0x08, // 0x0d: mov [rsp+8], rax
        0x89, 0xf8, // 0x12: mov eax, edi
        0x83, 0xc0, 0x01, // 0x14: add eax, 1
        0x48, 0x8b, 0x54, 0x24, 0x08, // 0x17: mov rdx, [rsp+8]
        0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0, 0, 0, // 0x1c: sub rdx, fs:[0x28]
        0x75, 0x05, // 0x25: jne +5 -> 0x2c
        0x48, 0x83, 0xc4, 0x18, // 0x27: add rsp, 0x18
        0xc3, // 0x2b: ret
        // fail (0x2c):
        0xb8, 0xad, 0xde, 0, 0, // 0x2c: mov eax, 0xdead
        0x48, 0x83, 0xc4, 0x18, // 0x31: add rsp, 0x18
        0xc3, // 0x35: ret
    ];
    let bytes = elf64(&code_sub);
    let report = explain_local(&bytes, TEXT_VA);
    let cl = c_like_text(&report, false);
    assert!(
        cl.contains("read_stack_canary(fs:[0x28])"),
        "canary read missing from C-like:\n{cl}"
    );
    assert!(
        cl.contains("sub_stack_canary("),
        "canary sub check missing or folded away from C-like:\n{cl}"
    );
    assert!(
        cl.contains("57005") || cl.contains("dead"),
        "non-noreturn mismatch branch was hidden:\n{cl}"
    );

    // Same pattern using `xor rdx, fs:[0x28]` (older GCC/Clang style).
    let mut code_xor = code_sub;
    code_xor[0x1e] = 0x33; // sub (0x2b) -> xor (0x33)
    let report_xor = explain_local(&elf64(&code_xor), TEXT_VA);
    let cl_xor = c_like_text(&report_xor, false);
    assert!(
        cl_xor.contains("xor_stack_canary("),
        "canary xor check missing from C-like:\n{cl_xor}"
    );

    // Direct `mov rax, fs:[0x28]; sub rax, fs:[0x28]; jne fail` MUST NOT fold to 0!
    let direct = [
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // mov rax, fs:[0x28]
        0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0, // sub rax, fs:[0x28]
        0x75, 0x06, // jne +6 -> fail
        0xb8, 1, 0, 0, 0, 0xc3, // ok: return 1
        0xb8, 2, 0, 0, 0, 0xc3, // fail: return 2
    ];
    let report_direct = explain_local(&elf64(&direct), TEXT_VA);
    let cl_direct = c_like_text(&report_direct, false);
    assert!(
        cl_direct.contains("sub_stack_canary("),
        "direct canary self-sub must NEVER fold to 0:\n{cl_direct}"
    );

    // GCC 15.2.0 pattern using `rbp` as scratch register for canary (`lua @ 0x4047bd` idiom):
    // push rbp; sub rsp, 0x18; mov rbp, fs:[0x28]; mov [rsp+8], rbp; mov rbp, rdi;
    // mov eax, ebp; mov rdx, [rsp+8]; sub rdx, fs:[0x28]; jne fail; add rsp, 0x18; pop rbp; ret;
    // fail: mov eax, 0xbad; add rsp, 0x18; pop rbp; ret
    let rbp_scratch = [
        0x55, // 0x00: push rbp
        0x48, 0x83, 0xec, 0x18, // 0x01: sub rsp, 0x18
        0x64, 0x48, 0x8b, 0x2c, 0x25, 0x28, 0, 0, 0, // 0x05: mov rbp, fs:[0x28]
        0x48, 0x89, 0x6c, 0x24, 0x08, // 0x0e: mov [rsp+8], rbp
        0x48, 0x89, 0xfd, // 0x13: mov rbp, rdi
        0x89, 0xe8, // 0x16: mov eax, ebp
        0x48, 0x8b, 0x54, 0x24, 0x08, // 0x18: mov rdx, [rsp+8]
        0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0, 0, 0, // 0x1d: sub rdx, fs:[0x28]
        0x75, 0x06, // 0x26: jne +6 -> 0x2e
        0x48, 0x83, 0xc4, 0x18, // 0x28: add rsp, 0x18
        0x5d, 0xc3, // 0x2c: pop rbp; ret
        // fail (0x2e):
        0xb8, 0xad, 0x0b, 0, 0, // 0x2e: mov eax, 0xbad
        0x48, 0x83, 0xc4, 0x18, // 0x33: add rsp, 0x18
        0x5d, 0xc3, // 0x37: pop rbp; ret
    ];
    let report_rbp = explain_local(&elf64(&rbp_scratch), TEXT_VA);
    let cl_rbp = c_like_text(&report_rbp, false);
    assert!(
        cl_rbp.contains("read_stack_canary(fs:[0x28])") && cl_rbp.contains("sub_stack_canary("),
        "rbp-scratch GCC canary idiom must stay visible:\n{cl_rbp}"
    );
    let _ = (PLT_VA, GOT_VA);
}

#[test]
fn negative_canary_wrong_offset_pe64_and_tamper_rejected() {
    // 1. `fs:[0x30]` (wrong TLS offset) -> must stay Partial.
    let wrong_off = [
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0, // mov rax, fs:[0x30]
        0xc3,
    ];
    let r = explain_local(&elf64(&wrong_off), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "fs:[0x30] must stay Partial: {:?}",
        r.flow
    );

    // 2. PE32+ `fs:[0x28]` -> must stay Partial (Win64 uses gs:).
    let pe_fs = [
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // mov rax, fs:[0x28]
        0xc3,
    ];
    let r_pe = explain_local(&pe64(&pe_fs), 0x0001_4000_1000);
    assert!(
        matches!(r_pe.flow, Flow::Partial(_)),
        "PE32+ fs:[0x28] must stay Partial: {:?}",
        r_pe.flow
    );

    // 3. Narrow 32-bit `mov eax, fs:[0x28]` -> must stay Partial.
    let narrow = [
        0x64, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // mov eax, fs:[0x28]
        0xc3,
    ];
    let r_n = explain_local(&elf64(&narrow), TEXT_VA);
    assert!(
        matches!(r_n.flow, Flow::Partial(_)),
        "32-bit fs:[0x28] must stay Partial: {:?}",
        r_n.flow
    );

    // 4. Tampered report bytes claiming `ReadStackCanary` at a `fs:[0x30]` site must fail verification!
    let valid_code = [
        0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // mov rax, fs:[0x28]
        0xc3,
    ];
    let valid_bytes = elf64(&valid_code);
    let report = explain_local(&valid_bytes, TEXT_VA);
    assert!(
        report
            .traces
            .values()
            .flat_map(|t| &t.steps)
            .any(|s| matches!(s.raw, Op::ReadStackCanary))
    );
    let mut tampered = valid_bytes.clone();
    tampered[0x1005] = 0x30; // patch offset byte 0x28 -> 0x30
    assert!(
        report
            .verify_sources_with_budget(&SliceSource(&tampered), FlowBudget::default())
            .is_err(),
        "tampered fs:[0x30] bytes must be rejected by verify_sources_with_budget"
    );
}

#[test]
fn simd_zero_stack_movdqa_normalizes_rbp_frame() {
    // push rbp; mov rbp, rsp; sub rsp, 0x20; pxor xmm0, xmm0;
    // movdqa [rbp-0x10], xmm0; mov eax, 2; leave; ret
    let code = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0x66, 0x0f, 0x7f, 0x45, 0xf0, // movdqa [rbp-0x10], xmm0
        0xb8, 2, 0, 0, 0,    // mov eax, 2
        0xc9, // leave
        0xc3, // ret
    ];
    let bytes = elf64(&code);
    let report = explain_local(&bytes, TEXT_VA);
    assert!(
        matches!(report.flow, Flow::Ready(_)),
        "movdqa [rbp-0x10], xmm0 should lift Ready: {:?}",
        report.flow
    );
}

#[test]
fn phase4_m1_m2_m3_m4_m7_regressions() {
    // M1: Escaped stack diamond followed by `add dword ptr [rbp-4], 1` (StackRmwImm32)
    //     MUST fail closed (`Flow::Partial`), never silently consume stale def.
    let m1_escaped_diamond = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0xc7, 0x45, 0xfc, 1, 0, 0, 0, // mov dword ptr [rbp-4], 1
        0x85, 0xff, // test edi, edi
        0x74, 0x04, // je +4 -> join (0x13)
        0x48, 0x8d, 0x75, 0xfc, // lea rsi, [rbp-4] (escapes stack!)
        // join (0x13):
        0x83, 0x45, 0xfc, 0x01, // add dword ptr [rbp-4], 1
        0x8b, 0x45, 0xfc, // mov eax, [rbp-4]
        0x5d, 0xc3,
    ];
    let r = explain_local(&elf64(&m1_escaped_diamond), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "M1: escaped diamond + StackRmwImm32 must stay Partial: {:?}",
        r.flow
    );

    // M2: `mov rbp, rdi; mov rbp, rsp; mov [rbp], 1` (no `push rbp`, entry_end > 0)
    //     MUST fail closed (`Stop::UnknownStack`), never fall through to FieldWriteImm.
    let m2_unbalanced_bp = [
        0x48, 0x89, 0xfd, // mov rbp, rdi
        0x48, 0x89, 0xe5, // mov rbp, rsp (bp = 0)
        0xc7, 0x45, 0x00, 1, 0, 0, 0, // mov dword ptr [rbp+0], 1 (entry_end = 4 > 0!)
        0xc3,
    ];
    let r = explain_local(&elf64(&m2_unbalanced_bp), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "M2: active-frame [rbp+0] outside [-128,-1] must stay Partial: {:?}",
        r.flow
    );

    // M3: `add rdi, rbp` while `bp` is active escapes stack pointer -> loop stack mutation fails closed.
    let m3_add_rbp = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0xc7, 0x45, 0xfc, 0, 0, 0, 0, // mov dword ptr [rbp-4], 0
        0x48, 0x01, 0xef, // add rdi, rbp (escapes active frame pointer!)
        // loop (0x0e):
        0x83, 0x45, 0xfc, 0x01, // add dword ptr [rbp-4], 1
        0x83, 0xee, 0x01, // sub esi, 1
        0x75, 0xf7, // jne -9 -> 0x0e
        0x8b, 0x45, 0xfc, // mov eax, [rbp-4]
        0x5d, 0xc3,
    ];
    let r = explain_local(&elf64(&m3_add_rbp), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "M3: add rdi, rbp escape must disable loop stack promotion: {:?}",
        r.flow
    );

    // M3: `add rbp, -4` while `bp` is active escapes/clobbers frame pointer.
    let m3_add_rbp_imm = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0xc7, 0x45, 0xfc, 0, 0, 0, 0, // mov dword ptr [rbp-4], 0
        0x48, 0x83, 0xc5, 0xfc, // add rbp, -4
        // loop (0x0f):
        0x83, 0x45, 0xfc, 0x01, // add dword ptr [rbp-4], 1
        0x83, 0xee, 0x01, // sub esi, 1
        0x75, 0xf7, // jne -9 -> 0x0f
        0x8b, 0x45, 0xfc, // mov eax, [rbp-4]
        0x5d, 0xc3,
    ];
    let r = explain_local(&elf64(&m3_add_rbp_imm), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "M3: add rbp, -4 must fail closed: {:?}",
        r.flow
    );

    // M4: Loop-mutated `FloatStoreStack` must stay Partial (not promotable).
    let m4_float_loop = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0xf2, 0x0f, 0x11, 0x44, 0x24, 0x08, // movsd [rsp+8], xmm0
        // loop (0x0a):
        0xf2, 0x0f, 0x58, 0xc0, // addsd xmm0, xmm0
        0xf2, 0x0f, 0x11, 0x44, 0x24, 0x08, // movsd [rsp+8], xmm0
        0x83, 0xef, 0x01, // sub edi, 1
        0x75, 0xf1, // jne -15 -> 0x0a
        0xf2, 0x0f, 0x10, 0x44, 0x24, 0x08, // movsd xmm0, [rsp+8]
        0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
        0xc3,
    ];
    let r = explain_local(&elf64(&m4_float_loop), TEXT_VA);
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "M4: loop FloatStoreStack must stay Partial: {:?}",
        r.flow
    );

    // M4 tamper: forged Program missing a loop-header stack Phi must fail validate().
    let valid_loop = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0xc7, 0x45, 0xfc, 0, 0, 0, 0, // mov dword ptr [rbp-4], 0
        // header (0x0b):
        0x83, 0x45, 0xfc, 0x01, // add dword ptr [rbp-4], 1
        0x83, 0xef, 0x01, // sub edi, 1
        0x75, 0xf7, // jne -9 -> 0x0b
        0x8b, 0x45, 0xfc, // mov eax, [rbp-4]
        0x5d, 0xc3,
    ];
    let rep = explain_local(&elf64(&valid_loop), TEXT_VA);
    let Flow::Ready(mut tampered_prog) = rep.flow else {
        panic!("expected Ready valid_loop");
    };
    tampered_prog
        .nodes
        .iter_mut()
        .for_each(|n| n.phis.retain(|p| p.output.slot.0 < 17));
    assert!(
        tampered_prog.validate().is_err(),
        "M4: forged Program stripping loop-header stack Phi must fail validate()"
    );

    // M7: `cmp edi, 5; cmovg eax, ecx; je taken` must NEVER reinterpret `SignedLt` as `==`.
    let m7_cmovg_je = [
        0xb8, 1, 0, 0, 0, // mov eax, 1
        0xb9, 2, 0, 0, 0, // mov ecx, 2
        0x83, 0xff, 0x05, // cmp edi, 5
        0x0f, 0x4f, 0xc1, // cmovg eax, ecx
        0x74, 0x01, // je +1 -> ret
        0xc3, 0xc3,
    ];
    let r = explain_local(&elf64(&m7_cmovg_je), TEXT_VA);
    if let Flow::Ready(ref prog) = r.flow {
        let cl = prog
            .c_like(false)
            .unwrap()
            .into_iter()
            .map(|row| row.text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            cl.contains("== 5") || !cl.contains("<= 5"),
            "M7: je after cmovg must check equality, not <=:\n{cl}"
        );
    }

    // M7: `cmp edi, esi; cmove eax, ecx; cmovg eax, edx` must NEVER mutate Equal32 in place.
    let m7_cmove_cmovg = [
        0xb8, 10, 0, 0, 0, // mov eax, 10
        0xb9, 20, 0, 0, 0, // mov ecx, 20
        0xba, 30, 0, 0, 0, // mov edx, 30
        0x39, 0xf7, // cmp edi, esi
        0x0f, 0x44, 0xc1, // cmove eax, ecx
        0x0f, 0x4f, 0xc2, // cmovg eax, edx
        0xc3,
    ];
    let r = explain_local(&elf64(&m7_cmove_cmovg), TEXT_VA);
    if let Flow::Ready(ref prog) = r.flow {
        let cl = prog
            .c_like(false)
            .unwrap()
            .into_iter()
            .map(|row| row.text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            cl.contains("==") && (cl.contains(">") || cl.contains("<=")),
            "M7: cmove followed by cmovg must preserve BOTH == and > predicates:\n{cl}"
        );
    }
}
