//! R4.18.18 integration tests: verified summary consumption in `abi_calls`,
//! void-with-live-scratch vs. consumed returns, SysV & Win64 mixed int+FP,
//! scratch clobber reporting, verified tail forwarding, Mod/Ref precision,
//! calls inside loops, bounded indirect calls, and strict provenance separation.
use revium_analysis::Image;
use revium_analysis::semantics::{
    CallProvenance, Flow, Op, ReturnKind, SummaryBudget, SummaryStatus,
};
use revium_core::Va;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

const TEXT_VA: u64 = 0x40_1000;
const TEXT_OFF: usize = 0x1000;
const RODATA_VA: u64 = 0x40_2000;
const RODATA_OFF: usize = 0x2000;
const DATA_VA: u64 = 0x40_3000;
const DATA_OFF: usize = 0x3000;

/// Build a minimal ELF64 with `.text` (R-X), `.rodata` (R--), and `.data` (RW-).
fn build_elf64_full(code: &[u8], rodata: &[u8], data: &[u8]) -> Vec<u8> {
    let shoff = 0x4000usize;
    let mut b = vec![0u8; shoff + 5 * 64];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..20].copy_from_slice(&[2, 0, 62, 0]);
    put32(&mut b, 20, 1);
    put64(&mut b, 24, TEXT_VA);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, shoff as u64);
    for (at, v) in [(52, 64), (54, 56), (56, 3), (58, 64), (60, 5), (62, 4)] {
        put16(&mut b, at, v);
    }

    // PH 0: .text (PF_R | PF_X = 5)
    let ph0 = 64;
    put32(&mut b, ph0, 1);
    put32(&mut b, ph0 + 4, 5);
    put64(&mut b, ph0 + 8, TEXT_OFF as u64);
    put64(&mut b, ph0 + 16, TEXT_VA);
    put64(&mut b, ph0 + 24, TEXT_VA);
    put64(&mut b, ph0 + 32, 0x1000);
    put64(&mut b, ph0 + 40, 0x1000);
    put64(&mut b, ph0 + 48, 0x1000);

    // PH 1: .rodata (PF_R = 4)
    let ph1 = ph0 + 56;
    put32(&mut b, ph1, 1);
    put32(&mut b, ph1 + 4, 4);
    put64(&mut b, ph1 + 8, RODATA_OFF as u64);
    put64(&mut b, ph1 + 16, RODATA_VA);
    put64(&mut b, ph1 + 24, RODATA_VA);
    put64(&mut b, ph1 + 32, 0x1000);
    put64(&mut b, ph1 + 40, 0x1000);
    put64(&mut b, ph1 + 48, 0x1000);

    // PH 2: .data (PF_R | PF_W = 6)
    let ph2 = ph1 + 56;
    put32(&mut b, ph2, 1);
    put32(&mut b, ph2 + 4, 6);
    put64(&mut b, ph2 + 8, DATA_OFF as u64);
    put64(&mut b, ph2 + 16, DATA_VA);
    put64(&mut b, ph2 + 24, DATA_VA);
    put64(&mut b, ph2 + 32, 0x1000);
    put64(&mut b, ph2 + 40, 0x1000);
    put64(&mut b, ph2 + 48, 0x1000);

    // Section headers: 0=NULL, 1=.text, 2=.rodata, 3=.data, 4=.shstrtab
    let strtab = b"\0.text\0.rodata\0.data\0.shstrtab\0";
    let str_off = 0x3800usize;
    b[str_off..str_off + strtab.len()].copy_from_slice(strtab);

    let s1 = shoff + 64;
    put32(&mut b, s1, 1);
    put32(&mut b, s1 + 4, 1);
    put64(&mut b, s1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
    put64(&mut b, s1 + 16, TEXT_VA);
    put64(&mut b, s1 + 24, TEXT_OFF as u64);
    put64(&mut b, s1 + 32, 0x1000);

    let s2 = shoff + 2 * 64;
    put32(&mut b, s2, 7);
    put32(&mut b, s2 + 4, 1);
    put64(&mut b, s2 + 8, 2); // SHF_ALLOC
    put64(&mut b, s2 + 16, RODATA_VA);
    put64(&mut b, s2 + 24, RODATA_OFF as u64);
    put64(&mut b, s2 + 32, 0x1000);

    let s3 = shoff + 3 * 64;
    put32(&mut b, s3, 15);
    put32(&mut b, s3 + 4, 1);
    put64(&mut b, s3 + 8, 3); // SHF_ALLOC | SHF_WRITE
    put64(&mut b, s3 + 16, DATA_VA);
    put64(&mut b, s3 + 24, DATA_OFF as u64);
    put64(&mut b, s3 + 32, 0x1000);

    let s4 = shoff + 4 * 64;
    put32(&mut b, s4, 21);
    put32(&mut b, s4 + 4, 3);
    put64(&mut b, s4 + 24, str_off as u64);
    put64(&mut b, s4 + 32, strtab.len() as u64);

    b[TEXT_OFF..TEXT_OFF + code.len()].copy_from_slice(code);
    b[RODATA_OFF..RODATA_OFF + rodata.len()].copy_from_slice(rodata);
    b[DATA_OFF..DATA_OFF + data.len()].copy_from_slice(data);
    b
}

/// Build a minimal PE32+ image with a `.text` section at RVA 0x1000 (`0x140001000`).
const PE_BASE: u64 = 0x1_4000_0000;
const PE_TEXT_VA: u64 = PE_BASE + 0x1000;

fn build_pe64(code: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 0x1000];
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    put16(&mut b, pe + 4, 0x8664); // AMD64
    put16(&mut b, pe + 6, 1); // NumberOfSections
    put16(&mut b, pe + 20, 0xf0); // SizeOfOptionalHeader
    put16(&mut b, pe + 22, 0x22);

    let opt = pe + 24;
    put16(&mut b, opt, 0x020b); // PE32+
    put32(&mut b, opt + 16, 0x1000); // AddressOfEntryPoint
    put64(&mut b, opt + 24, PE_BASE); // ImageBase
    put32(&mut b, opt + 32, 0x1000); // SectionAlignment
    put32(&mut b, opt + 36, 0x200); // FileAlignment
    put32(&mut b, opt + 56, 0x2000); // SizeOfImage
    put32(&mut b, opt + 60, 0x200); // SizeOfHeaders
    put32(&mut b, opt + 108, 16); // NumberOfRvaAndSizes

    let sec = opt + 0xf0;
    b[sec..sec + 5].copy_from_slice(b".text");
    put32(&mut b, sec + 8, 0x600); // VirtualSize
    put32(&mut b, sec + 12, 0x1000); // VirtualAddress
    put32(&mut b, sec + 16, 0x600); // SizeOfRawData
    put32(&mut b, sec + 20, 0x200); // PointerToRawData
    put32(&mut b, sec + 36, 0x6000_0020); // CODE | EXECUTE | READ

    b[0x200..0x200 + code.len()].copy_from_slice(code);
    b
}

fn emit_call(buf: &mut Vec<u8>, base_va: u64, target_va: u64) {
    let here = base_va + buf.len() as u64;
    let disp = ((target_va as i64) - (here + 5) as i64) as i32;
    buf.push(0xe8);
    buf.extend_from_slice(&disp.to_le_bytes());
}

fn emit_jmp(buf: &mut Vec<u8>, base_va: u64, target_va: u64) {
    let here = base_va + buf.len() as u64;
    let disp = ((target_va as i64) - (here + 5) as i64) as i32;
    buf.push(0xe9);
    buf.extend_from_slice(&disp.to_le_bytes());
}

#[test]
fn sysv_verified_mixed_int_fp_call_promotes_and_emits_c99() {
    let mut code = Vec::new();
    let callee_va = TEXT_VA + 0x40;
    // Caller: call callee; ret  (uses rdi, xmm0 -> returns xmm0 double)
    emit_call(&mut code, TEXT_VA, callee_va);
    code.push(0xc3);
    code.resize(0x40, 0x90);
    // Callee: cvtsi2sd xmm1, edi; addsd xmm0, xmm1; ret
    code.extend_from_slice(&[0xf2, 0x0f, 0x2a, 0xcf, 0xf2, 0x0f, 0x58, 0xc1, 0xc3]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let image = Image::parse(&bytes).unwrap();
    let report = image.explain(Some(Va(TEXT_VA))).unwrap();
    let Flow::Ready(program) = &report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let cv = program.c_valid(false).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing callee evidence");
    assert_eq!(ce.provenance, "verified_summary");
    assert!(!ce.unknown_memory_effects);
    assert_eq!(ce.observed_int_args, vec!["rdi"]);
    assert_eq!(ce.observed_fp_args, vec!["xmm0"]);
    assert_eq!(ce.fp_return_source, "verified_summary");
    assert!(
        cv.signature.starts_with("double "),
        "caller signature should return double, got: {}",
        cv.signature
    );
    assert!(
        cv.source.contains("double") && cv.source.contains("uint32_t"),
        "C99 output should type mixed int+double args: {}",
        cv.source
    );
}

#[test]
fn verified_callee_with_local_stack_spill_promotes_without_false_rsp_escape() {
    let mut code = Vec::new();
    let callee_va = TEXT_VA + 0x40;
    // Caller: mov eax, edi; call callee; add eax, 2; ret
    code.extend_from_slice(&[0x89, 0xf8]);
    emit_call(&mut code, TEXT_VA, callee_va);
    code.extend_from_slice(&[0x83, 0xc0, 0x02, 0xc3]);
    code.resize(0x40, 0x90);
    // Callee: sub rsp, 8; mov [rsp], edi; mov eax, [rsp]; add eax, 1; add rsp, 8; ret
    code.extend_from_slice(&[
        0x48, 0x83, 0xec, 0x08, 0x89, 0x3c, 0x24, 0x8b, 0x04, 0x24, 0x83, 0xc0, 0x01, 0x48, 0x83,
        0xc4, 0x08, 0xc3,
    ]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let image = Image::parse(&bytes).unwrap();
    let report = image.explain(Some(Va(TEXT_VA))).unwrap();
    let Flow::Ready(program) = &report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let cv = program.c_valid(false).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing callee evidence");
    assert_eq!(ce.provenance, "verified_summary");
    assert!(!ce.unknown_memory_effects);
    assert_eq!(ce.observed_return_consumers, vec!["rax"]);
}

#[test]
fn win64_verified_mixed_int_fp_resolves_coupled_slots_without_ambiguity() {
    let mut code = Vec::new();
    let callee_va = PE_TEXT_VA + 0x40;
    // Caller: call callee; ret (Win64: ecx = slot 0, xmm1 = slot 1, returns xmm0)
    emit_call(&mut code, PE_TEXT_VA, callee_va);
    code.push(0xc3);
    code.resize(0x40, 0x90);
    // Callee: cvtsi2sd xmm0, ecx; addsd xmm0, xmm1; ret
    code.extend_from_slice(&[0xf2, 0x0f, 0x2a, 0xc1, 0xf2, 0x0f, 0x58, 0xc1, 0xc3]);

    let bytes = build_pe64(&code);
    let image = Image::parse(&bytes).unwrap();
    let report = image.explain(Some(Va(PE_TEXT_VA))).unwrap();
    let Flow::Ready(program) = &report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let cv = program.c_valid(true).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing callee evidence");
    assert_eq!(ce.provenance, "verified_summary");
    assert!(
        ce.ambiguous_positional_slots.is_empty(),
        "verified Win64 mixed call must not report positional ambiguity: {:?}",
        ce.ambiguous_positional_slots
    );
    assert_eq!(ce.observed_int_args, vec!["rcx"]);
    assert_eq!(ce.observed_fp_args, vec!["xmm1"]);
    assert!(cv.signature.starts_with("double "));
    assert!(
        cv.signature.contains("(uint32_t arg1, double fp_arg2)"),
        "Win64 coupled caller signature must have exact 2 params (no dummy fp_arg1): {}",
        cv.signature
    );
    assert!(
        cv.source
            .contains("extern double sub_140001040(uint32_t, double);"),
        "Win64 extern callee prototype must match caller 2-param signature:\n{}",
        cv.source
    );
}

#[test]
fn win64_coupled_cvttsd2si_mixed_params_emit_exact_two_args() {
    let mut code = Vec::new();
    let callee_va = PE_TEXT_VA + 0x40;
    // Caller: call callee; ret (Win64: ecx = slot 0, xmm1 = slot 1, returns eax)
    emit_call(&mut code, PE_TEXT_VA, callee_va);
    code.push(0xc3);
    code.resize(0x40, 0x90);
    // Callee: cvttsd2si eax, xmm1; add eax, ecx; ret
    code.extend_from_slice(&[0xf2, 0x0f, 0x2c, 0xc1, 0x01, 0xc8, 0xc3]);

    let bytes = build_pe64(&code);
    let image = Image::parse(&bytes).unwrap();
    let report = image.explain(Some(Va(PE_TEXT_VA))).unwrap();
    let Flow::Ready(program) = &report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let cv = program.c_valid(true).unwrap();
    assert!(
        cv.signature.contains("(uint32_t arg1, double fp_arg2)"),
        "Win64 coupled cvttsd2si signature must have exact 2 params: {}",
        cv.signature
    );
    assert!(
        cv.source
            .contains("extern uint32_t sub_140001040(uint32_t, double);"),
        "Win64 extern prototype must match 2-param signature:\n{}",
        cv.source
    );
}

#[test]
fn chained_pointer_readonly_getter_verifies_while_caller_stack_read_stays_unverified() {
    // 1. Chained read-only getter: mov rdx, [rdi+0x20]; mov eax, [rdx]; ret
    let mut getter_code = Vec::new();
    let callee_va = TEXT_VA + 0x40;
    emit_call(&mut getter_code, TEXT_VA, callee_va);
    getter_code.push(0xc3);
    getter_code.resize(0x40, 0x90);
    getter_code.extend_from_slice(&[0x48, 0x8b, 0x57, 0x20, 0x8b, 0x02, 0xc3]);

    let bytes = build_elf64_full(&getter_code, &[], &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(program) = &rep.flow else {
        panic!(
            "chained readonly getter caller should be Ready, got: {:?}",
            rep.flow
        );
    };
    let cv = program.c_valid(false).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing getter call evidence");
    assert_eq!(ce.provenance, "verified_summary");
    assert!(!ce.unknown_memory_effects);

    // 2. Caller-stack reader: mov eax, [rsp - 8]; ret -> MUST stay UnverifiedInternalAbi!
    let mut stack_reader_code = Vec::new();
    emit_call(&mut stack_reader_code, TEXT_VA, callee_va);
    stack_reader_code.push(0xc3);
    stack_reader_code.resize(0x40, 0x90);
    stack_reader_code.extend_from_slice(&[0x8b, 0x44, 0x24, 0xf8, 0xc3]);

    let bad_bytes = build_elf64_full(&stack_reader_code, &[], &[]);
    let bad_rep = Image::parse(&bad_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(bad_prog) = &bad_rep.flow else {
        panic!(
            "expected Ready caller with unverified callee, got: {:?}",
            bad_rep.flow
        );
    };
    let bad_cv = bad_prog.c_valid(false).unwrap();
    let bad_ce = bad_cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing stack reader call evidence");
    assert_eq!(bad_ce.provenance, "unverified_internal_abi");
    assert!(bad_ce.unknown_memory_effects);
}

#[test]
fn validate_accepts_scratch_only_return_def_as_void_and_ignores_stack_barrier_consumer() {
    let mut code = Vec::new();
    let callee_va = TEXT_VA + 0x50;
    // Caller with escaped stack slot + verified memory-writing void callee + scratch-only rax write before ret:
    //   sub rsp, 0x28
    //   mov [rsp+0x10], rdi
    //   lea rdi, [rsp+0x10]
    //   call callee (writes [rdi])
    //   mov eax, [rsi]
    //   add eax, 1
    //   mov [rsi], eax
    //   add rsp, 0x28
    //   ret
    code.extend_from_slice(&[
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0x48, 0x89, 0x7c, 0x24, 0x10, // mov [rsp+0x10], rdi
        0x48, 0x8d, 0x7c, 0x24, 0x10, // lea rdi, [rsp+0x10]
    ]);
    emit_call(&mut code, TEXT_VA, callee_va);
    code.extend_from_slice(&[
        0x48, 0x8b, 0x4c, 0x24, 0x10, // post-call barrier load of escaped slot into rcx
        0x8b, 0x06, // mov eax, [rsi]
        0x83, 0xc0, 0x01, // add eax, 1
        0x89, 0x06, // mov [rsi], eax  (consumes eax as store value!)
        0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
        0xc3, // ret
    ]);
    code.resize(0x50, 0x90);
    // callee: mov dword ptr [rdi], 42; ret
    code.extend_from_slice(&[0xc7, 0x07, 0x2a, 0x00, 0x00, 0x00, 0xc3]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(program) = &rep.flow else {
        panic!(
            "scratch-only return def with verified write call must validate Ready, got: {:?}",
            rep.flow
        );
    };
    let cv = program.c_valid(false).unwrap();
    assert!(
        cv.signature.starts_with("uint32_t "),
        "M4: standalone function must keep its Exit::Return value instead of erasing to void: {}",
        cv.signature
    );
    assert!(cv.return_evidence.exit_def_consumed_internally);
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing callee evidence");
    assert_eq!(ce.provenance, "verified_summary");
    assert!(
        ce.observed_return_consumers.is_empty(),
        "StackLoadBarrier must never count as a return consumer: {:?}",
        ce.observed_return_consumers
    );
}

#[test]
fn void_callee_with_live_scratch_stays_void_and_reports_clobbers() {
    let mut code = Vec::new();
    let callee_va = TEXT_VA + 0x40;
    // Caller: mov rdi, rsi; call void_inc; mov eax, [rsi]; ret
    // (discards call result without reading rax/xmm0).
    code.extend_from_slice(&[0x48, 0x89, 0xf7]);
    emit_call(&mut code, TEXT_VA, callee_va);
    code.extend_from_slice(&[0x8b, 0x06, 0xc3]);
    code.resize(0x40, 0x90);
    // void_inc: mov eax, [rdi]; add eax, 1; mov [rdi], eax; mov r10d, 7; ret
    // Note: eax is left live at ret after being consumed strictly by mov [rdi], eax!
    code.extend_from_slice(&[
        0x8b, 0x07, 0x83, 0xc0, 0x01, 0x89, 0x07, 0x41, 0xba, 0x07, 0x00, 0x00, 0x00, 0xc3,
    ]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let image = Image::parse(&bytes).unwrap();
    let ip = image
        .analyze_interprocedural(Some(Va(TEXT_VA)), SummaryBudget::default())
        .unwrap();
    let summ = ip
        .summaries
        .iter()
        .find(|s| s.callee == callee_va)
        .expect("missing void_inc summary");
    assert_eq!(summ.status, SummaryStatus::Verified);
    assert_eq!(summ.return_kind, ReturnKind::Void);

    let report = image.explain(Some(Va(TEXT_VA))).unwrap();
    let Flow::Ready(program) = &report.flow else {
        panic!("expected Ready, got {:?}", report.flow);
    };
    let call_op = program
        .nodes
        .iter()
        .flat_map(|n| &n.body)
        .find_map(|a| match a.expr {
            Op::AbiCall {
                provenance,
                is_void,
                ..
            } => Some((provenance, is_void)),
            _ => None,
        })
        .expect("expected AbiCall");
    assert_eq!(call_op.0, CallProvenance::VerifiedSummary);

    let cv = program.c_valid(false).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing call evidence");
    assert!(
        ce.observed_return_consumers.is_empty(),
        "void/unconsumed call return must not fabricate return consumers: {:?}",
        ce.observed_return_consumers
    );
    assert!(
        ce.assumed_clobbers.iter().any(|r| r == "r10")
            && ce.assumed_clobbers.iter().any(|r| r == "rax"),
        "assumed_clobbers must list clobbered scratch regs: {:?}",
        ce.assumed_clobbers
    );
    // If lowered as void (when caller-local trial refinement proved void),
    // prototype must be void.
    if call_op.1 {
        assert!(
            cv.source.contains("extern void sub_401040("),
            "void callee prototype must be void:\n{}",
            cv.source
        );
    }

    // A genuinely void callee (`mov dword ptr [rdi], 42; mov r10d, 7; ret`)
    // MUST lower with `is_void = true`, empty `observed_return_consumers`,
    // clobbered `r10`, and `extern void` prototype.
    let mut pure_void = Vec::new();
    pure_void.extend_from_slice(&[0x48, 0x89, 0xf7]);
    emit_call(&mut pure_void, TEXT_VA, callee_va);
    pure_void.extend_from_slice(&[0x8b, 0x06, 0xc3]);
    pure_void.resize(0x40, 0x90);
    pure_void.extend_from_slice(&[
        0xc7, 0x07, 0x2a, 0x00, 0x00, 0x00, // mov dword ptr [rdi], 42
        0x41, 0xba, 0x07, 0x00, 0x00, 0x00, // mov r10d, 7
        0xc3, // ret
    ]);
    let pv_bytes = build_elf64_full(&pure_void, &[], &[]);
    let pv_rep = Image::parse(&pv_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(pv_prog) = &pv_rep.flow else {
        panic!("expected Ready for pure void callee, got {:?}", pv_rep.flow);
    };
    let pv_is_void = pv_prog
        .nodes
        .iter()
        .flat_map(|n| &n.body)
        .find_map(|a| match a.expr {
            Op::AbiCall { is_void, .. } => Some(is_void),
            _ => None,
        })
        .expect("expected AbiCall");
    assert!(
        pv_is_void,
        "genuinely void callee must lower with is_void = true"
    );
    let pv_cv = pv_prog.c_valid(false).unwrap();
    assert!(pv_cv.call_evidence[0].observed_return_consumers.is_empty());
    assert!(
        pv_cv.call_evidence[0]
            .assumed_clobbers
            .iter()
            .any(|r| r == "r10")
    );
    assert!(
        pv_cv.source.contains("extern void sub_401040("),
        "void callee prototype must be void:\n{}",
        pv_cv.source
    );
}

#[test]
fn verified_call_inside_loop_with_pointer_mem_stays_ready_while_unverified_blocks() {
    // 1. Loop calling verified pure leaf alongside pointer load `[r12]` -> Ready!
    let mut ok_code = Vec::new();
    let leaf_va = TEXT_VA + 0x60;
    // push r12; xor eax, eax; mov r12, rdi; loop: mov edi, [r12]; call leaf; sub esi, 1; jne loop; pop r12; ret
    ok_code.extend_from_slice(&[0x41, 0x54, 0x31, 0xc0, 0x49, 0x89, 0xfc]);
    let loop_start = TEXT_VA + ok_code.len() as u64;
    ok_code.extend_from_slice(&[0x41, 0x8b, 0x3c, 0x24]); // mov edi, [r12]
    emit_call(&mut ok_code, TEXT_VA, leaf_va);
    ok_code.extend_from_slice(&[0x83, 0xee, 0x01]); // sub esi, 1
    let jne_rel = (loop_start as i64 - (TEXT_VA + ok_code.len() as u64 + 2) as i64) as i8;
    ok_code.extend_from_slice(&[0x75, jne_rel as u8]);
    ok_code.extend_from_slice(&[0x41, 0x5c, 0xc3]); // pop r12; ret
    ok_code.resize(0x60, 0x90);
    // leaf: add edi, 1; mov eax, edi; ret
    ok_code.extend_from_slice(&[0x83, 0xc7, 0x01, 0x89, 0xf8, 0xc3]);

    let ok_bytes = build_elf64_full(&ok_code, &[], &[]);
    let ok_rep = Image::parse(&ok_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    assert!(
        matches!(ok_rep.flow, Flow::Ready(_)),
        "verified call in loop with pointer mem should stay Ready, got: {:?}",
        ok_rep.flow
    );

    // 2. Loop calling unverified/opaque leaf (`cpuid; ret`) alongside `[r12]` -> Partial!
    let mut bad_code = ok_code.clone();
    bad_code.truncate(0x60);
    bad_code.extend_from_slice(&[0x0f, 0xa2, 0xc3]); // cpuid; ret
    let bad_bytes = build_elf64_full(&bad_code, &[], &[]);
    let bad_rep = Image::parse(&bad_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    assert!(
        matches!(bad_rep.flow, Flow::Partial(_)),
        "unverified call in loop with pointer mem must fail closed to Partial"
    );
}

#[test]
fn bounded_rodata_indirect_call_joins_verified_targets_and_rejects_writable_data() {
    let t0_va = TEXT_VA + 0x60;
    let t1_va = TEXT_VA + 0x80;
    let mut code = Vec::new();
    // Caller:
    //   and edi, 1
    //   lea rax, [rip + disp_to_rodata]
    //   call qword ptr [rax + rdi*8]
    //   ret
    code.extend_from_slice(&[0x83, 0xe7, 0x01]);
    let lea_here = TEXT_VA + code.len() as u64;
    let lea_disp = (RODATA_VA as i64 - (lea_here + 7) as i64) as i32;
    code.extend_from_slice(&[0x48, 0x8d, 0x05]);
    code.extend_from_slice(&lea_disp.to_le_bytes());
    code.extend_from_slice(&[0xff, 0x14, 0xf8, 0xc3]);
    code.resize(0x60, 0x90);
    // t0: mov eax, 10; ret
    code.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]);
    code.resize(0x80, 0x90);
    // t1: mov eax, 20; mov r10d, 1; ret
    code.extend_from_slice(&[0xb8, 20, 0, 0, 0, 0x41, 0xba, 1, 0, 0, 0, 0xc3]);

    let mut rodata = [0u8; 16];
    put64(&mut rodata, 0, t0_va);
    put64(&mut rodata, 8, t1_va);
    let bytes = build_elf64_full(&code, &rodata, &[]);
    let image = Image::parse(&bytes).unwrap();
    let rep = image.explain(Some(Va(TEXT_VA))).unwrap();
    // M1: multi-target bounded indirect calls must stay fail-closed (`Partial`) in `abi_calls`
    // until a dedicated multi-target dispatch IR op exists.
    assert!(
        matches!(rep.flow, Flow::Partial(_)),
        "multi-target bounded RO indirect call must stay Partial in abi_calls, got: {:?}",
        rep.flow
    );

    // Single-target RO indirect pointer promotes cleanly to VerifiedSummary.
    let mut single_code = Vec::new();
    let lea_here_single = TEXT_VA + single_code.len() as u64;
    let lea_disp_single = (RODATA_VA as i64 - (lea_here_single + 7) as i64) as i32;
    single_code.extend_from_slice(&[0x48, 0x8d, 0x05]);
    single_code.extend_from_slice(&lea_disp_single.to_le_bytes());
    single_code.extend_from_slice(&[0xff, 0x10, 0xc3]); // call [rax]; ret
    single_code.resize(0x60, 0x90);
    single_code.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]);
    let mut single_rodata = [0u8; 8];
    put64(&mut single_rodata, 0, t0_va);
    let single_bytes = build_elf64_full(&single_code, &single_rodata, &[]);
    let single_rep = Image::parse(&single_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(single_prog) = &single_rep.flow else {
        panic!(
            "single-target RO indirect call should verify Ready, got: {:?}",
            single_rep.flow
        );
    };
    let single_cv = single_prog.c_valid(false).unwrap();
    assert_eq!(single_cv.call_evidence.len(), 1);
    assert_eq!(single_cv.call_evidence[0].provenance, "verified_summary");

    // Negative control: same table in writable `.data` must fail closed to Partial!
    let mut bad_code = code.clone();
    let lea_disp_rw = (DATA_VA as i64 - (lea_here + 7) as i64) as i32;
    bad_code[6..10].copy_from_slice(&lea_disp_rw.to_le_bytes());
    let bad_bytes = build_elf64_full(&bad_code, &[], &rodata);
    let bad_rep = Image::parse(&bad_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    assert!(
        matches!(bad_rep.flow, Flow::Partial(_)),
        "writable .data indirect call table must fail closed to Partial"
    );
}

#[test]
fn verified_bounded_indirect_mixed_with_opaque_target_never_promotes() {
    let t0_va = TEXT_VA + 0x60;
    let t1_va = TEXT_VA + 0x80;
    let mut code = Vec::new();
    code.extend_from_slice(&[0x83, 0xe7, 0x01]);
    let lea_here = TEXT_VA + code.len() as u64;
    let lea_disp = (RODATA_VA as i64 - (lea_here + 7) as i64) as i32;
    code.extend_from_slice(&[0x48, 0x8d, 0x05]);
    code.extend_from_slice(&lea_disp.to_le_bytes());
    code.extend_from_slice(&[0xff, 0x14, 0xf8, 0xc3]);
    code.resize(0x60, 0x90);
    // t0: mov eax, 10; ret (verified)
    code.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]);
    code.resize(0x80, 0x90);
    // t1: cpuid; ret (opaque/unverified)
    code.extend_from_slice(&[0x0f, 0xa2, 0xc3]);

    let mut rodata = [0u8; 16];
    put64(&mut rodata, 0, t0_va);
    put64(&mut rodata, 8, t1_va);
    let bytes = build_elf64_full(&code, &rodata, &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    if let Flow::Ready(program) = &rep.flow {
        let cv = program.c_valid(false).unwrap();
        assert_ne!(
            cv.call_evidence[0].provenance, "verified_summary",
            "indirect call with an unverified target must NEVER promote to verified_summary"
        );
        assert!(cv.call_evidence[0].unknown_memory_effects);
    }
}

#[test]
fn modref_pointer_write_summary_is_exposed_without_unknown_barrier() {
    let mut code = Vec::new();
    let callee_va = TEXT_VA + 0x40;
    // Caller: mov rdi, rsi; call writer; ret
    code.extend_from_slice(&[0x48, 0x89, 0xf7]);
    emit_call(&mut code, TEXT_VA, callee_va);
    code.push(0xc3);
    code.resize(0x40, 0x90);
    // writer: add dword ptr [rdi + 4], 1; ret
    code.extend_from_slice(&[0x83, 0x47, 0x04, 0x01, 0xc3]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let image = Image::parse(&bytes).unwrap();
    let ip = image
        .analyze_interprocedural(Some(Va(TEXT_VA)), SummaryBudget::default())
        .unwrap();
    let summ = ip
        .summaries
        .iter()
        .find(|s| s.callee == callee_va)
        .expect("missing writer summary");
    assert_eq!(summ.status, SummaryStatus::Verified);
    assert!(!summ.modref.unknown_mem_mod);
    assert!(!summ.modref.is_read_only());
    assert!(summ.modref.modifies_arg_range(7, 4, 32));
    assert!(!summ.modref.may_modify_arg(7, 0, 32));
}

#[test]
fn tail_jump_to_verified_callee_preserves_provenance_and_suppresses_unknown_args() {
    let mut code = Vec::new();
    let callee_va = TEXT_VA + 0x40;
    // Wrapper: jmp callee
    emit_jmp(&mut code, TEXT_VA, callee_va);
    code.resize(0x40, 0x90);
    // Callee: lea eax, [rdi + rsi]; ret
    code.extend_from_slice(&[0x8d, 0x04, 0x37, 0xc3]);
    // Also place a direct caller at +0x80 so BoundaryIndex recognizes callee as a call target.
    code.resize(0x80, 0x90);
    emit_call(&mut code, TEXT_VA + 0x80, callee_va);
    code.push(0xc3);

    let bytes = build_elf64_full(&code, &[], &[]);
    let image = Image::parse(&bytes).unwrap();
    let rep = image.explain(Some(Va(TEXT_VA))).unwrap();
    if let Flow::Ready(program) = &rep.flow {
        let cv = program.c_valid(false).unwrap();
        if let Some(ce) = cv.call_evidence.iter().find(|c| c.target == callee_va) {
            assert!(ce.tail);
            assert!(
                cv.forwarded_tail_call,
                "verified tail call must set CValidOutput.forwarded_tail_call = true"
            );
            assert_eq!(ce.provenance, "verified_summary");
            assert!(!ce.forwarded_args_unknown);
        }
    }
}

#[test]
fn verified_chained_write_callee_promotes_abi_with_unknown_mem_and_keeps_loop_barrier() {
    // 1. Straight-line caller calling a Verified callee with chained struct write:
    //    callee: mov rax, [rdi+0x10]; mov [rax], rsi; mov [rdi+0x10], rax; ret
    let mut code = Vec::new();
    let callee_va = TEXT_VA + 0x40;
    emit_call(&mut code, TEXT_VA, callee_va);
    code.push(0xc3);
    code.resize(0x40, 0x90);
    code.extend_from_slice(&[
        0x48, 0x8b, 0x47, 0x10, // mov rax, [rdi+0x10]
        0x48, 0x89, 0x30, // mov [rax], rsi
        0x48, 0x89, 0x47, 0x10, // mov [rdi+0x10], rax
        0xc3, // ret
    ]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let image = Image::parse(&bytes).unwrap();
    let ip = image
        .analyze_interprocedural(Some(Va(TEXT_VA)), SummaryBudget::default())
        .unwrap();
    let summ = ip
        .summaries
        .iter()
        .find(|s| s.callee == callee_va)
        .expect("missing chained-write callee summary");
    assert_eq!(summ.status, SummaryStatus::Verified);
    assert!(summ.modref.unknown_mem_mod);

    let rep = image.explain(Some(Va(TEXT_VA))).unwrap();
    let Flow::Ready(program) = &rep.flow else {
        panic!(
            "verified chained-write caller should be Ready, got: {:?}",
            rep.flow
        );
    };
    let (prov, writes_mem, unk_mem) = program
        .nodes
        .iter()
        .flat_map(|n| &n.body)
        .find_map(|a| match a.expr {
            Op::AbiCall {
                provenance,
                writes_memory,
                unknown_mem_effects,
                ..
            } => Some((provenance, writes_memory, unknown_mem_effects)),
            _ => None,
        })
        .expect("expected AbiCall");
    assert_eq!(prov, CallProvenance::VerifiedSummary);
    assert!(writes_mem);
    assert!(unk_mem);

    let cv = program.c_valid(false).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing call evidence");
    assert_eq!(ce.provenance, "verified_summary");
    assert!(
        ce.unknown_memory_effects,
        "chained pointer write must honestly report unknown_memory_effects = true"
    );

    // 2. Same Verified chained-write callee inside a loop alongside pointer memory access
    //    MUST still fail closed to Partial (loop pointer barrier preserved!).
    let mut loop_code = Vec::new();
    let loop_callee_va = TEXT_VA + 0x60;
    loop_code.extend_from_slice(&[0x41, 0x54, 0x49, 0x89, 0xfc]); // push r12; mov r12, rdi
    let loop_start = TEXT_VA + loop_code.len() as u64;
    loop_code.extend_from_slice(&[0x41, 0x8b, 0x34, 0x24]); // mov esi, [r12]
    emit_call(&mut loop_code, TEXT_VA, loop_callee_va);
    loop_code.extend_from_slice(&[0x83, 0xea, 0x01]); // sub edx, 1
    let jne_rel = (loop_start as i64 - (TEXT_VA + loop_code.len() as u64 + 2) as i64) as i8;
    loop_code.extend_from_slice(&[0x75, jne_rel as u8]);
    loop_code.extend_from_slice(&[0x41, 0x5c, 0xc3]); // pop r12; ret
    loop_code.resize(0x60, 0x90);
    loop_code.extend_from_slice(&[
        0x48, 0x8b, 0x47, 0x10, 0x48, 0x89, 0x30, 0x48, 0x89, 0x47, 0x10, 0xc3,
    ]);
    let loop_bytes = build_elf64_full(&loop_code, &[], &[]);
    let loop_rep = Image::parse(&loop_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    assert!(
        matches!(loop_rep.flow, Flow::Partial(_)),
        "verified callee with unknown_mem_mod in loop with pointer mem must keep loop barrier"
    );
}

#[test]
fn mixed_exit_paths_with_store_and_compare_stay_consistent_and_ready() {
    // Shape of luaK_setreturns:
    //   mov eax, [rdi]       // eax defined in entry block
    //   test esi, esi
    //   je store_arm
    //   cmp esi, eax         // compares eax in sibling arm before ret!
    //   ret
    // store_arm:
    //   mov [rcx], eax       // stores eax before ret!
    //   ret
    let code = [
        0x8b, 0x07, // mov eax, [rdi]
        0x85, 0xf6, // test esi, esi
        0x74, 0x03, // je +3 (to store_arm at +9)
        0x39, 0xc6, // cmp esi, eax
        0xc3, // ret
        0x89, 0x01, // mov [rcx], eax
        0xc3, // ret
    ];
    let bytes = build_elf64_full(&code, &[], &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(program) = &rep.flow else {
        panic!(
            "mixed store/compare exit paths must remain Ready, got: {:?}",
            rep.flow
        );
    };
    program.validate().unwrap();
    let cv = program.c_valid(false).unwrap();
    assert!(
        cv.signature.starts_with("uint32_t "),
        "eax compared on one exit must stay returning uint32_t (no mixed void/value): {}",
        cv.signature
    );
}

#[test]
fn difftime_import_emits_double_return_with_two_int64_args() {
    use revium_analysis::semantics::Program;
    let program: Program = serde_json::from_value(serde_json::json!({
        "nodes": [{
            "marker": null,
            "start": 0x401000,
            "dominators": [0x401000],
            "phis": [],
            "body": [{
                "output": {"id": 0, "ty": "Float64", "slot": 143},
                "source": {"va": 0x401000, "file": 0x1000, "len": 5},
                "expr": {
                    "AbiCall": {
                        "target": 0x402000,
                        "args": [{"Input": 7}, {"Input": 6}, null, null, null, null],
                        "arg_count": 2,
                        "wide_args": 3,
                        "wide_return": false,
                        "clobbered_mask": 0x0fc7,
                        "provenance": "external_abi_import",
                        "import_name": "difftime",
                        "fp_args": 0,
                        "fp_return": "Float64",
                        "writes_memory": true,
                        "unknown_mem_effects": true,
                        "xmm_clobbered_mask": 65535
                    }
                }
            }],
            "exit": {"Return": {"Def": 0}},
            "end": {"va": 0x401005, "file": 0x1005, "len": 1}
        }]
    }))
    .unwrap();
    let cv = program.c_valid(false).unwrap();
    assert!(
        cv.source
            .contains("extern double difftime(uint64_t, uint64_t);"),
        "expected difftime double(uint64_t, uint64_t) prototype:\n{}",
        cv.source
    );
    assert_eq!(cv.call_evidence[0].fp_return_source, "imported_signature");
    assert_eq!(cv.call_evidence[0].observed_int_args, vec!["rdi", "rsi"]);
    assert!(cv.call_evidence[0].observed_fp_args.is_empty());
}

#[test]
fn m1_multi_target_bounded_indirect_stays_partial_in_abi_calls() {
    let t0_va = TEXT_VA + 0x60;
    let t1_va = TEXT_VA + 0x80;
    let mut code = Vec::new();
    // 2-target RO table in abi_calls must stay Partial (never collapsed to targets[0]).
    code.extend_from_slice(&[0x83, 0xe7, 0x01]);
    let lea_here = TEXT_VA + code.len() as u64;
    let lea_disp = (RODATA_VA as i64 - (lea_here + 7) as i64) as i32;
    code.extend_from_slice(&[0x48, 0x8d, 0x05]);
    code.extend_from_slice(&lea_disp.to_le_bytes());
    code.extend_from_slice(&[0xff, 0x14, 0xf8, 0xc3]);
    code.resize(0x60, 0x90);
    code.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]); // t0
    code.resize(0x80, 0x90);
    code.extend_from_slice(&[0xb8, 20, 0, 0, 0, 0xc3]); // t1

    let mut rodata = [0u8; 16];
    put64(&mut rodata, 0, t0_va);
    put64(&mut rodata, 8, t1_va);
    let bytes = build_elf64_full(&code, &rodata, &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    assert!(
        matches!(rep.flow, Flow::Partial(_)),
        "multi-target bounded indirect call must stay Partial in abi_calls, got: {:?}",
        rep.flow
    );

    // 1-target RO pointer to a noreturn callee (`ud2`) must mark noreturn and NOT queue fallthrough.
    let mut nr_code = Vec::new();
    let nr_target = TEXT_VA + 0x40;
    let lea_nr = TEXT_VA + nr_code.len() as u64;
    let disp_nr = (RODATA_VA as i64 - (lea_nr + 7) as i64) as i32;
    nr_code.extend_from_slice(&[0x48, 0x8d, 0x05]);
    nr_code.extend_from_slice(&disp_nr.to_le_bytes());
    nr_code.extend_from_slice(&[0xff, 0x10]); // call [rax]
    nr_code.extend_from_slice(&[0xb8, 0x7b, 0x00, 0x00, 0x00, 0xc3]); // unreachable fallthrough
    nr_code.resize(0x40, 0x90);
    nr_code.extend_from_slice(&[0x0f, 0x0b]); // ud2 (noreturn)
    let mut nr_rodata = [0u8; 8];
    put64(&mut nr_rodata, 0, nr_target);
    let nr_bytes = build_elf64_full(&nr_code, &nr_rodata, &[]);
    let nr_rep = Image::parse(&nr_bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    if let Flow::Ready(prog) = &nr_rep.flow {
        let nr_cv = prog.c_valid(false).unwrap();
        let ce = nr_cv
            .call_evidence
            .iter()
            .find(|c| c.target == nr_target)
            .expect("missing noreturn RO target call evidence");
        assert!(
            ce.noreturn,
            "single-target RO pointer to noreturn callee must mark noreturn = true"
        );
        assert!(
            !nr_cv.source.contains("123") && !nr_cv.source.contains("0x7b"),
            "unreachable fallthrough after noreturn RO call must not be queued:\n{}",
            nr_cv.source
        );
    }
}

#[test]
fn m5_wrapper_calling_rbp_stack_arg_reader_stays_unverified() {
    let wrapper_va = TEXT_VA + 0x40;
    let inner_va = TEXT_VA + 0x80;
    let mut code = Vec::new();
    // Caller: call wrapper; ret
    emit_call(&mut code, TEXT_VA, wrapper_va);
    code.push(0xc3);
    code.resize(0x40, 0x90);
    // Wrapper: call inner; add eax, 1; ret
    emit_call(&mut code, TEXT_VA, inner_va);
    code.extend_from_slice(&[0x83, 0xc0, 0x01, 0xc3]);
    code.resize(0x80, 0x90);
    // Inner: push rbp; mov rbp, rsp; mov eax, [rbp+16]; pop rbp; ret
    code.extend_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x8b, 0x45, 0x10, 0x5d, 0xc3]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(program) = &rep.flow else {
        panic!(
            "expected Ready caller with unverified wrapper, got: {:?}",
            rep.flow
        );
    };
    let cv = program.c_valid(false).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == wrapper_va)
        .expect("missing wrapper call evidence");
    assert_eq!(
        ce.provenance, "unverified_internal_abi",
        "wrapper calling rbp stack-arg reader must never promote to verified_summary"
    );
    assert!(ce.unknown_memory_effects);
}

#[test]
fn m7_sysv_sparse_xmm1_without_xmm0_preserves_slot_placeholder() {
    let callee_va = TEXT_VA + 0x40;
    let mut code = Vec::new();
    // Caller: call callee; ret
    emit_call(&mut code, TEXT_VA, callee_va);
    code.push(0xc3);
    code.resize(0x40, 0x90);
    // Callee reads ONLY edi (slot 0 GPR) and xmm1 (XMM slot 1 — NOT xmm0!):
    //   cvtsi2sd xmm2, edi
    //   addsd xmm2, xmm1
    //   movsd xmm0, xmm2
    //   ret
    code.extend_from_slice(&[
        0xf2, 0x0f, 0x2a, 0xd7, // cvtsi2sd xmm2, edi
        0xf2, 0x0f, 0x58, 0xd1, // addsd xmm2, xmm1
        0xf2, 0x0f, 0x10, 0xc2, // movsd xmm0, xmm2
        0xc3, // ret
    ]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    let Flow::Ready(program) = &rep.flow else {
        panic!(
            "sparse SysV xmm1 caller should be Ready, got: {:?}",
            rep.flow
        );
    };
    program.validate().unwrap();
    let (arg_count, fp_args, args) = program
        .nodes
        .iter()
        .flat_map(|n| &n.body)
        .find_map(|a| match a.expr {
            Op::AbiCall {
                arg_count,
                fp_args,
                args,
                ..
            } => Some((arg_count, fp_args, args)),
            _ => None,
        })
        .expect("expected AbiCall");
    assert_eq!(arg_count, 3, "sparse xmm1 must keep placeholder for xmm0");
    assert_eq!(
        fp_args, 0b110,
        "slots 1 (xmm0 placeholder) and 2 (xmm1) must be FP"
    );
    assert!(args[0].is_some(), "slot 0 must be edi");
    assert!(
        args[1].is_none(),
        "slot 1 must remain None placeholder for unused xmm0"
    );
    assert!(args[2].is_some(), "slot 2 must be xmm1");

    let cv = program.c_valid(false).unwrap();
    let ce = cv
        .call_evidence
        .iter()
        .find(|c| c.target == callee_va)
        .expect("missing callee evidence");
    assert_eq!(ce.provenance, "verified_summary");
    assert_eq!(ce.observed_int_args, vec!["rdi"]);
    assert_eq!(ce.observed_fp_args, vec!["xmm1"]);
    assert!(
        cv.source
            .contains("extern double sub_401040(uint32_t, double, double);"),
        "expected 3-param extern prototype without compacting xmm1:\n{}",
        cv.source
    );
}

#[test]
fn m8_validate_rejects_forged_abi_call_flags_and_void_call_use() {
    use revium_analysis::semantics::Program;

    let make_prog = |expr: serde_json::Value,
                     exit: serde_json::Value,
                     extra_body: Vec<serde_json::Value>|
     -> Program {
        let mut body = vec![serde_json::json!({
            "output": {"id": 0, "ty": "Word32", "slot": 0},
            "source": {"va": 0x401000, "file": 0x1000, "len": 5},
            "expr": expr,
        })];
        body.extend(extra_body);
        let p: Program = serde_json::from_value(serde_json::json!({
            "nodes": [{
                "marker": null,
                "start": 0x401000,
                "dominators": [0x401000],
                "phis": [],
                "body": body,
                "exit": exit,
                "end": {"va": 0x401005, "file": 0x1005, "len": 1}
            }]
        }))
        .unwrap();
        p.validate().unwrap();
        p
    };

    let try_validate = |expr: serde_json::Value,
                        exit: serde_json::Value,
                        extra_body: Vec<serde_json::Value>|
     -> Result<(), String> {
        let mut body = vec![serde_json::json!({
            "output": {"id": 0, "ty": "Word32", "slot": 0},
            "source": {"va": 0x401000, "file": 0x1000, "len": 5},
            "expr": expr,
        })];
        body.extend(extra_body);
        serde_json::from_value::<Program>(serde_json::json!({
            "nodes": [{
                "marker": null,
                "start": 0x401000,
                "dominators": [0x401000],
                "phis": [],
                "body": body,
                "exit": exit,
                "end": {"va": 0x401005, "file": 0x1005, "len": 1}
            }]
        }))
        .map_err(|e| e.to_string())
        .and_then(|p| p.validate().map_err(|e| e.to_string()))
    };

    let void_ok = serde_json::json!({
        "AbiCall": {
            "target": 0x402000,
            "args": [null, null, null, null, null, null],
            "arg_count": 0,
            "wide_args": 0,
            "wide_return": false,
            "clobbered_mask": 0,
            "provenance": "verified_summary",
            "is_void": true,
            "writes_memory": false,
            "unknown_mem_effects": false
        }
    });
    // Baseline valid void call with Return(None) must pass.
    let _ = make_prog(void_ok.clone(), serde_json::json!({"Return": null}), vec![]);

    let bad_cases = [
        (
            "void_unverified",
            "invalid void ABI call flags",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [null,null,null,null,null,null], "arg_count": 0, "wide_args": 0, "wide_return": false, "clobbered_mask": 0, "provenance": "unverified_internal_abi", "is_void": true, "writes_memory": true, "unknown_mem_effects": true}}),
        ),
        (
            "void_fp_return",
            "invalid ABI call",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [null,null,null,null,null,null], "arg_count": 0, "wide_args": 0, "wide_return": false, "clobbered_mask": 0, "provenance": "verified_summary", "is_void": true, "fp_return": "Float64"}}),
        ),
        (
            "void_wide_return",
            "invalid void ABI call flags",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [null,null,null,null,null,null], "arg_count": 0, "wide_args": 0, "wide_return": true, "clobbered_mask": 0, "provenance": "verified_summary", "is_void": true}}),
        ),
        (
            "fp_single_outside_fp_args",
            "fp_single_mask",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [{"Input": 7},null,null,null,null,null], "arg_count": 1, "wide_args": 0, "wide_return": false, "clobbered_mask": 0, "provenance": "verified_summary", "fp_args": 0, "fp_single_mask": 1}}),
        ),
        (
            "ptr_overlaps_fp",
            "pointer_args bit cannot overlap fp_args",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [{"Input": 143},null,null,null,null,null], "arg_count": 1, "wide_args": 1, "wide_return": false, "clobbered_mask": 0, "provenance": "verified_summary", "fp_args": 1, "pointer_args": 1}}),
        ),
        (
            "ptr_outside_arg_mask",
            "pointer_args bit exceeds arg_count",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [null,null,null,null,null,null], "arg_count": 0, "wide_args": 0, "wide_return": false, "clobbered_mask": 0, "provenance": "verified_summary", "pointer_args": 1}}),
        ),
        (
            "unk_mem_without_writes",
            "unknown_mem_effects requires writes_memory",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [null,null,null,null,null,null], "arg_count": 0, "wide_args": 0, "wide_return": false, "clobbered_mask": 0, "provenance": "verified_summary", "writes_memory": false, "unknown_mem_effects": true}}),
        ),
        (
            "unverified_without_writes",
            "unknown_mem_effects requires writes_memory",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [null,null,null,null,null,null], "arg_count": 0, "wide_args": 0, "wide_return": false, "clobbered_mask": 0, "provenance": "unverified_internal_abi", "writes_memory": false, "unknown_mem_effects": true}}),
        ),
        (
            "unverified_without_unk_mem",
            "non-verified ABI call must set writes_memory and unknown_mem_effects",
            serde_json::json!({"AbiCall": {"target": 0x402000, "args": [null,null,null,null,null,null], "arg_count": 0, "wide_args": 0, "wide_return": false, "clobbered_mask": 0, "provenance": "unverified_internal_abi", "writes_memory": true, "unknown_mem_effects": false}}),
        ),
    ];
    for (name, needle, expr) in bad_cases {
        let err = try_validate(expr, serde_json::json!({"Return": null}), vec![])
            .expect_err(&format!("expected validate rejection for {name}"));
        assert!(
            err.contains(needle),
            "case {name}: expected error containing {needle:?}, got: {err}"
        );
    }

    // Void call def used in Return(Some), body op, and Exit::Switch must be rejected!
    let ret_err = try_validate(
        void_ok.clone(),
        serde_json::json!({"Return": {"Def": 0}}),
        vec![],
    )
    .expect_err("void call def in Return(Some) must be rejected");
    assert!(
        ret_err.contains("void call result"),
        "unexpected error: {ret_err}"
    );
    let body_err = try_validate(
        void_ok.clone(),
        serde_json::json!({"Return": null}),
        vec![serde_json::json!({
            "output": {"id": 1, "ty": "Word32", "slot": 1},
            "source": {"va": 0x401005, "file": 0x1005, "len": 3},
            "expr": {"Add32": [{"Def": 0}, {"Input": 7}]}
        })],
    )
    .expect_err("void call def in body op must be rejected");
    assert!(
        body_err.contains("void call result"),
        "unexpected error: {body_err}"
    );
    let sw_prog: Program = serde_json::from_value(serde_json::json!({
        "nodes": [
            {
                "marker": null,
                "start": 0x401000,
                "dominators": [0x401000],
                "phis": [],
                "body": [{
                    "output": {"id": 0, "ty": "Word32", "slot": 0},
                    "source": {"va": 0x401000, "file": 0x1000, "len": 5},
                    "expr": void_ok
                }],
                "exit": {
                    "Switch": {
                        "selector": {"Def": 0},
                        "cases": [[0, 0x401010], [1, 0x401020]],
                        "default": 0x401030,
                        "default_edge": true,
                        "table": {"va": 0x402000, "file": 0x2000, "len": 8},
                        "source": {"va": 0x401000, "file": 0x1000, "len": 2},
                        "clobbered_mask": 0
                    }
                },
                "end": {"va": 0x401005, "file": 0x1005, "len": 2}
            },
            {
                "marker": null,
                "start": 0x401010,
                "dominators": [0x401000, 0x401010],
                "phis": [],
                "body": [],
                "exit": {"Return": null},
                "end": {"va": 0x401010, "file": 0x1010, "len": 1}
            },
            {
                "marker": null,
                "start": 0x401020,
                "dominators": [0x401000, 0x401020],
                "phis": [],
                "body": [],
                "exit": {"Return": null},
                "end": {"va": 0x401020, "file": 0x1020, "len": 1}
            },
            {
                "marker": null,
                "start": 0x401030,
                "dominators": [0x401000, 0x401030],
                "phis": [],
                "body": [],
                "exit": {"Return": null},
                "end": {"va": 0x401030, "file": 0x1030, "len": 1}
            }
        ]
    }))
    .unwrap();
    let sw_err = sw_prog
        .validate()
        .expect_err("void call def in Exit::Switch must be rejected")
        .to_string();
    assert!(
        sw_err.contains("void call result"),
        "unexpected error: {sw_err}"
    );
}

#[test]
fn s1_negative_modref_write_offset_invalidates_below_escaped_min_offset() {
    let callee_va = TEXT_VA + 0x50;
    let mut code = Vec::new();
    // Caller:
    //   sub rsp, 0x18
    //   mov dword ptr [rsp], 0x11       (lower slot, NOT directly escaped!)
    //   mov dword ptr [rsp+8], 0x22     (higher slot, passed as rdi -> escaped_min_offset = 8)
    //   lea rdi, [rsp+8]
    //   call callee                     (writes [rdi - 8] -> hits [rsp]!)
    //   mov eax, [rsp]                  (MUST reload, NOT constant-forward 0x11!)
    //   add rsp, 0x18
    //   ret
    code.extend_from_slice(&[
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0xc7, 0x04, 0x24, 0x11, 0x00, 0x00, 0x00, // mov dword ptr [rsp], 0x11
        0xc7, 0x44, 0x24, 0x08, 0x22, 0x00, 0x00, 0x00, // mov dword ptr [rsp+8], 0x22
        0x48, 0x8d, 0x7c, 0x24, 0x08, // lea rdi, [rsp+8]
    ]);
    emit_call(&mut code, TEXT_VA, callee_va);
    code.extend_from_slice(&[
        0x8b, 0x04, 0x24, // mov eax, [rsp]
        0x48, 0x83, 0xc4, 0x18, // add rsp, 0x18
        0xc3, // ret
    ]);
    code.resize(0x50, 0x90);
    // callee: mov dword ptr [rdi - 8], 0x99; ret
    code.extend_from_slice(&[0xc7, 0x47, 0xf8, 0x99, 0x00, 0x00, 0x00, 0xc3]);

    let bytes = build_elf64_full(&code, &[], &[]);
    let rep = Image::parse(&bytes)
        .unwrap()
        .explain(Some(Va(TEXT_VA)))
        .unwrap();
    match &rep.flow {
        Flow::Partial(_) => {
            // S1: negative ModRef write offset [rdi-8] invalidated [rsp+0] below
            // `escaped_min_offset = 8`, so abi_calls fails closed rather than
            // constant-forwarding the stale 0x11!
            let abi_stop = rep
                .diagnostics
                .as_ref()
                .and_then(|d| d.abi.as_ref())
                .map(|s| s.reason.as_str());
            assert_eq!(
                abi_stop,
                Some("no common stack definition"),
                "expected S1 invalidation at [rsp+0], got diagnostics: {:?}",
                rep.diagnostics
            );
        }
        Flow::Ready(program) => {
            let prog_json = serde_json::to_value(program).unwrap();
            let returned_const_11 = prog_json["nodes"].as_array().unwrap().iter().any(|n| {
                if let Some(def_id) = n["exit"]["Return"]["Def"].as_u64() {
                    n["body"].as_array().unwrap().iter().any(|a| {
                        a["output"]["id"].as_u64() == Some(def_id)
                            && a["expr"]["Constant32"].as_u64() == Some(0x11)
                    })
                } else {
                    false
                }
            });
            assert!(
                !returned_const_11,
                "S1: negative ModRef write offset [rdi-8] must invalidate [rsp+0] below escaped_min_offset=8"
            );
            let has_barrier_or_reload = program
                .nodes
                .iter()
                .flat_map(|n| &n.body)
                .any(|a| matches!(a.expr, Op::StackLoadBarrier { .. } | Op::Reload { .. }));
            assert!(
                has_barrier_or_reload,
                "expected fresh StackLoadBarrier/Reload after negative ModRef write"
            );
        }
    }
}
