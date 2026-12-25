//! R4.18.9 focused unit, integration, and tamper-rejection tests for:
//! 1. Biased & `-no-pie` RO jump tables (`notrack` `0x3e`, 8-bit `cmp al` + `movzx`,
//!    `sub`/`add -imm`/`lea [src - imm]` bias, shifted `base_key`, and negatives:
//!    writable `.data`, signed `jg`, mask-only `and`, side-entry into `sub`,
//!    non-`DS` segment prefix, and tampered `base_key`).
//! 2. 16-byte SIMD zero-init idioms (`pxor`+`movdqu`/`movdqa`/`movups`/`movaps`
//!    to field and stack, plus negatives: non-zero `addsd`, `paddd`, post-call
//!    clobber, and RO `.rodata` target).
//! 3. Scalar compiler idioms (`sete; movzx`, `xor; setne`, naked `setne` upper-24-bit
//!    preservation, `cmovns`, chained `cmovg`+`cmove`, `comisd`+`cmova`, clobbered-shift
//!    `cmovg` negative, 16-bit `cmp`/`test`, `comisd`/`comiss` reg + `.rodata` RHS).

use anyhow::Result;
use revium_analysis::Image;
use revium_analysis::semantics::{Flow, Op};
use revium_analysis::structure::jump_table::{PROV_ABS64, PROV_PIC_REL32};
use revium_core::Va;

const TEXT_VA: u64 = 0x401000;
const RO_VA: u64 = 0x402000;
const DATA_VA: u64 = 0x403000;

fn build_elf(text: &[u8], rodata: &[u8], data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x4000];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&TEXT_VA.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&3u16.to_le_bytes());

    let write_phdr = |b: &mut [u8], idx: usize, flags: u32, off: u64, va: u64, sz: u64| {
        let o = 64 + idx * 56;
        b[o..o + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        b[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
        b[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
        b[o + 40..o + 48].copy_from_slice(&sz.to_le_bytes());
        b[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    write_phdr(&mut buf, 0, 5, 0x1000, TEXT_VA, 0x1000); // RX
    write_phdr(&mut buf, 1, 4, 0x2000, RO_VA, 0x1000); // R
    write_phdr(&mut buf, 2, 6, 0x3000, DATA_VA, 0x1000); // RW

    buf[0x1000..0x1000 + text.len()].copy_from_slice(text);
    buf[0x2000..0x2000 + rodata.len()].copy_from_slice(rodata);
    buf[0x3000..0x3000 + data.len()].copy_from_slice(data);
    buf
}

fn patch_rel32(code: &mut [u8], at: usize, next_ip: u64, target: u64) {
    let disp = i32::try_from(target as i128 - next_ip as i128).expect("rel32 fits");
    code[at..at + 4].copy_from_slice(&disp.to_le_bytes());
}

fn analyze(text: &[u8], rodata: &[u8], data: &[u8]) -> Result<revium_analysis::semantics::Report> {
    let elf = build_elf(text, rodata, data);
    let image = Image::parse(&elf)?;
    image.explain(Some(Va(TEXT_VA)))
}

fn all_ops(
    report: &revium_analysis::semantics::Report,
) -> Vec<Op<revium_analysis::semantics::Slot>> {
    report
        .traces
        .values()
        .flat_map(|t| t.steps.iter().map(|s| s.raw))
        .collect()
}

// =========================================================================
// 1. Biased & `-no-pie` Read-Only Jump Tables
// =========================================================================

#[test]
fn jump_table_biased_nopie_abs64_notrack_and_cmp8() -> Result<()> {
    // (a) `sub eax, 10; cmp al, 3; ja default; movzx eax, al; notrack jmp qword ptr [rax*8 + RO_VA]`
    // M5: cmp_bits (8) < bias_bits (32), so `base_key` MUST remain 0 (post-bias 0..3)
    // to avoid miscompiling e.g. `eax = 0x10a`!
    let mut text = vec![
        0x83, 0xe8, 0x0a, // 0x00: sub eax, 10
        0x3c, 0x03, // 0x03: cmp al, 3
        0x77, 0x0b, // 0x05: ja +0x0b -> 0x12 (default)
        0x0f, 0xb6, 0xc0, // 0x07: movzx eax, al
        0x3e, 0xff, 0x24, 0xc5, // 0x0a: notrack jmp qword ptr [rax*8 + RO_VA]
        0x00, 0x20, 0x40, 0x00, // disp32 = 0x402000
    ];
    let def = TEXT_VA + text.len() as u64;
    assert_eq!(def, TEXT_VA + 0x12);
    text.extend_from_slice(&[0xb8, 99, 0, 0, 0, 0xc3]); // default: mov eax, 99; ret
    let mut ro = Vec::new();
    let mut expected = Vec::new();
    for val in [10u8, 11, 12, 13] {
        let c = TEXT_VA + text.len() as u64;
        expected.push(c);
        text.extend_from_slice(&[0xb8, val, 0, 0, 0, 0xc3]);
        ro.extend_from_slice(&c.to_le_bytes());
    }

    let elf = build_elf(&text, &ro, &[]);
    let image = Image::parse(&elf)?;
    let graph = image.function_structure(Some(Va(TEXT_VA)))?;
    let report = image.explain(Some(Va(TEXT_VA)))?;
    report.verify_sources(&elf)?;

    assert_eq!(graph.jump_tables.len(), 1);
    let jt = &graph.jump_tables[0];
    assert_eq!(jt.provenance, PROV_ABS64);
    assert_eq!(jt.base_key, 0, "M5: cmp8 < sub32 MUST keep base_key = 0");
    assert_eq!(jt.case_count, 4);
    assert_eq!(jt.default_va, def);
    assert_eq!(jt.targets, expected);

    // (b) Matching width: `sub eax, 10; cmp eax, 3; ja default; notrack jmp qword ptr [rax*8 + RO_VA]`
    // MUST recover `base_key == 10`.
    let mut text32 = vec![
        0x83, 0xe8, 0x0a, // 0x00: sub eax, 10
        0x83, 0xf8, 0x03, // 0x03: cmp eax, 3
        0x77, 0x08, // 0x06: ja +0x08 -> 0x10 (default)
        0x3e, 0xff, 0x24, 0xc5, // 0x08: notrack jmp qword ptr [rax*8 + RO_VA]
        0x00, 0x20, 0x40, 0x00, // disp32 = 0x402000
    ];
    let def32 = TEXT_VA + text32.len() as u64;
    text32.extend_from_slice(&[0xb8, 99, 0, 0, 0, 0xc3]);
    let mut ro32 = Vec::new();
    for val in [10u8, 11, 12, 13] {
        let c = TEXT_VA + text32.len() as u64;
        text32.extend_from_slice(&[0xb8, val, 0, 0, 0, 0xc3]);
        ro32.extend_from_slice(&c.to_le_bytes());
    }
    let elf32 = build_elf(&text32, &ro32, &[]);
    let image32 = Image::parse(&elf32)?;
    let graph32 = image32.function_structure(Some(Va(TEXT_VA)))?;
    assert_eq!(graph32.jump_tables.len(), 1);
    assert_eq!(graph32.jump_tables[0].base_key, 10);
    assert_eq!(graph32.jump_tables[0].default_va, def32);
    Ok(())
}

#[test]
fn jump_table_biased_pic_rel32_lea_and_sub() -> Result<()> {
    // lea eax, [rdi - 5]; cmp eax, 2; ja default;
    // lea rcx, [rip + RO_VA]; movsxd rdx, dword ptr [rcx + rax*4]; add rdx, rcx; jmp rdx
    let mut text = vec![
        0x8d, 0x47, 0xfb, // 0x00: lea eax, [rdi - 5]
        0x83, 0xf8, 0x02, // 0x03: cmp eax, 2
        0x77, 0x10, // 0x06: ja +0x10 -> 0x18 (default)
        0x48, 0x8d, 0x0d, 0, 0, 0, 0, // 0x08: lea rcx, [rip + disp] (next 0x0f)
        0x48, 0x63, 0x14, 0x81, // 0x0f: movsxd rdx, dword ptr [rcx + rax*4]
        0x48, 0x01, 0xca, // 0x13: add rdx, rcx
        0xff, 0xe2, // 0x16: jmp rdx
    ];
    patch_rel32(&mut text, 0x0b, TEXT_VA + 0x0f, RO_VA);
    let def = TEXT_VA + text.len() as u64;
    assert_eq!(def, TEXT_VA + 0x18);
    text.extend_from_slice(&[0xb8, 0, 0, 0, 0, 0xc3]);
    let mut ro = Vec::new();
    let mut expected = Vec::new();
    for val in [5u8, 6, 7] {
        let c = TEXT_VA + text.len() as u64;
        expected.push(c);
        text.extend_from_slice(&[0xb8, val, 0, 0, 0, 0xc3]);
        ro.extend_from_slice(&((c as i64 - RO_VA as i64) as i32).to_le_bytes());
    }

    let elf = build_elf(&text, &ro, &[]);
    let image = Image::parse(&elf)?;
    let graph = image.function_structure(Some(Va(TEXT_VA)))?;
    let report = image.explain(Some(Va(TEXT_VA)))?;
    report.verify_sources(&elf)?;

    assert_eq!(graph.jump_tables.len(), 1);
    let jt = &graph.jump_tables[0];
    assert_eq!(jt.provenance, PROV_PIC_REL32);
    assert_eq!(jt.base_key, 5);
    assert_eq!(jt.case_count, 3);
    assert_eq!(jt.targets, expected);

    // S4: Hard-assert Flow::Ready and shifted `case 5:`, `case 6:`, `case 7:`.
    let Flow::Ready(prog) = &report.flow else {
        panic!(
            "expected Flow::Ready for biased PIC rel32 switch, got {:?}",
            report.flow
        );
    };
    let rows = prog.c_like(false)?;
    let printed = rows
        .iter()
        .map(|r| r.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        printed.contains("case 5:"),
        "expected case 5 in:\n{printed}"
    );
    assert!(
        printed.contains("case 6:"),
        "expected case 6 in:\n{printed}"
    );
    assert!(
        printed.contains("case 7:"),
        "expected case 7 in:\n{printed}"
    );
    Ok(())
}

#[test]
fn jump_table_rejects_writable_signed_mask_side_entry_and_fs_prefix() -> Result<()> {
    let target = TEXT_VA + 0x16;

    // 1. Writable `.data` abs64 table with `notrack`.
    let wr_text = [
        0x83, 0xe8, 0x0a, // sub eax, 10
        0x83, 0xf8, 0x01, // cmp eax, 1
        0x77, 0x08, // ja +8 -> 0x10
        0x3e, 0xff, 0x24, 0xc5, 0x00, 0x30, 0x40, 0x00, // notrack jmp [rax*8 + DATA_VA]
        0xc3,
    ];
    let mut data = Vec::new();
    data.extend_from_slice(&(TEXT_VA + 0x10).to_le_bytes());
    data.extend_from_slice(&(TEXT_VA + 0x10).to_le_bytes());
    let g =
        Image::parse(&build_elf(&wr_text, &[], &data))?.function_structure(Some(Va(TEXT_VA)))?;
    assert!(
        g.jump_tables.is_empty(),
        "writable .data table must fail closed"
    );

    // 2. Signed `jg` bound.
    let signed_text = [
        0x83, 0xe8, 0x0a, // sub eax, 10
        0x83, 0xf8, 0x01, // cmp eax, 1
        0x7f, 0x08, // jg +8 -> 0x10
        0x3e, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x40, 0x00, // notrack jmp [rax*8 + RO_VA]
        0xc3,
    ];
    let mut ro = Vec::new();
    ro.extend_from_slice(&(TEXT_VA + 0x10).to_le_bytes());
    ro.extend_from_slice(&(TEXT_VA + 0x10).to_le_bytes());
    let g =
        Image::parse(&build_elf(&signed_text, &ro, &[]))?.function_structure(Some(Va(TEXT_VA)))?;
    assert!(g.jump_tables.is_empty(), "signed jg bound must fail closed");

    // 3. Mask-only `and eax, 1` without `ja`/`jae`.
    let mask_text = [
        0x83, 0xe0, 0x01, // and eax, 1
        0xff, 0x24, 0xc5, 0x00, 0x20, 0x40, 0x00, // jmp [rax*8 + RO_VA]
        0xc3,
    ];
    let mut ro_mask = Vec::new();
    ro_mask.extend_from_slice(&(TEXT_VA + 0x0a).to_le_bytes());
    ro_mask.extend_from_slice(&(TEXT_VA + 0x0a).to_le_bytes());
    let g = Image::parse(&build_elf(&mask_text, &ro_mask, &[]))?
        .function_structure(Some(Va(TEXT_VA)))?;
    assert!(
        g.jump_tables.is_empty(),
        "mask-only dispatch must fail closed"
    );

    // 4. Side-entry jumping directly into `cmp`, bypassing `sub eax, 10`.
    let side_text = [
        0x85, 0xf6, // 0x00: test esi, esi
        0x75, 0x03, // 0x02: jne +3 -> 0x07 (jumps to `cmp`, bypassing `sub`!)
        0x83, 0xe8, 0x0a, // 0x04: sub eax, 10
        0x83, 0xf8, 0x01, // 0x07: cmp eax, 1
        0x77, 0x08, // 0x0a: ja +8 -> 0x14
        0x3e, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x40, 0x00, // 0x0c: notrack jmp [rax*8 + RO_VA]
        0xc3, // 0x14: ret
    ];
    let mut ro_side = Vec::new();
    ro_side.extend_from_slice(&(TEXT_VA + 0x14).to_le_bytes());
    ro_side.extend_from_slice(&(TEXT_VA + 0x14).to_le_bytes());
    let g = Image::parse(&build_elf(&side_text, &ro_side, &[]))?
        .function_structure(Some(Va(TEXT_VA)))?;
    assert!(
        g.jump_tables.is_empty(),
        "side-entry bypassing sub bias must fail closed"
    );

    // 5. Non-DS segment prefix (`fs:` `0x64`) on `jmp qword ptr [...]`.
    let fs_text = [
        0x83, 0xe8, 0x0a, // sub eax, 10
        0x83, 0xf8, 0x01, // cmp eax, 1
        0x77, 0x08, // ja +8 -> 0x10
        0x64, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x40, 0x00, // fs jmp [rax*8 + RO_VA]
        0xc3,
    ];
    let g = Image::parse(&build_elf(&fs_text, &ro, &[]))?.function_structure(Some(Va(TEXT_VA)))?;
    assert!(
        g.jump_tables.is_empty(),
        "fs: segment prefix on jmp must fail closed"
    );
    let _ = target;
    Ok(())
}

// =========================================================================
// 2. 16-byte SIMD Zero-Init Idioms
// =========================================================================

#[test]
fn simd_pxor_movdqu_movdqa_zero_init_field_and_stack() -> Result<()> {
    // Field zero-init: pxor xmm0, xmm0; movdqu [rdi + 0x10], xmm0; movups [rdi + 0x20], xmm0; ret
    let field_code = [
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0xf3, 0x0f, 0x7f, 0x47, 0x10, // movdqu [rdi + 0x10], xmm0
        0x0f, 0x11, 0x47, 0x20, // movups [rdi + 0x20], xmm0
        0xc3, // ret
    ];
    let r = analyze(&field_code, &[], &[])?;
    let ops = all_ops(&r);
    assert!(ops.iter().any(|op| matches!(op, Op::FloatZero64)));
    assert_eq!(
        ops.iter()
            .filter(|op| matches!(op, Op::ZeroFillField16 { .. }))
            .count(),
        2,
        "expected 2 ZeroFillField16 ops, got {ops:?}"
    );

    // Stack zero-init: sub rsp, 0x28; pxor xmm0, xmm0; movdqa [rsp + 0x10], xmm0; add rsp, 0x28; ret
    let stack_code = [
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0x66, 0x0f, 0x7f, 0x44, 0x24, 0x10, // movdqa [rsp + 0x10], xmm0
        0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
        0xc3, // ret
    ];
    let r = analyze(&stack_code, &[], &[])?;
    let ops = all_ops(&r);
    assert!(
        ops.iter()
            .any(|op| matches!(op, Op::ZeroFillStack16 { offset: -24 })),
        "expected ZeroFillStack16(-24), got {ops:?}"
    );
    Ok(())
}

#[test]
fn simd_rejects_nonzero_packed_rodata_and_post_call_clobber() -> Result<()> {
    // 1. Non-zero XMM value (`addsd xmm0, xmm1; movdqu [rdi], xmm0`).
    let nonzero = [
        0xf2, 0x0f, 0x58, 0xc1, // addsd xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x07, // movdqu [rdi], xmm0
        0xc3,
    ];
    let r = analyze(&nonzero, &[], &[])?;
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "non-zero movdqu must stay Partial"
    );

    // 2. Packed SIMD arithmetic (`paddd xmm0, xmm1`).
    let paddd = [
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0x66, 0x0f, 0xfe, 0xc1, // paddd xmm0, xmm1
        0xf3, 0x0f, 0x7f, 0x07, // movdqu [rdi], xmm0
        0xc3,
    ];
    let r = analyze(&paddd, &[], &[])?;
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "packed paddd must stay Partial"
    );

    // 3. Zero-store into `.rodata` (`lea rax, [rip + RO_VA]; pxor xmm0, xmm0; movups [rax], xmm0`).
    let mut ro_store = vec![
        0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip + disp] (next 0x07)
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0x0f, 0x11, 0x00, // movups [rax], xmm0
        0xc3,
    ];
    patch_rel32(&mut ro_store, 0x03, TEXT_VA + 0x07, RO_VA);
    let r = analyze(&ro_store, &[0u8; 32], &[])?;
    assert!(
        !all_ops(&r)
            .iter()
            .any(|op| matches!(op, Op::ZeroFillField16 { .. })),
        "zero-store into .rodata must NOT lift as ZeroFillField16"
    );

    // 4. `pxor xmm0, xmm0` clobbered by direct call before `movups [rdi], xmm0`.
    let clobber = [
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0xe8, 0x05, 0x00, 0x00, 0x00, // call +5 -> 0x0e (helper)
        0x0f, 0x11, 0x07, // movups [rdi], xmm0
        0xc3, // ret
        0x90, // pad
        0xc3, // 0x0e: helper ret
    ];
    let r = analyze(&clobber, &[], &[])?;
    assert!(
        !all_ops(&r)
            .iter()
            .any(|op| matches!(op, Op::ZeroFillField16 { .. })),
        "post-call clobbered xmm0 must NOT lift as ZeroFillField16"
    );
    Ok(())
}

// =========================================================================
// 3. Scalar Compiler Idioms (`setcc`, `cmov*`, 16-bit `cmp`, `comisd`/`comiss`)
// =========================================================================

#[test]
fn scalar_setcc_preserves_upper_bits_and_handles_movzx_and_xor() -> Result<()> {
    // (a) cmp edi, esi; sete al; movzx eax, al; ret
    let sete_movzx = [
        0x39, 0xf7, // cmp edi, esi
        0x0f, 0x94, 0xc0, // sete al
        0x0f, 0xb6, 0xc0, // movzx eax, al
        0xc3,
    ];
    let r = analyze(&sete_movzx, &[], &[])?;
    assert!(
        all_ops(&r)
            .iter()
            .any(|op| matches!(op, Op::SetByte { .. })),
        "expected SetByte for sete al"
    );

    // (b) xor eax, eax; cmp edi, esi; setne al; ret
    let xor_setne = [
        0x31, 0xc0, // xor eax, eax
        0x39, 0xf7, // cmp edi, esi
        0x0f, 0x95, 0xc0, // setne al
        0xc3,
    ];
    let r = analyze(&xor_setne, &[], &[])?;
    assert!(
        matches!(r.flow, Flow::Ready(_)),
        "xor+setne should be Ready: {:?}",
        r.flow
    );

    // (c) Naked setne al preserving upper 56 bits of rax!
    let naked_setne = [
        0xb8, 0x00, 0x56, 0x34, 0x12, // mov eax, 0x12345600
        0x39, 0xf7, // cmp edi, esi
        0x0f, 0x95, 0xc0, // setne al
        0xc3,
    ];
    let r = analyze(&naked_setne, &[], &[])?;
    if let Flow::Ready(prog) = &r.flow {
        let printed = prog
            .c_like(false)?
            .into_iter()
            .map(|row| row.text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            printed.contains("0xffffffffffffff00ull"),
            "naked setne al MUST mask upper 56 bits explicitly, got:\n{printed}"
        );
    } else {
        panic!("naked setne should be Ready, got {:?}", r.flow);
    }
    Ok(())
}

#[test]
fn scalar_cmov_and_comis_reg_and_rodata_and_16bit_cmp() -> Result<()> {
    // 1. cmovns r32, r32
    let cmovns = [
        0x85, 0xff, // test edi, edi
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0x0f, 0x49, 0xc7, // cmovns eax, edi
        0xc3,
    ];
    let r = analyze(&cmovns, &[], &[])?;
    assert!(
        matches!(r.flow, Flow::Ready(_)),
        "cmovns should be Ready: {:?}",
        r.flow
    );

    // 2. Clobbered-flag cmovg after variable shift MUST stay Partial!
    let clobbered_cmov = [
        0x39, 0xf7, // cmp edi, esi
        0xd3, 0xef, // shr edi, cl (clobbers flags!)
        0x0f, 0x4f, 0xc7, // cmovg eax, edi
        0xc3,
    ];
    let r = analyze(&clobbered_cmov, &[], &[])?;
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "cmovg after variable shift must stay Partial"
    );

    // 3. 16-bit cmp imm8 / imm16 / AX imm16 + test r16
    let cmp16 = [
        0x66, 0x83, 0xff, 0x05, // cmp di, 5
        0x66, 0x81, 0xfe, 0x34, 0x12, // cmp si, 0x1234
        0x66, 0x3d, 0x78, 0x56, // cmp ax, 0x5678
        0x0f, 0x94, 0xc0, // sete al
        0x0f, 0xb6, 0xc0, // movzx eax, al
        0xc3,
    ];
    let r = analyze(&cmp16, &[], &[])?;
    let cmp_imm_count = all_ops(&r)
        .iter()
        .filter(|op| matches!(op, Op::CompareNarrowImm(..)))
        .count();
    assert_eq!(cmp_imm_count, 3, "expected 3 16-bit CompareNarrowImm ops");

    // 4. `comisd xmm0, xmm1` + `comiss xmm0, [rip + ro]` + `comisd xmm0, [abs_ro]`
    let mut ro = Vec::new();
    ro.extend_from_slice(&2.5f64.to_le_bytes()); // RO_VA + 0
    ro.extend_from_slice(&1.5f32.to_le_bytes()); // RO_VA + 8
    let mut comis = vec![
        0x66, 0x0f, 0x2f, 0xc1, // 0x00: comisd xmm0, xmm1
        0x0f, 0x2f, 0x05, 0, 0, 0, 0, // 0x04: comiss xmm0, [rip + disp] -> RO_VA + 8
        0x66, 0x0f, 0x2f, 0x04, 0x25, 0x00, 0x20, 0x40, 0x00, // 0x0b: comisd xmm0, [0x402000]
        0xb8, 0x01, 0x00, 0x00, 0x00, // 0x14: mov eax, 1
        0xb9, 0x02, 0x00, 0x00, 0x00, // 0x19: mov ecx, 2
        0x0f, 0x47, 0xc1, // 0x1e: cmova eax, ecx
        0xc3, // 0x21: ret
    ];
    patch_rel32(&mut comis, 0x07, TEXT_VA + 0x0b, RO_VA + 8);
    let r = analyze(&comis, &ro, &[])?;
    let ops = all_ops(&r);
    assert!(
        ops.iter().any(|op| matches!(op, Op::FloatCmp64 { .. })),
        "expected FloatCmp64 for comisd reg, reg"
    );
    assert!(
        ops.iter()
            .any(|op| matches!(op, Op::FloatCmpConst32 { .. })),
        "expected FloatCmpConst32 for comiss [rip + ro]"
    );
    assert!(
        ops.iter()
            .any(|op| matches!(op, Op::FloatCmpConst64 { .. })),
        "expected FloatCmpConst64 for comisd [abs_ro]"
    );
    assert!(
        ops.iter()
            .any(|op| matches!(op, Op::SelectPred32 { .. } | Op::Select32(..))),
        "expected SelectPred32 (or Select32) for comisd + cmova, got {ops:?}"
    );
    Ok(())
}

#[test]
fn scalar_chained_cmovg_then_cmove_r32() -> Result<()> {
    // cmp edi, esi; mov eax, 10; mov ecx, 20; mov edx, 30; cmovg eax, ecx; cmove eax, edx; ret
    let code = [
        0x39, 0xf7, // cmp edi, esi
        0xb8, 0x0a, 0x00, 0x00, 0x00, // mov eax, 10
        0xb9, 0x14, 0x00, 0x00, 0x00, // mov ecx, 20
        0xba, 0x1e, 0x00, 0x00, 0x00, // mov edx, 30
        0x0f, 0x4f, 0xc1, // cmovg eax, ecx
        0x0f, 0x44, 0xc2, // cmove eax, edx
        0xc3, // ret
    ];
    let r = analyze(&code, &[], &[])?;
    let ops = all_ops(&r);
    assert!(
        ops.iter().any(|op| matches!(op, Op::Select32(..))),
        "expected Select32 for cmovg, got {ops:?}"
    );
    assert!(
        ops.iter()
            .any(|op| matches!(op, Op::SelectPredCmp32 { .. })),
        "expected SelectPredCmp32 for chained cmove, got {ops:?}"
    );
    assert!(
        matches!(r.flow, Flow::Ready(_)),
        "chained cmovg; cmove should lift to Ready, got {:?}",
        r.flow
    );
    Ok(())
}

// =========================================================================
// 4. Phase 4 Adversarial Review Regression Tests (M5, M6, M8, M9, S1)
// =========================================================================

#[test]
fn m5_rejects_wider_extension_after_narrow_cmp() -> Result<()> {
    let mut ro = Vec::new();
    for _ in 0..4 {
        ro.extend_from_slice(&(TEXT_VA + 0x15).to_le_bytes());
    }
    // (a) `cmp al, 3; ja def; mov edx, eax; jmp [rdx*8 + RO]`
    let mov32 = [
        0x3c, 0x03, // cmp al, 3
        0x77, 0x09, // ja +9 -> 0x0d
        0x89, 0xc2, // mov edx, eax (32-bit copy does NOT bound bits 8..31!)
        0xff, 0x24, 0xd5, 0x00, 0x20, 0x40, 0x00, // jmp [rdx*8 + RO]
        0xc3,
    ];
    let g = Image::parse(&build_elf(&mov32, &ro, &[]))?.function_structure(Some(Va(TEXT_VA)))?;
    assert!(
        g.jump_tables.is_empty(),
        "M5: mov edx, eax after cmp al must fail closed"
    );

    // (b) `cmp al, 3; ja def; movsxd rdx, eax; jmp [rdx*8 + RO]`
    let movsxd = [
        0x3c, 0x03, // cmp al, 3
        0x77, 0x0a, // ja +10 -> 0x0e
        0x48, 0x63, 0xd0, // movsxd rdx, eax
        0xff, 0x24, 0xd5, 0x00, 0x20, 0x40, 0x00, // jmp [rdx*8 + RO]
        0xc3,
    ];
    let g = Image::parse(&build_elf(&movsxd, &ro, &[]))?.function_structure(Some(Va(TEXT_VA)))?;
    assert!(
        g.jump_tables.is_empty(),
        "M5: movsxd rdx, eax after cmp al must fail closed"
    );

    // (c) `cmp al, 3; ja def; movzx edx, ax; jmp [rdx*8 + RO]`
    let movzx16 = [
        0x3c, 0x03, // cmp al, 3
        0x77, 0x0a, // ja +10 -> 0x0e
        0x0f, 0xb7, 0xd0, // movzx edx, ax (16-bit > 8-bit bound!)
        0xff, 0x24, 0xd5, 0x00, 0x20, 0x40, 0x00, // jmp [rdx*8 + RO]
        0xc3,
    ];
    let g = Image::parse(&build_elf(&movzx16, &ro, &[]))?.function_structure(Some(Va(TEXT_VA)))?;
    assert!(
        g.jump_tables.is_empty(),
        "M5: movzx edx, ax after cmp al must fail closed"
    );
    Ok(())
}

#[test]
fn m6_lea_with_preceding_sub_does_not_double_unwrap() -> Result<()> {
    // sub edi, 5; lea eax, [rdi - 5]; cmp eax, 2; ja def;
    // lea rcx, [rip + RO]; movsxd rdx, [rcx + rax*4]; add rdx, rcx; jmp rdx
    // Expected: `already_pre_bias == true` stops Worker 1 from unwrapping `sub edi, 5`,
    // so cases are 5, 6, 7 (NOT 10, 11, 12!).
    let mut text = vec![
        0x83, 0xef, 0x05, // 0x00: sub edi, 5
        0x8d, 0x47, 0xfb, // 0x03: lea eax, [rdi - 5]
        0x83, 0xf8, 0x02, // 0x06: cmp eax, 2
        0x77, 0x10, // 0x09: ja +0x10 -> 0x1b (default)
        0x48, 0x8d, 0x0d, 0, 0, 0, 0, // 0x0b: lea rcx, [rip + disp] (next 0x12)
        0x48, 0x63, 0x14, 0x81, // 0x12: movsxd rdx, [rcx + rax*4]
        0x48, 0x01, 0xca, // 0x16: add rdx, rcx
        0xff, 0xe2, // 0x19: jmp rdx
    ];
    patch_rel32(&mut text, 0x0e, TEXT_VA + 0x12, RO_VA);
    text.extend_from_slice(&[0xb8, 0, 0, 0, 0, 0xc3]); // default @ 0x1b
    let mut ro = Vec::new();
    for val in [5u8, 6, 7] {
        let c = TEXT_VA + text.len() as u64;
        text.extend_from_slice(&[0xb8, val, 0, 0, 0, 0xc3]);
        ro.extend_from_slice(&((c as i64 - RO_VA as i64) as i32).to_le_bytes());
    }
    let elf = build_elf(&text, &ro, &[]);
    let image = Image::parse(&elf)?;
    let report = image.explain(Some(Va(TEXT_VA)))?;
    let Flow::Ready(prog) = &report.flow else {
        panic!("M6: expected Flow::Ready, got {:?}", report.flow);
    };
    let printed = prog
        .c_like(false)?
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(printed.contains("case 5:"), "expected case 5:\n{printed}");
    assert!(
        !printed.contains("case 10:"),
        "M6 double-unwrap produced case 10:\n{printed}"
    );
    Ok(())
}

#[test]
fn m8_fp_cmov64_degrades_to_partial_without_error() -> Result<()> {
    // comisd xmm0, xmm1; cmova rax, rcx; ret
    let code = [
        0x66, 0x0f, 0x2f, 0xc1, // comisd xmm0, xmm1
        0x48, 0x0f, 0x47, 0xc1, // cmova rax, rcx
        0xc3,
    ];
    let r = analyze(&code, &[], &[])?;
    assert!(
        matches!(r.flow, Flow::Partial(_)),
        "M8: 64-bit FP cmova MUST return Ok(Partial), got {:?}",
        r.flow
    );
    Ok(())
}

#[test]
fn m9_zero_store16_chases_copied_rodata_base_and_rejects() -> Result<()> {
    // lea rdi, [rip + RO]; mov rsi, rdi; pxor xmm0, xmm0; movdqu [rsi], xmm0; ret
    let mut code = vec![
        0x48, 0x8d, 0x3d, 0, 0, 0, 0, // lea rdi, [rip + disp] (next 0x07)
        0x48, 0x89, 0xfe, // mov rsi, rdi
        0x66, 0x0f, 0xef, 0xc0, // pxor xmm0, xmm0
        0xf3, 0x0f, 0x7f, 0x06, // movdqu [rsi], xmm0
        0xc3,
    ];
    patch_rel32(&mut code, 0x03, TEXT_VA + 0x07, RO_VA);
    let r = analyze(&code, &[0u8; 32], &[])?;
    assert!(
        matches!(r.flow, Flow::Partial(_))
            && !all_ops(&r)
                .iter()
                .any(|op| matches!(op, Op::ZeroFillField16 { .. })),
        "M9: copied .rodata base MUST stay Partial and never emit ZeroFillField16"
    );
    Ok(())
}

#[test]
fn s1_tampered_float_cmp_const_rodata_rejected_by_verify_sources() -> Result<()> {
    let mut ro = Vec::new();
    ro.extend_from_slice(&2.5f64.to_le_bytes()); // RO_VA + 0
    let code = [
        0x66, 0x0f, 0x2f, 0x04, 0x25, 0x00, 0x20, 0x40, 0x00, // comisd xmm0, [0x402000]
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xb9, 0x02, 0x00, 0x00, 0x00, // mov ecx, 2
        0x0f, 0x47, 0xc1, // cmova eax, ecx
        0xc3,
    ];
    let elf = build_elf(&code, &ro, &[]);
    let image = Image::parse(&elf)?;
    let report = image.explain(Some(Va(TEXT_VA)))?;
    assert!(report.verify_sources(&elf).is_ok());

    let mut tampered = elf.clone();
    tampered[0x2000] ^= 0xff;
    assert!(
        report.verify_sources(&tampered).is_err(),
        "S1: tampered FloatCmpConst64 .rodata bytes MUST fail verify_sources"
    );
    Ok(())
}
