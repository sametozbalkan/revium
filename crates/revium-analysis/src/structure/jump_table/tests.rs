use super::*;
use crate::Image;
use crate::structure::Kind;
use anyhow::Result;
use revium_core::{SliceSource, Va};

fn build_elf(
    text_va: u64,
    text: &[u8],
    rodata_va: u64,
    rodata: &[u8],
    data_va: u64,
    data: &[u8],
) -> Vec<u8> {
    let mut buf = vec![0u8; 0x4000];
    // ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[24..32].copy_from_slice(&text_va.to_le_bytes()); // e_entry
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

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
    write_phdr(&mut buf, 0, 5, 0x1000, text_va, 0x1000); // PF_R | PF_X
    write_phdr(&mut buf, 1, 4, 0x2000, rodata_va, 0x1000); // PF_R
    write_phdr(&mut buf, 2, 6, 0x3000, data_va, 0x1000); // PF_R | PF_W

    buf[0x1000..0x1000 + text.len()].copy_from_slice(text);
    buf[0x2000..0x2000 + rodata.len()].copy_from_slice(rodata);
    buf[0x3000..0x3000 + data.len()].copy_from_slice(data);
    buf
}

fn build_pe(code: &[u8], rdata: &[u8], data: &[u8]) -> (u64, Vec<u8>) {
    let base = 0x1_4000_0000u64;
    let mut buf = vec![0u8; 0x1000];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    buf[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    buf[pe + 6..pe + 8].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
    buf[pe + 20..pe + 22].copy_from_slice(&0xf0u16.to_le_bytes()); // SizeOfOptionalHeader
    buf[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE | LARGE_ADDR

    let opt = pe + 24;
    buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    buf[opt + 24..opt + 32].copy_from_slice(&base.to_le_bytes()); // ImageBase
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
    buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    let sh = opt + 0xf0;
    let write_sec =
        |b: &mut [u8], idx: usize, name: &[u8; 8], rva: u32, raw_off: u32, chars: u32| {
            let o = sh + idx * 40;
            b[o..o + 8].copy_from_slice(name);
            b[o + 8..o + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
            b[o + 12..o + 16].copy_from_slice(&rva.to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
            b[o + 20..o + 24].copy_from_slice(&raw_off.to_le_bytes());
            b[o + 36..o + 40].copy_from_slice(&chars.to_le_bytes());
        };
    write_sec(&mut buf, 0, b".text\0\0\0", 0x1000, 0x400, 0x6000_0020);
    write_sec(&mut buf, 1, b".rdata\0\0", 0x2000, 0x600, 0x4000_0040);
    write_sec(&mut buf, 2, b".data\0\0\0", 0x3000, 0x800, 0xC000_0040);

    buf[0x400..0x400 + code.len()].copy_from_slice(code);
    buf[0x600..0x600 + rdata.len()].copy_from_slice(rdata);
    buf[0x800..0x800 + data.len()].copy_from_slice(data);
    (base, buf)
}

#[test]
fn elf_ro_pic_rel32_recovers_verifies_and_lowers() -> Result<()> {
    let text_va = 0x401000u64;
    let ro_va = 0x402000u64;
    let data_va = 0x403000u64;
    // cmp edi, 3; ja +0x20(default); mov r8d, 7 (unrelated); mov edi, edi (zero-ext);
    // lea rax, [rip+tbl]; movsxd rcx, [rax+rdi*4]; add rcx, rax; jmp rcx
    let mut text = vec![
        0x83, 0xff, 0x03, // 0x00: cmp edi, 3
        0x77, 0x1f, // 0x03: ja +0x1f -> 0x24 (default)
        0x41, 0xb8, 0x07, 0x00, 0x00, 0x00, // 0x05: mov r8d, 7
        0x89, 0xff, // 0x0b: mov edi, edi (zero-ext 32->64)
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00,
        0x00, // 0x0d: lea rax, [rip + disp] (len 7, next 0x14)
        0x48, 0x63, 0x0c, 0xb8, // 0x14: movsxd rcx, dword ptr [rax + rdi*4]
        0x48, 0x01, 0xc1, // 0x18: add rcx, rax
        0xff, 0xe1, // 0x1b: jmp rcx
    ];
    let lea_disp = (ro_va as i64 - (text_va + 0x14) as i64) as i32;
    text[0x10..0x14].copy_from_slice(&lea_disp.to_le_bytes());
    // Pad to 0x1e then case stubs + default:
    while text.len() < 0x1e {
        text.push(0x90);
    }
    // case 0 @ 0x1e: mov eax, 10; ret
    let c0 = text_va + text.len() as u64;
    text.extend_from_slice(&[0xb8, 10, 0, 0, 0, 0xc3]);
    // default @ 0x24: mov eax, 99; ret
    let def = text_va + text.len() as u64;
    assert_eq!(def, text_va + 0x24);
    text.extend_from_slice(&[0xb8, 99, 0, 0, 0, 0xc3]);
    // case 1 @ 0x2a: mov eax, 11; ret
    let c1 = text_va + text.len() as u64;
    text.extend_from_slice(&[0xb8, 11, 0, 0, 0, 0xc3]);
    // case 2 @ 0x30: mov eax, 12; ret
    let c2 = text_va + text.len() as u64;
    text.extend_from_slice(&[0xb8, 12, 0, 0, 0, 0xc3]);
    // case 3 @ 0x36: mov eax, 13; ret
    let c3 = text_va + text.len() as u64;
    text.extend_from_slice(&[0xb8, 13, 0, 0, 0, 0xc3]);

    let mut ro = Vec::new();
    for t in [c0, c1, c2, c3] {
        let rel = (t as i64 - ro_va as i64) as i32;
        ro.extend_from_slice(&rel.to_le_bytes());
    }

    let elf = build_elf(text_va, &text, ro_va, &ro, data_va, &[]);
    let image = Image::parse(&elf)?;
    let graph = image.function_structure(Some(Va(text_va)))?;
    image.verify_call_listing(&graph)?;
    verify_structure_jump_tables(&image, &graph, &SliceSource(&elf))?;

    assert_eq!(graph.jump_tables.len(), 1);
    let jt = &graph.jump_tables[0];
    assert_eq!(jt.branch_va, text_va + 0x1b);
    assert_eq!(jt.table_va, ro_va);
    assert_eq!(jt.entry_size, 4);
    assert_eq!(jt.case_count, 4);
    assert_eq!(jt.default_va, def);
    assert_eq!(jt.targets, vec![c0, c1, c2, c3]);
    assert_eq!(jt.provenance, PROV_PIC_REL32);
    assert!(!graph.boundaries.contains_key(&jt.branch_va));

    // Tamper test: mutating a target byte fails verify_jump_table_bytes.
    let mut tampered = elf.clone();
    tampered[0x2000] ^= 0x01;
    assert!(verify_jump_table_bytes(&image, jt, &SliceSource(&tampered)).is_err());
    // Tamper test: mutating target vector fails verify_jump_table_bytes.
    let mut bad_jt = jt.clone();
    bad_jt.targets[0] = c1;
    assert!(verify_jump_table_bytes(&image, &bad_jt, &SliceSource(&elf)).is_err());
    // Tamper test: verify_call_listing rejects forged jump table.
    let mut bad_graph = graph;
    bad_graph.jump_tables[0].targets[0] = c1;
    assert!(image.verify_call_listing(&bad_graph).is_err());
    Ok(())
}

#[test]
fn elf_signed_bound_writable_table_and_bad_target_fail_closed() -> Result<()> {
    let text_va = 0x401000u64;
    let ro_va = 0x402000u64;
    let data_va = 0x403000u64;

    // 1. Signed `jg` instead of unsigned `ja` MUST fail closed.
    let mut signed_text = vec![
        0x83, 0xff, 0x02, // cmp edi, 2
        0x7f, 0x10, // jg +0x10 -> 0x15 (SIGNED!)
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // lea rax, [rip+ro]
        0x48, 0x63, 0x0c, 0xb8, // movsxd rcx, [rax+rdi*4]
        0x48, 0x01, 0xc1, // add rcx, rax
        0xff, 0xe1, // jmp rcx
        0xc3, // 0x15: ret
    ];
    let disp = (ro_va as i64 - (text_va + 0x0c) as i64) as i32;
    signed_text[0x08..0x0c].copy_from_slice(&disp.to_le_bytes());
    let rel = ((text_va + 0x15) as i64 - ro_va as i64) as i32;
    let mut ro = Vec::new();
    for _ in 0..3 {
        ro.extend_from_slice(&rel.to_le_bytes());
    }
    let elf = build_elf(text_va, &signed_text, ro_va, &ro, data_va, &[]);
    let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
    assert!(g.jump_tables.is_empty());
    assert!(
        g.boundaries
            .get(&(text_va + 0x13))
            .is_some_and(|b| b.provenance == "unresolved_indirect_jump")
    );

    // 2. Writable `.data` table MUST fail closed.
    let mut wr_text = signed_text.clone();
    wr_text[0x03] = 0x77; // ja (unsigned)
    let wr_disp = (data_va as i64 - (text_va + 0x0c) as i64) as i32;
    wr_text[0x08..0x0c].copy_from_slice(&wr_disp.to_le_bytes());
    let wr_rel = ((text_va + 0x15) as i64 - data_va as i64) as i32;
    let mut wr_data = Vec::new();
    for _ in 0..3 {
        wr_data.extend_from_slice(&wr_rel.to_le_bytes());
    }
    let elf = build_elf(text_va, &wr_text, ro_va, &[], data_va, &wr_data);
    let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
    assert!(g.jump_tables.is_empty());

    // 3. Single invalid/non-executable target rejects the entire table.
    let mut ok_text = signed_text;
    ok_text[0x03] = 0x77; // ja
    let mut bad_ro = Vec::new();
    bad_ro.extend_from_slice(&rel.to_le_bytes());
    bad_ro.extend_from_slice(&rel.to_le_bytes());
    bad_ro.extend_from_slice(&(0x1000i32).to_le_bytes()); // points into .rodata (non-exec!)
    let elf = build_elf(text_va, &ok_text, ro_va, &bad_ro, data_va, &[]);
    let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
    assert!(g.jump_tables.is_empty());
    Ok(())
}

#[test]
fn pe_ro_rva32_recovers_and_verifies() -> Result<()> {
    // cmp ecx, 2; jae default; mov ecx, ecx; lea rdx, [rip + image_base];
    // mov eax, [rdx + rcx*4 + 0x2000]; add rax, rdx; jmp rax
    let base = 0x1_4000_0000u64;
    let text_va = base + 0x1000;
    let mut code = vec![
        0x83, 0xf9, 0x02, // 0x00: cmp ecx, 2
        0x73, 0x17, // 0x03: jae +0x17 -> 0x1c (case_count = 2)
        0x89, 0xc9, // 0x05: mov ecx, ecx (zero-ext 32->64)
        0x48, 0x8d, 0x15, 0x00, 0x00, 0x00, 0x00, // 0x07: lea rdx, [rip+disp] (next 0x0e)
        0x8b, 0x84, 0x8a, 0x00, 0x20, 0x00,
        0x00, // 0x0e: mov eax, dword ptr [rdx+rcx*4+0x2000]
        0x48, 0x01, 0xd0, // 0x15: add rax, rdx
        0xff, 0xe0, // 0x18: jmp rax
        0x90, 0x90, // 0x1a: pad
        0xb8, 0x00, 0x00, 0x00, 0x00, 0xc3, // 0x1c: default
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 0x22: case 0
        0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 0x28: case 1
    ];
    let base_disp = (base as i64 - (text_va + 0x0e) as i64) as i32;
    code[0x0a..0x0e].copy_from_slice(&base_disp.to_le_bytes());

    let mut rdata = Vec::new();
    rdata.extend_from_slice(&0x1022u32.to_le_bytes());
    rdata.extend_from_slice(&0x1028u32.to_le_bytes());

    let (parsed_base, pe) = build_pe(&code, &rdata, &[]);
    assert_eq!(parsed_base, base);
    let image = Image::parse(&pe)?;
    let graph = image.function_structure(Some(Va(text_va)))?;
    image.verify_call_listing(&graph)?;
    verify_structure_jump_tables(&image, &graph, &SliceSource(&pe))?;

    assert_eq!(graph.jump_tables.len(), 1);
    let jt = &graph.jump_tables[0];
    assert_eq!(jt.provenance, PROV_RVA32);
    assert_eq!(jt.entry_size, 4);
    assert_eq!(jt.case_count, 2);
    assert_eq!(jt.table_va, base + 0x2000);
    assert_eq!(jt.default_va, text_va + 0x1c);
    assert_eq!(jt.targets, vec![text_va + 0x22, text_va + 0x28]);
    Ok(())
}

#[test]
fn elf_ro_abs64_and_unresolved_indirect_call_boundary() -> Result<()> {
    let text_va = 0x401000u64;
    let ro_va = 0x402000u64;
    let data_va = 0x403000u64;
    // cmp rdi, 1; ja default; lea rax, [rip+tbl]; jmp qword ptr [rax+rdi*8]
    let mut text = vec![
        0x48, 0x83, 0xff, 0x01, // 0x00: cmp rdi, 1 (64-bit bound)
        0x77, 0x0a, // 0x04: ja +0x0a -> 0x10
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x06: lea rax, [rip+tbl] (next 0x0d)
        0xff, 0x24, 0xf8, // 0x0d: jmp qword ptr [rax + rdi*8]
        0xff, 0xd0, // 0x10: default: call rax (unresolved indirect call!)
        0xc3, // 0x12: ret
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 0x13: case 0
        0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 0x19: case 1
    ];
    let disp = (ro_va as i64 - (text_va + 0x0d) as i64) as i32;
    text[0x09..0x0d].copy_from_slice(&disp.to_le_bytes());

    let mut ro = Vec::new();
    ro.extend_from_slice(&(text_va + 0x13).to_le_bytes());
    ro.extend_from_slice(&(text_va + 0x19).to_le_bytes());

    let elf = build_elf(text_va, &text, ro_va, &ro, data_va, &[]);
    let image = Image::parse(&elf)?;
    let graph = image.function_structure(Some(Va(text_va)))?;
    image.verify_call_listing(&graph)?;
    verify_structure_jump_tables(&image, &graph, &SliceSource(&elf))?;

    assert_eq!(graph.jump_tables.len(), 1);
    let jt = &graph.jump_tables[0];
    assert_eq!(jt.provenance, PROV_ABS64);
    assert_eq!(jt.entry_size, 8);
    assert_eq!(jt.case_count, 2);
    assert_eq!(jt.targets, vec![text_va + 0x13, text_va + 0x19]);

    // Unresolved `call rax` at 0x10 must record AmbiguousExit "unresolved_indirect_call"
    let call_note = graph
        .boundaries
        .get(&(text_va + 0x10))
        .expect("unresolved indirect call must record boundary");
    assert_eq!(
        call_note.kind,
        crate::structure::BoundaryKind::AmbiguousExit
    );
    assert_eq!(call_note.target, None);
    assert_eq!(call_note.provenance, "unresolved_indirect_call");
    assert!(
        graph
            .outgoing(text_va + 0x10)
            .any(|e| e.kind == Kind::Call && e.to.is_none())
    );
    assert!(
        graph
            .outgoing(text_va + 0x10)
            .any(|e| e.kind == Kind::Next && e.to == Some(text_va + 0x12))
    );
    Ok(())
}

#[test]
fn reject_unextended_32bit_cmp_movzx_high_byte_xchg_and_side_entry() -> Result<()> {
    let text_va = 0x401000u64;
    let ro_va = 0x402000u64;
    let data_va = 0x403000u64;

    let make_ro = |target: u64, count: usize| -> Vec<u8> {
        let rel = (target as i64 - ro_va as i64) as i32;
        let mut ro = Vec::new();
        for _ in 0..count {
            ro.extend_from_slice(&rel.to_le_bytes());
        }
        ro
    };

    // (a) `cmp edi, 3; ja default; lea rax, [rip+ro]; movsxd rcx, [rax+rdi*4]; add rcx, rax; jmp rcx`
    // WITHOUT zero-extension of edi -> MUST be rejected (upper 32 bits of rdi unconstrained).
    let mut unext = vec![
        0x83, 0xff, 0x03, // 0x00: cmp edi, 3
        0x77, 0x10, // 0x03: ja +0x10 -> 0x15
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x05: lea rax, [rip+ro] (next 0x0c)
        0x48, 0x63, 0x0c, 0xb8, // 0x0c: movsxd rcx, [rax+rdi*4]
        0x48, 0x01, 0xc1, // 0x10: add rcx, rax
        0xff, 0xe1, // 0x13: jmp rcx
        0xc3, // 0x15: ret
    ];
    let d = (ro_va as i64 - (text_va + 0x0c) as i64) as i32;
    unext[0x08..0x0c].copy_from_slice(&d.to_le_bytes());
    let elf = build_elf(
        text_va,
        &unext,
        ro_va,
        &make_ro(text_va + 0x15, 4),
        data_va,
        &[],
    );
    let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
    assert!(
        g.jump_tables.is_empty(),
        "unextended 32-bit cmp must be rejected"
    );

    // (b) `cmp eax, 2; ja default; movzx eax, ah; lea rdx, [rip+ro]; movsxd rcx, [rdx+rax*4]; add rcx, rdx; jmp rcx`
    // High-byte `ah` must NOT alias `al`/`eax` origin.
    let mut movzx_ah = vec![
        0x83, 0xf8, 0x02, // 0x00: cmp eax, 2
        0x77, 0x13, // 0x03: ja +0x13 -> 0x18
        0x0f, 0xb6, 0xc4, // 0x05: movzx eax, ah
        0x48, 0x8d, 0x15, 0x00, 0x00, 0x00, 0x00, // 0x08: lea rdx, [rip+ro] (next 0x0f)
        0x48, 0x63, 0x0c, 0x82, // 0x0f: movsxd rcx, [rdx+rax*4]
        0x48, 0x01, 0xd1, // 0x13: add rcx, rdx
        0xff, 0xe1, // 0x16: jmp rcx
        0xc3, // 0x18: ret
    ];
    let d = (ro_va as i64 - (text_va + 0x0f) as i64) as i32;
    movzx_ah[0x0b..0x0f].copy_from_slice(&d.to_le_bytes());
    let elf = build_elf(
        text_va,
        &movzx_ah,
        ro_va,
        &make_ro(text_va + 0x18, 3),
        data_va,
        &[],
    );
    let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
    assert!(g.jump_tables.is_empty(), "movzx eax, ah must be rejected");

    // (c) `xchg r8, rdi` clobbers `rdi` inside dispatch -> MUST be rejected.
    let mut xchg = vec![
        0x48, 0x83, 0xff, 0x02, // 0x00: cmp rdi, 2
        0x77, 0x13, // 0x04: ja +0x13 -> 0x19
        0x49, 0x87, 0xf8, // 0x06: xchg r8, rdi
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x09: lea rax, [rip+ro] (next 0x10)
        0x48, 0x63, 0x0c, 0xb8, // 0x10: movsxd rcx, [rax+rdi*4]
        0x48, 0x01, 0xc1, // 0x14: add rcx, rax
        0xff, 0xe1, // 0x17: jmp rcx
        0xc3, // 0x19: ret
    ];
    let d = (ro_va as i64 - (text_va + 0x10) as i64) as i32;
    xchg[0x0c..0x10].copy_from_slice(&d.to_le_bytes());
    let elf = build_elf(
        text_va,
        &xchg,
        ro_va,
        &make_ro(text_va + 0x19, 3),
        data_va,
        &[],
    );
    let g = Image::parse(&elf)?.function_structure(Some(Va(text_va)))?;
    assert!(
        g.jump_tables.is_empty(),
        "xchg clobbering selector must be rejected"
    );

    // (d) Side-entry bypassing `cmp rdi, 2; ja default`:
    // 0x00: test esi, esi; 0x02: jne 0x0a (jumps straight into `lea rax, [rip+ro]`!)
    // 0x04: cmp rdi, 2; 0x08: ja 0x1a; 0x0a: lea rax, [rip+ro]; ...; 0x18: jmp rcx; 0x1a: ret
    let mut side = vec![
        0x85, 0xf6, // 0x00: test esi, esi
        0x75, 0x06, // 0x02: jne +0x06 -> 0x0a (side entry bypassing cmp/ja!)
        0x48, 0x83, 0xff, 0x02, // 0x04: cmp rdi, 2
        0x77, 0x10, // 0x08: ja +0x10 -> 0x1a
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x0a: lea rax, [rip+ro] (next 0x11)
        0x48, 0x63, 0x0c, 0xb8, // 0x11: movsxd rcx, [rax+rdi*4]
        0x48, 0x01, 0xc1, // 0x15: add rcx, rax
        0xff, 0xe1, // 0x18: jmp rcx
        0xc3, // 0x1a: ret
    ];
    let d = (ro_va as i64 - (text_va + 0x11) as i64) as i32;
    side[0x0d..0x11].copy_from_slice(&d.to_le_bytes());
    let elf = build_elf(
        text_va,
        &side,
        ro_va,
        &make_ro(text_va + 0x1a, 3),
        data_va,
        &[],
    );
    let image = Image::parse(&elf)?;
    let g = image.function_structure(Some(Va(text_va)))?;
    assert!(
        g.jump_tables.is_empty(),
        "side-entry into dispatch must revert jump table"
    );
    assert!(
        g.boundaries
            .get(&(text_va + 0x18))
            .is_some_and(|b| b.provenance == "unresolved_indirect_jump")
    );
    image.verify_call_listing(&g)?;
    Ok(())
}
