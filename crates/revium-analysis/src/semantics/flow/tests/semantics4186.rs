//! Unit, soundness, tamper, and validator tests for R4.18.6 instruction semantics.
use super::*;
use crate::Image;
use crate::semantics::stack;
use crate::semantics::support::preview::arithmetic;
use crate::semantics::{
    CallProvenance, CallSymbol, FloatBinOp, FloatPred, FpType, Report, Step, Value,
};
use revium_core::SliceSource;

const ELF_BASE: u64 = 0x40_0000;
const ELF_RODATA_OFF: usize = 0x1000;
const ELF_RODATA_VA: u64 = ELF_BASE + 0x1000;
const ELF_TEXT_OFF: usize = 0x2000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x2000;
const ELF_PLT_OFF: usize = 0x2100;
const ELF_PLT_VA: u64 = ELF_BASE + 0x2100;
const ELF_RW_OFF: usize = 0x3000;
const ELF_GOT_VA: u64 = ELF_BASE + 0x3000;

const PE_BASE: u64 = 0x1_4000_0000;
const PE_TEXT_RVA: u32 = 0x1000;
const PE_TEXT_VA: u64 = PE_BASE + PE_TEXT_RVA as u64;
const PE_TEXT_OFF: usize = 0x400;
const PE_RDATA_RVA: u32 = 0x2000;
const PE_RDATA_OFF: usize = 0x800;
const PE_DATA_RVA: u32 = 0x3000;
const PE_DATA_VA: u64 = PE_BASE + PE_DATA_RVA as u64;
const PE_DATA_OFF: usize = 0xc00;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn patch_rel32(code: &mut [u8], disp_at: usize, next_va: u64, target_va: u64) {
    let rel = i32::try_from(target_va as i64 - next_va as i64).unwrap();
    code[disp_at..disp_at + 4].copy_from_slice(&rel.to_le_bytes());
}

fn c_text(program: &Program, pe: bool) -> Result<String> {
    Ok(program
        .c_like(pe)?
        .into_iter()
        .map(|r| r.text)
        .collect::<Vec<_>>()
        .join("\n"))
}

fn explain_ready(bytes: &[u8]) -> Result<(Report, String)> {
    let report = Image::parse(bytes)?.explain(None)?;
    report.verify_sources(bytes)?;
    let pe = bytes.starts_with(b"MZ");
    let Flow::Ready(program) = &report.flow else {
        panic!("expected Flow::Ready, got {:?}", report.flow);
    };
    let rendered = c_text(program, pe)?;
    Ok((report, rendered))
}

fn explain_partial(bytes: &[u8]) -> Result<Report> {
    let report = Image::parse(bytes)?.explain(None)?;
    report.verify_sources(bytes)?;
    assert!(
        matches!(report.flow, Flow::Partial(_)),
        "expected Flow::Partial, got {:?}",
        report.flow
    );
    Ok(report)
}

fn contains_unordered_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("is_unordered")
        || lower.contains("isunordered")
        || lower.contains("isnan")
        || lower.contains("unordered")
}

fn contains_ordered_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("is_ordered")
        || lower.contains("isordered")
        || lower.contains("!isnan")
        || lower.contains("ordered")
        || lower.contains("!is_unordered")
        || lower.contains("! is_unordered")
}

fn has_neg_cmp(text: &str, op: &str) -> bool {
    text.match_indices("!").any(|(idx, _)| {
        let rest = text[idx + 1..].trim_start();
        if let Some(after_lp) = rest.strip_prefix('(')
            && let Some(end) = after_lp.find(')')
        {
            let inner = &after_lp[..end];
            if op == ">" {
                inner.contains('>') && !inner.contains(">=")
            } else {
                inner.contains(op)
            }
        } else {
            false
        }
    })
}

fn has_shift_mask(text: &str, bits: u32) -> bool {
    let lower = text.to_ascii_lowercase();
    if bits == 32 {
        ["& 31u", "& 31", "& 0x1fu", "& 0x1f"]
            .iter()
            .any(|tok| lower.contains(tok))
    } else {
        ["& 63ull", "& 63u", "& 63", "& 0x3full", "& 0x3fu", "& 0x3f"]
            .iter()
            .any(|tok| lower.contains(tok))
    }
}

fn has_cvtt_helper(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "cvttsd2si32(",
        "cvttsd2si64(",
        "cvttss2si32(",
        "cvttss2si64(",
        "trunc_f64_to_i32(",
        "trunc_f64_to_i64(",
        "trunc_f32_to_i32(",
        "trunc_f32_to_i64(",
        "trunc32(",
        "trunc64(",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
}

/// Self-contained ELF64 with strictly read-only `.rodata`, RX `.text`/`.plt.sec`,
/// and RW `.got.plt`/`.dynsym`/`.dynstr`/`.rela.plt`/`.dynamic`.
fn build_elf64(rodata: &[u8], code: &[u8], plt_names: &[&str]) -> Vec<u8> {
    assert!(rodata.len() <= 0x200);
    assert!(code.len() <= 0x100);
    assert!(plt_names.len() <= 4);

    let shoff = 0x3600usize;
    let phnum = if plt_names.is_empty() { 2u16 } else { 3u16 };
    let shnum = if plt_names.is_empty() { 4u16 } else { 9u16 };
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

    let ro_sz = rodata.len().max(16) as u64;
    let segs: &[(u32, u64, u64, u64)] = if plt_names.is_empty() {
        &[
            (4, ELF_RODATA_OFF as u64, ELF_RODATA_VA, ro_sz), // PF_R
            (5, ELF_TEXT_OFF as u64, ELF_TEXT_VA, 0x100),     // PF_R | PF_X
        ]
    } else {
        &[
            (4, ELF_RODATA_OFF as u64, ELF_RODATA_VA, ro_sz), // PF_R
            (5, ELF_TEXT_OFF as u64, ELF_TEXT_VA, 0x200),     // PF_R | PF_X
            (6, ELF_RW_OFF as u64, ELF_GOT_VA, 0x500),        // PF_R | PF_W
        ]
    };
    for (i, &(fl, off, va, sz)) in segs.iter().enumerate() {
        let at = 64 + i * 56;
        put32(&mut b, at, 1); // PT_LOAD
        put32(&mut b, at + 4, fl);
        put64(&mut b, at + 8, off);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, va);
        put64(&mut b, at + 32, sz);
        put64(&mut b, at + 40, sz);
        put64(&mut b, at + 48, 0x1000);
    }

    b[ELF_RODATA_OFF..ELF_RODATA_OFF + rodata.len()].copy_from_slice(rodata);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    if plt_names.is_empty() {
        let shstr = b"\0.rodata\0.text\0.shstrtab\0";
        b[0x3480..0x3480 + shstr.len()].copy_from_slice(shstr);
        type ShdrSpec = (u32, u32, u64, u64, u64, u64, u32, u32, u64);
        let secs: [ShdrSpec; 3] = [
            (
                1,
                1,
                2,
                ELF_RODATA_VA,
                ELF_RODATA_OFF as u64,
                ro_sz,
                0,
                0,
                0,
            ),
            (
                9,
                1,
                6,
                ELF_TEXT_VA,
                ELF_TEXT_OFF as u64,
                code.len() as u64,
                0,
                0,
                0,
            ),
            (15, 3, 0, 0, 0x3480, shstr.len() as u64, 0, 0, 0),
        ];
        for (i, (name, ty, fl, va, off, sz, link, info, ent)) in secs.into_iter().enumerate() {
            let at = shoff + (i + 1) * 64;
            put32(&mut b, at, name);
            put32(&mut b, at + 4, ty);
            put64(&mut b, at + 8, fl);
            put64(&mut b, at + 16, va);
            put64(&mut b, at + 24, off);
            put64(&mut b, at + 32, sz);
            put32(&mut b, at + 40, link);
            put32(&mut b, at + 44, info);
            put64(&mut b, at + 48, 8);
            put64(&mut b, at + 56, ent);
        }
        return b;
    }

    // Build `.plt.sec`, `.got.plt`, `.dynsym`, `.dynstr`, `.rela.plt`, `.dynamic`.
    let mut dynstr = vec![0u8];
    let mut name_offs = Vec::new();
    for &name in plt_names {
        name_offs.push(dynstr.len() as u32);
        dynstr.extend_from_slice(name.as_bytes());
        dynstr.push(0);
    }
    let libm_off = dynstr.len() as u32;
    dynstr.extend_from_slice(b"libm.so.6\0");
    let entry_off = dynstr.len() as u32;
    dynstr.extend_from_slice(b"entry_fn\0");
    b[0x3200..0x3200 + dynstr.len()].copy_from_slice(&dynstr);

    for (i, &name_off) in name_offs.iter().enumerate() {
        let stub_off = ELF_PLT_OFF + i * 16;
        let stub_va = ELF_PLT_VA + (i * 16) as u64;
        let slot_va = ELF_GOT_VA + (i * 8) as u64;
        b[stub_off..stub_off + 6].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]);
        patch_rel32(&mut b, stub_off + 6, stub_va + 10, slot_va);

        let sym_idx = i + 1;
        put32(&mut b, 0x3100 + sym_idx * 24, name_off);
        b[0x3100 + sym_idx * 24 + 4] = 0x12; // STB_GLOBAL | STT_FUNC

        put64(&mut b, 0x3300 + i * 24, slot_va);
        put64(&mut b, 0x3308 + i * 24, ((sym_idx as u64) << 32) | 7); // R_X86_64_JUMP_SLOT
    }
    let entry_sym = plt_names.len() + 1;
    put32(&mut b, 0x3100 + entry_sym * 24, entry_off);
    b[0x3100 + entry_sym * 24 + 4] = 0x12;
    put16(&mut b, 0x3100 + entry_sym * 24 + 6, 2); // .text
    put64(&mut b, 0x3100 + entry_sym * 24 + 8, ELF_TEXT_VA);
    put64(&mut b, 0x3100 + entry_sym * 24 + 16, code.len() as u64);

    let dyn_entries: &[(u64, u64)] = &[
        (1, libm_off as u64),               // DT_NEEDED
        (2, (plt_names.len() * 24) as u64), // DT_PLTRELSZ
        (3, ELF_GOT_VA),                    // DT_PLTGOT
        (5, ELF_BASE + 0x3200),             // DT_STRTAB
        (6, ELF_BASE + 0x3100),             // DT_SYMTAB
        (10, dynstr.len() as u64),          // DT_STRSZ
        (11, 24),                           // DT_SYMENT
        (20, 7),                            // DT_PLTREL (DT_RELA)
        (23, ELF_BASE + 0x3300),            // DT_JMPREL
        (0, 0),                             // DT_NULL
    ];
    for (i, &(tag, val)) in dyn_entries.iter().enumerate() {
        put64(&mut b, 0x3380 + i * 16, tag);
        put64(&mut b, 0x3388 + i * 16, val);
    }

    let shstr =
        b"\0.rodata\0.text\0.plt.sec\0.got.plt\0.dynsym\0.dynstr\0.rela.plt\0.dynamic\0.shstrtab\0";
    b[0x3480..0x3480 + shstr.len()].copy_from_slice(shstr);
    type ShdrSpec = (u32, u32, u64, u64, u64, u64, u32, u32, u64);
    let secs: [ShdrSpec; 8] = [
        (
            1,
            1,
            2,
            ELF_RODATA_VA,
            ELF_RODATA_OFF as u64,
            ro_sz,
            0,
            0,
            0,
        ),
        (
            9,
            1,
            6,
            ELF_TEXT_VA,
            ELF_TEXT_OFF as u64,
            code.len() as u64,
            0,
            0,
            0,
        ),
        (
            15,
            1,
            6,
            ELF_PLT_VA,
            ELF_PLT_OFF as u64,
            (plt_names.len() * 16) as u64,
            0,
            0,
            16,
        ),
        (
            24,
            1,
            3,
            ELF_GOT_VA,
            ELF_RW_OFF as u64,
            (plt_names.len() * 8) as u64,
            0,
            0,
            8,
        ),
        (
            33,
            11,
            2,
            ELF_BASE + 0x3100,
            0x3100,
            ((entry_sym + 1) * 24) as u64,
            6,
            1,
            24,
        ),
        (
            41,
            3,
            2,
            ELF_BASE + 0x3200,
            0x3200,
            dynstr.len() as u64,
            0,
            0,
            0,
        ),
        (
            49,
            4,
            2,
            ELF_BASE + 0x3300,
            0x3300,
            (plt_names.len() * 24) as u64,
            5,
            0,
            24,
        ),
        (
            59,
            6,
            3,
            ELF_BASE + 0x3380,
            0x3380,
            (dyn_entries.len() * 16) as u64,
            6,
            0,
            16,
        ),
    ];
    for (i, (name, ty, fl, va, off, sz, link, info, ent)) in secs.into_iter().enumerate() {
        let at = shoff + (i + 1) * 64;
        put32(&mut b, at, name);
        put32(&mut b, at + 4, ty);
        put64(&mut b, at + 8, fl);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, off);
        put64(&mut b, at + 32, sz);
        put32(&mut b, at + 40, link);
        put32(&mut b, at + 44, info);
        put64(&mut b, at + 48, 8);
        put64(&mut b, at + 56, ent);
    }
    let total_sh = 10u16;
    b.resize(shoff + usize::from(total_sh) * 64, 0);
    put16(&mut b, 60, total_sh);
    put16(&mut b, 62, 9);
    let shstr_at = shoff + 9 * 64;
    put32(&mut b, shstr_at, 68);
    put32(&mut b, shstr_at + 4, 3);
    put64(&mut b, shstr_at + 24, 0x3480);
    put64(&mut b, shstr_at + 32, shstr.len() as u64);
    put64(&mut b, shstr_at + 48, 1);
    b
}

/// Self-contained PE32+ Win64 image with `.rdata` constants and optional `.data` IAT imports.
fn build_pe32(rdata: &[u8], code: &[u8], imports: &[&str]) -> Vec<u8> {
    assert!(rdata.len() <= 0x80);
    assert!(code.len() <= 0x400);
    assert!(imports.len() <= 4);

    let has_imp = !imports.is_empty();
    let nsec = if has_imp { 3u16 } else { 2u16 };
    let mut b = vec![0u8; if has_imp { 0xe00 } else { 0xc00 }];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    for (at, v) in [(0x84, 0x8664), (0x86, nsec), (0x94, 0xf0), (0x96, 0x22)] {
        put16(&mut b, at, v);
    }
    let opt = 0x98;
    put16(&mut b, opt, 0x020b);
    put32(&mut b, opt + 4, 0x400);
    put32(&mut b, opt + 16, PE_TEXT_RVA);
    put32(&mut b, opt + 20, PE_TEXT_RVA);
    put64(&mut b, opt + 24, PE_BASE);
    put32(&mut b, opt + 32, 0x1000);
    put32(&mut b, opt + 36, 0x200);
    put16(&mut b, opt + 40, 6);
    put16(&mut b, opt + 48, 6);
    put32(&mut b, opt + 56, 0x4000);
    put32(&mut b, opt + 60, 0x400);
    put16(&mut b, opt + 68, 3);
    put32(&mut b, opt + 108, 16);

    b[PE_TEXT_OFF..PE_TEXT_OFF + code.len()].copy_from_slice(code);
    b[PE_RDATA_OFF..PE_RDATA_OFF + rdata.len()].copy_from_slice(rdata);

    if has_imp {
        let imp_rva = PE_RDATA_RVA + 0x100;
        let imp_off = PE_RDATA_OFF + 0x100;
        let ilt_rva = PE_RDATA_RVA + 0x140;
        let ilt_off = PE_RDATA_OFF + 0x140;
        let dll_rva = PE_RDATA_RVA + 0x180;
        let dll_off = PE_RDATA_OFF + 0x180;
        let mut str_rva = PE_RDATA_RVA + 0x1a0;
        let mut str_off = PE_RDATA_OFF + 0x1a0;

        b[dll_off..dll_off + 12].copy_from_slice(b"libmath.dll\0");
        put32(&mut b, imp_off, ilt_rva);
        put32(&mut b, imp_off + 12, dll_rva);
        put32(&mut b, imp_off + 16, PE_DATA_RVA);

        for (i, &name) in imports.iter().enumerate() {
            put64(&mut b, ilt_off + i * 8, str_rva as u64);
            put64(&mut b, PE_DATA_OFF + i * 8, str_rva as u64);
            put16(&mut b, str_off, 0); // hint
            b[str_off + 2..str_off + 2 + name.len()].copy_from_slice(name.as_bytes());
            let advance = (2 + name.len() + 2) & !1;
            str_rva += advance as u32;
            str_off += advance;
        }
        put32(&mut b, opt + 120, imp_rva);
        put32(&mut b, opt + 124, 40);
        put32(&mut b, opt + 208, PE_DATA_RVA);
        put32(&mut b, opt + 212, ((imports.len() + 1) * 8) as u32);
    }

    let mut sec_specs = vec![
        (
            &b".text\0\0\0"[..],
            0x400u32,
            PE_TEXT_RVA,
            0x400u32,
            PE_TEXT_OFF as u32,
            0x6000_0020u32,
        ),
        (
            &b".rdata\0\0"[..],
            0x400u32,
            PE_RDATA_RVA,
            0x400u32,
            PE_RDATA_OFF as u32,
            0x4000_0040u32,
        ),
    ];
    if has_imp {
        sec_specs.push((
            &b".data\0\0\0"[..],
            0x200u32,
            PE_DATA_RVA,
            0x200u32,
            PE_DATA_OFF as u32,
            0xc000_0040u32,
        ));
    }
    for (i, (name, vsize, rva, raw_sz, foff, chars)) in sec_specs.into_iter().enumerate() {
        let at = 0x188 + i * 40;
        b[at..at + 8].copy_from_slice(name);
        put32(&mut b, at + 8, vsize);
        put32(&mut b, at + 12, rva);
        put32(&mut b, at + 16, raw_sz);
        put32(&mut b, at + 20, foff);
        put32(&mut b, at + 36, chars);
    }
    b
}

#[test]
fn narrow_and_memory_test_with_multi_consumer_flags() -> Result<()> {
    let cases: &[(&str, &[u8])] = &[
        // test dil, 5; jne +2; xor eax, eax; ret; mov eax, 1; ret
        (
            "test dil, 5; jne",
            &[
                0x40, 0xf6, 0xc7, 0x05, 0x75, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00,
                0xc3,
            ],
        ),
        // test di, 0x8000; sets al; movzx eax, al; ret
        (
            "test di, 0x8000; sets al",
            &[
                0x66, 0xf7, 0xc7, 0x00, 0x80, 0x0f, 0x98, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
            ],
        ),
        // test byte ptr [rdi], 4; jne +3; xor eax, eax; ret; mov eax, 1; ret
        (
            "test byte [rdi], 4; jne",
            &[
                0xf6, 0x07, 0x04, 0x75, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
            ],
        ),
        // test qword ptr [rdi], rsi; js +3; xor eax, eax; ret; mov eax, 1; ret
        (
            "test qword [rdi], rsi; js",
            &[
                0x48, 0x85, 0x37, 0x78, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
            ],
        ),
        // test edi, edi; js +8; je +12; mov eax, 2; ret; mov eax, -1; ret; xor eax, eax; ret
        (
            "test edi, edi; js; je",
            &[
                0x85, 0xff, 0x78, 0x08, 0x74, 0x0c, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0xff,
                0xff, 0xff, 0xff, 0xc3, 0x31, 0xc0, 0xc3,
            ],
        ),
    ];
    for (label, code) in cases {
        let bytes = arithmetic(false, code);
        let (_, rendered) = explain_ready(&bytes)?;
        assert!(!rendered.trim().is_empty(), "{label}: empty output");
    }
    Ok(())
}

#[test]
fn movzx_movsx_64_and_bounded_16byte_rodata_tables() -> Result<()> {
    // 1. Reg & mem 64-bit extensions.
    let ext_cases: &[(&str, &[u8])] = &[
        ("movzx rax, di", &[0x48, 0x0f, 0xb7, 0xc7, 0xc3]),
        ("movsx rax, di", &[0x48, 0x0f, 0xbf, 0xc7, 0xc3]),
        (
            "movzx rax, byte [rdi+2]",
            &[0x48, 0x0f, 0xb6, 0x47, 0x02, 0xc3],
        ),
        (
            "movsx rax, word [rdi+4]",
            &[0x48, 0x0f, 0xbf, 0x47, 0x04, 0xc3],
        ),
    ];
    for (label, code) in ext_cases {
        let bytes = arithmetic(false, code);
        let (_, rendered) = explain_ready(&bytes)?;
        assert!(!rendered.trim().is_empty(), "{label}: empty output");
    }

    // 2. Bounded 16-byte byte table (`TableByte16`).
    let table16: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0,
        0x0f,
    ];
    let mut byte_code = vec![
        0x83, 0xe7, 0x0f, // and edi, 0x0f
        0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip + table16]
        0x0f, 0xb6, 0x04, 0x38, // movzx eax, byte ptr [rax + rdi]
        0xc3, // ret
    ];
    patch_rel32(&mut byte_code, 6, ELF_TEXT_VA + 10, ELF_RODATA_VA);
    let byte_elf = build_elf64(&table16, &byte_code, &[]);
    let (byte_rep, _) = explain_ready(&byte_elf)?;
    assert!(
        byte_rep
            .traces
            .values()
            .flat_map(|t| &t.steps)
            .any(|s| matches!(s.raw, Op::TableByte16 { bytes, .. } if bytes == table16)),
        "expected Op::TableByte16 with exact 16 bytes"
    );

    // 3. Bounded 16-byte 4x u32 word table (`TableWord4`, `rust_grid_choice` shape).
    let words4: [u32; 4] = [10, 20, 30, 40];
    let mut words_raw = [0u8; 16];
    for (i, w) in words4.iter().enumerate() {
        words_raw[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    let mut word_code = vec![
        0x83, 0xe7, 0x03, // and edi, 0x03
        0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip + words4]
        0x8b, 0x04, 0xb8, // mov eax, dword ptr [rax + rdi * 4]
        0xc3, // ret
    ];
    patch_rel32(&mut word_code, 6, ELF_TEXT_VA + 10, ELF_RODATA_VA);
    let word_elf = build_elf64(&words_raw, &word_code, &[]);
    let (word_rep, _) = explain_ready(&word_elf)?;
    assert!(
        word_rep
            .traces
            .values()
            .flat_map(|t| &t.steps)
            .any(|s| matches!(s.raw, Op::TableWord4 { words, .. } if words == words4)),
        "expected Op::TableWord4 with exact 4 u32 words"
    );

    // 4. Negative control: unbounded `.rodata` indexed read MUST stay Partial.
    let mut unbounded = vec![
        0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip + table16]
        0x0f, 0xb6, 0x04, 0x38, // movzx eax, byte ptr [rax + rdi]
        0xc3, // ret
    ];
    patch_rel32(&mut unbounded, 3, ELF_TEXT_VA + 7, ELF_RODATA_VA);
    let unb_elf = build_elf64(&table16, &unbounded, &[]);
    explain_partial(&unb_elf)?;
    Ok(())
}

#[test]
fn variable_shifts_rotates_mask_counts_and_enforce_flags_unknown_barrier() -> Result<()> {
    let positives: &[(&str, u32, &[u8])] = &[
        (
            "shl eax, cl",
            32,
            &[0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xe0, 0xc3],
        ),
        (
            "shr eax, cl",
            32,
            &[0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xe8, 0xc3],
        ),
        (
            "sar eax, cl",
            32,
            &[0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xf8, 0xc3],
        ),
        (
            "sar rax, cl",
            64,
            &[0x89, 0xf1, 0x48, 0x89, 0xf8, 0x48, 0xd3, 0xf8, 0xc3],
        ),
        (
            "rol rax, cl",
            64,
            &[0x89, 0xf1, 0x48, 0x89, 0xf8, 0x48, 0xd3, 0xc0, 0xc3],
        ),
        (
            "ror rax, cl",
            64,
            &[0x89, 0xf1, 0x48, 0x89, 0xf8, 0x48, 0xd3, 0xc8, 0xc3],
        ),
    ];
    for (label, bits, code) in positives {
        let bytes = arithmetic(false, code);
        let (_, rendered) = explain_ready(&bytes)?;
        assert!(
            has_shift_mask(&rendered, *bits),
            "{label}: missing explicit {bits}-bit mask in:\n{rendered}"
        );
    }

    // Negative controls: `shl/sar` by `cl` leaves flags undefined when count == 0.
    let negatives: &[(&str, &[u8])] = &[
        (
            "shl eax, cl; je",
            &[
                0x89, 0xf1, 0x89, 0xf8, 0xd3, 0xe0, 0x74, 0x03, 0x83, 0xc0, 0x01, 0xc3,
            ],
        ),
        (
            "sar rax, cl; js",
            &[
                0x89, 0xf1, 0x48, 0x89, 0xf8, 0x48, 0xd3, 0xf8, 0x78, 0x04, 0x48, 0x83, 0xc0, 0x01,
                0xc3,
            ],
        ),
    ];
    for (label, code) in negatives {
        let bytes = arithmetic(false, code);
        let rep = explain_partial(&bytes)?;
        assert!(
            matches!(rep.flow, Flow::Partial(_)),
            "{label} must stay Partial"
        );
    }
    Ok(())
}

#[test]
fn bt_supports_carry_consumers_and_rejects_undefined_zf() -> Result<()> {
    // bt edi, 5; setc al; movzx eax, al; ret
    let imm_setc = arithmetic(
        false,
        &[
            0x0f, 0xba, 0xe7, 0x05, 0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
        ],
    );
    explain_ready(&imm_setc)?;

    // bt rdi, rsi; jb .set; xor eax, eax; ret; .set: mov eax, 1; ret
    let reg_jb = arithmetic(
        false,
        &[
            0x48, 0x0f, 0xa3, 0xf7, 0x72, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00,
            0xc3,
        ],
    );
    explain_ready(&reg_jb)?;

    // Negative control: bt edi, 5; je (ZF is undefined after `bt`).
    let imm_je = arithmetic(
        false,
        &[
            0x0f, 0xba, 0xe7, 0x05, 0x74, 0x06, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0,
            0xc3,
        ],
    );
    explain_partial(&imm_je)?;
    Ok(())
}

#[test]
fn sse_scalar_arith_rodata_const_field_rw_and_subsd_self_soundness() -> Result<()> {
    let mut rodata = [0u8; 16];
    rodata[0..8].copy_from_slice(&1.5_f64.to_le_bytes());
    rodata[8..16].copy_from_slice(&2.25_f64.to_le_bytes());

    // addsd xmm0, [rip + 1.5]; ret
    let mut ro_add = vec![0xf2, 0x0f, 0x58, 0x05, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut ro_add, 4, ELF_TEXT_VA + 8, ELF_RODATA_VA);
    let (ro_rep, ro_c) = explain_ready(&build_elf64(&rodata, &ro_add, &[]))?;
    assert!(ro_c.contains("1.5"), "expected 1.5 constant in:\n{ro_c}");
    let Flow::Ready(prog) = &ro_rep.flow else {
        panic!();
    };
    assert!(
        prog.nodes[0]
            .body
            .iter()
            .any(|a| a.output.ty == Type::Float64 && (143..=158).contains(&a.output.slot.0))
    );

    // movsd xmm0, [rdi+8]; addsd xmm0, [rip + 2.25]; movsd [rdi+16], xmm0; ret
    let mut field_rw = vec![
        0xf2, 0x0f, 0x10, 0x47, 0x08, // movsd xmm0, [rdi+8]
        0xf2, 0x0f, 0x58, 0x05, 0, 0, 0, 0, // addsd xmm0, [rip + 2.25]
        0xf2, 0x0f, 0x11, 0x47, 0x10, // movsd [rdi+16], xmm0
        0xc3,
    ];
    patch_rel32(&mut field_rw, 9, ELF_TEXT_VA + 13, ELF_RODATA_VA + 8);
    let (_, rw_c) = explain_ready(&build_elf64(&rodata, &field_rw, &[]))?;
    assert!(rw_c.contains("2.25"), "expected 2.25 in:\n{rw_c}");

    // Soundness guard: `subsd xmm0, xmm0` MUST NOT fold to 0.0 (NaN - NaN = NaN).
    let sub_self = arithmetic(false, &[0xf2, 0x0f, 0x5c, 0xc0, 0xc3]);
    let (_, sub_c) = explain_ready(&sub_self)?;
    assert!(
        sub_c.contains('-') || sub_c.to_ascii_lowercase().contains("sub"),
        "subsd xmm0, xmm0 must retain subtraction semantics:\n{sub_c}"
    );
    let lower = sub_c.to_ascii_lowercase();
    assert!(
        !lower.contains("return 0.0;")
            && !lower.contains("return 0;")
            && !lower.contains("return (double)0.0;"),
        "UNSOUND fold: subsd xmm0, xmm0 folded to zero:\n{sub_c}"
    );
    Ok(())
}

#[test]
fn sse_conversions_use_explicit_cvtt_helpers_and_fp_types() -> Result<()> {
    let cases: &[(&str, &[u8], Type, bool)] = &[
        (
            "cvtsi2sd xmm0, edi",
            &[0xf2, 0x0f, 0x2a, 0xc7, 0xc3],
            Type::Float64,
            false,
        ),
        (
            "cvttsd2si eax, xmm0",
            &[0xf2, 0x0f, 0x2c, 0xc0, 0xc3],
            Type::Word32,
            true,
        ),
        (
            "cvttsd2si rax, xmm0",
            &[0xf2, 0x48, 0x0f, 0x2c, 0xc0, 0xc3],
            Type::Wide64,
            true,
        ),
        (
            "cvttss2si eax, xmm0",
            &[0xf3, 0x0f, 0x2c, 0xc0, 0xc3],
            Type::Word32,
            true,
        ),
        (
            "cvtss2sd xmm0, xmm0",
            &[0xf3, 0x0f, 0x5a, 0xc0, 0xc3],
            Type::Float64,
            false,
        ),
        (
            "cvtsd2ss xmm0, xmm0",
            &[0xf2, 0x0f, 0x5a, 0xc0, 0xc3],
            Type::Float32,
            false,
        ),
    ];
    for (label, code, expected_ty, needs_cvtt) in cases {
        let bytes = arithmetic(false, code);
        let (rep, rendered) = explain_ready(&bytes)?;
        let Flow::Ready(prog) = &rep.flow else {
            panic!();
        };
        assert!(
            prog.nodes[0]
                .body
                .iter()
                .any(|a| a.output.ty == *expected_ty),
            "{label}: missing expected type {expected_ty:?} in {:?}",
            prog.nodes[0].body
        );
        if *needs_cvtt {
            assert!(
                has_cvtt_helper(&rendered),
                "{label}: missing explicit cvtt* helper (must not be bare cast):\n{rendered}"
            );
            assert!(
                !rendered.contains("(int32_t)") && !rendered.contains("(int64_t)"),
                "{label}: bare integer cast used instead of cvtt* helper:\n{rendered}"
            );
        }
    }
    Ok(())
}

#[test]
fn ieee754_ucomisd_and_ucomiss_predicates_are_unordered_aware() -> Result<()> {
    let single_ccs: &[(&str, u8, &[u8])] = &[
        ("ja", 0x77, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("jae", 0x73, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("jb", 0x72, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("jbe", 0x76, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("je", 0x74, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("jne", 0x75, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("jp", 0x7a, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("jnp", 0x7b, &[0x66, 0x0f, 0x2e, 0xc1]),
        ("ucomiss jb", 0x72, &[0x0f, 0x2e, 0xc1]),
    ];
    for (label, jcc, cmp) in single_ccs {
        let mut code = cmp.to_vec();
        code.extend_from_slice(&[
            *jcc, 0x03, 0x31, 0xc0, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
        ]);
        let (_, rendered) = explain_ready(&arithmetic(false, &code))?;
        match *label {
            "jb" | "ucomiss jb" => assert!(
                has_neg_cmp(&rendered, ">=") || contains_unordered_token(&rendered),
                "{label} must be unordered-aware:\n{rendered}"
            ),
            "jbe" => assert!(
                has_neg_cmp(&rendered, ">") || contains_unordered_token(&rendered),
                "{label} must be unordered-aware:\n{rendered}"
            ),
            "je" => assert!(
                contains_unordered_token(&rendered),
                "{label} must be unordered-aware:\n{rendered}"
            ),
            "ja" => assert!(
                rendered.contains('>') && !rendered.contains(">="),
                "{label} expected ordered '>':\n{rendered}"
            ),
            "jae" => assert!(
                rendered.contains(">="),
                "{label} expected ordered '>=':\n{rendered}"
            ),
            "jne" => assert!(
                rendered.contains("!="),
                "{label} expected '!=':\n{rendered}"
            ),
            "jp" => assert!(
                contains_unordered_token(&rendered),
                "{label} expected unordered token:\n{rendered}"
            ),
            "jnp" => assert!(
                contains_ordered_token(&rendered),
                "{label} expected ordered token:\n{rendered}"
            ),
            _ => unreachable!(),
        }
    }

    // Compiler NaN-safe equality: ucomisd xmm0, xmm1; jne .ne; jp .ne; mov eax, 1; ret; .ne: xor eax, eax; ret
    let nan_safe_eq: &[u8] = &[
        0x66, 0x0f, 0x2e, 0xc1, // ucomisd xmm0, xmm1
        0x75, 0x08, // jne +8 -> .ne
        0x7a, 0x06, // jp +6 -> .ne
        0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xc3, // ret
        0x31, 0xc0, 0xc3, // xor eax, eax; ret
    ];
    let (_, ns_c) = explain_ready(&arithmetic(false, nan_safe_eq))?;
    assert!(
        ns_c.contains("==") || ns_c.contains("!="),
        "NaN-safe equality missing eq/ne:\n{ns_c}"
    );
    assert!(
        contains_unordered_token(&ns_c) || contains_ordered_token(&ns_c),
        "NaN-safe equality missing ordered/unordered guard:\n{ns_c}"
    );
    assert!(
        !ns_c.to_ascii_lowercase().contains("|| is_unordered")
            && !ns_c.to_ascii_lowercase().contains("|| isnan"),
        "NaN-safe equality wrongly collapsed to unordered '||':\n{ns_c}"
    );
    Ok(())
}

#[test]
fn sysv_and_win64_xmm_abi_clobbers_saves_and_mixed_args() -> Result<()> {
    // 1. SysV xmm6 clobber across call -> Partial.
    let mut sysv_clob = vec![
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0xf2, 0x0f, 0x10, 0xf0, // movsd xmm6, xmm0
        0xe8, 0, 0, 0, 0, // call sink_double@plt
        0xf2, 0x0f, 0x10, 0xc6, // movsd xmm0, xmm6
        0x48, 0x83, 0xc4, 0x08, 0xc3,
    ];
    patch_rel32(&mut sysv_clob, 9, ELF_TEXT_VA + 13, ELF_PLT_VA);
    explain_partial(&build_elf64(&[0u8; 16], &sysv_clob, &["sink_double"]))?;

    // 2. Win64 volatile xmm5 clobber -> Partial.
    let mut win64_x5 = vec![
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0xf2, 0x0f, 0x10, 0xe8, // movsd xmm5, xmm0
        0xff, 0x15, 0, 0, 0, 0, // call [rip + fp_cb]
        0xf2, 0x0f, 0x58, 0xc5, // addsd xmm0, xmm5
        0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    patch_rel32(&mut win64_x5, 10, PE_TEXT_VA + 14, PE_DATA_VA);
    explain_partial(&build_pe32(&[0u8; 16], &win64_x5, &["fp_cb"]))?;

    // 3. Win64 unsaved xmm6 overwrite -> Partial.
    let mut win64_x6_unsaved = vec![
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0xf2, 0x0f, 0x10, 0xf0, // movsd xmm6, xmm0
        0xff, 0x15, 0, 0, 0, 0, // call [rip + fp_cb]
        0xf2, 0x0f, 0x58, 0xc6, // addsd xmm0, xmm6
        0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    patch_rel32(&mut win64_x6_unsaved, 10, PE_TEXT_VA + 14, PE_DATA_VA);
    explain_partial(&build_pe32(&[0u8; 16], &win64_x6_unsaved, &["fp_cb"]))?;

    // 4. Win64 callee-saved xmm6 saved/restored across call -> Ready.
    let mut win64_x6_saved = vec![
        0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38
        0xf2, 0x0f, 0x11, 0x74, 0x24, 0x20, // movsd [rsp+0x20], xmm6
        0xf2, 0x0f, 0x10, 0xf0, // movsd xmm6, xmm0
        0xff, 0x15, 0, 0, 0, 0, // call [rip + fp_cb]
        0xf2, 0x0f, 0x58, 0xc6, // addsd xmm0, xmm6
        0xf2, 0x0f, 0x10, 0x74, 0x24, 0x20, // movsd xmm6, [rsp+0x20]
        0x48, 0x83, 0xc4, 0x38, 0xc3,
    ];
    patch_rel32(&mut win64_x6_saved, 16, PE_TEXT_VA + 20, PE_DATA_VA);
    explain_ready(&build_pe32(&[0u8; 16], &win64_x6_saved, &["fp_cb"]))?;

    // 5. Win64 mixed positional args: rcx(0), xmm1(1), r8(2), xmm3(3) => fp_args == 0x0a.
    let mut win64_mixed = vec![
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0x83, 0xc1, 0x01, // add ecx, 1
        0xf2, 0x0f, 0x58, 0xc9, // addsd xmm1, xmm1
        0x41, 0x83, 0xc0, 0x02, // add r8d, 2
        0xf2, 0x0f, 0x58, 0xdb, // addsd xmm3, xmm3
        0xff, 0x15, 0, 0, 0, 0, // call [rip + mixed_cb]
        0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    patch_rel32(&mut win64_mixed, 21, PE_TEXT_VA + 25, PE_DATA_VA);
    let (mixed_rep, _) = explain_ready(&build_pe32(&[0u8; 16], &win64_mixed, &["mixed_cb"]))?;
    let Flow::Ready(mixed_prog) = &mixed_rep.flow else {
        panic!();
    };
    let (fp_args, xmm_clob) = mixed_prog.nodes[0]
        .body
        .iter()
        .find_map(|a| match a.expr {
            Op::AbiCall {
                fp_args,
                xmm_clobbered_mask,
                ..
            } => Some((fp_args, xmm_clobbered_mask)),
            _ => None,
        })
        .expect("expected AbiCall in win64_mixed");
    assert_eq!(fp_args, 0x0a, "expected Win64 mixed fp_args == 0b1010");
    assert_eq!(
        xmm_clob & 0x003f,
        0x003f,
        "Win64 volatile xmm0..xmm5 must be clobbered"
    );
    Ok(())
}

#[test]
fn unknown_effects_fail_closed_as_partial() -> Result<()> {
    let negatives: &[(&str, &[u8])] = &[
        ("vaddsd (AVX)", &[0xc5, 0xfb, 0x58, 0xc1, 0xc3]),
        ("fld (x87)", &[0xdd, 0x07, 0xc3]),
        ("addpd (packed SSE)", &[0x66, 0x0f, 0x58, 0xc1, 0xc3]),
        ("stmxcsr (MXCSR)", &[0x0f, 0xae, 0x1f, 0xc3]),
        (
            "fs:[0x30] unsupported TLS offset",
            &[
                0x64, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xc3,
            ],
        ),
    ];
    for (label, code) in negatives {
        let rep = explain_partial(&arithmetic(false, code))?;
        assert!(
            matches!(rep.flow, Flow::Partial(_)),
            "{label} must stay Partial"
        );
    }
    Ok(())
}

#[test]
fn verify_sources_with_rejects_forged_tables_and_float_constants() -> Result<()> {
    // 1. Forged TableByte16 bytes.
    let table16: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut byte_code = vec![
        0x83, 0xe7, 0x0f, 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x0f, 0xb6, 0x04, 0x38, 0xc3,
    ];
    patch_rel32(&mut byte_code, 6, ELF_TEXT_VA + 10, ELF_RODATA_VA);
    let byte_elf = build_elf64(&table16, &byte_code, &[]);
    let mut byte_rep = Image::parse(&byte_elf)?.explain(None)?;
    byte_rep.verify_sources_with(&SliceSource(&byte_elf))?;
    let mut mutated = false;
    for t in byte_rep.traces.values_mut() {
        for s in &mut t.steps {
            if let (Op::TableByte16 { bytes: r, .. }, Op::TableByte16 { bytes: v, .. }) =
                (&mut s.raw, &mut s.ssa)
            {
                r[0] ^= 0xff;
                v[0] ^= 0xff;
                mutated = true;
            }
        }
        assert!(
            t.valid(),
            "byte tamper must remain structurally trace-valid"
        );
    }
    assert!(mutated, "expected TableByte16 step to tamper");
    assert!(
        byte_rep
            .verify_sources_with(&SliceSource(&byte_elf))
            .is_err()
    );

    // 2. Forged TableWord4 words.
    let words4: [u32; 4] = [100, 200, 300, 400];
    let mut words_raw = [0u8; 16];
    for (i, w) in words4.iter().enumerate() {
        words_raw[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    let mut word_code = vec![
        0x83, 0xe7, 0x03, 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x8b, 0x04, 0xb8, 0xc3,
    ];
    patch_rel32(&mut word_code, 6, ELF_TEXT_VA + 10, ELF_RODATA_VA);
    let word_elf = build_elf64(&words_raw, &word_code, &[]);
    let mut word_rep = Image::parse(&word_elf)?.explain(None)?;
    word_rep.verify_sources_with(&SliceSource(&word_elf))?;
    let mut mutated = false;
    for t in word_rep.traces.values_mut() {
        for s in &mut t.steps {
            if let (Op::TableWord4 { words: r, .. }, Op::TableWord4 { words: v, .. }) =
                (&mut s.raw, &mut s.ssa)
            {
                r[3] ^= 1;
                v[3] ^= 1;
                mutated = true;
            }
        }
        assert!(
            t.valid(),
            "word tamper must remain structurally trace-valid"
        );
    }
    assert!(mutated, "expected TableWord4 step to tamper");
    assert!(
        word_rep
            .verify_sources_with(&SliceSource(&word_elf))
            .is_err()
    );

    // 3. Forged FloatConst64 bits and span.
    let mut rodata = [0u8; 16];
    rodata[0..8].copy_from_slice(&1.5_f64.to_le_bytes());
    let mut mov_const = vec![0xf2, 0x0f, 0x10, 0x05, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut mov_const, 4, ELF_TEXT_VA + 8, ELF_RODATA_VA);
    let fc_elf = build_elf64(&rodata, &mov_const, &[]);
    let mut fc_rep = Image::parse(&fc_elf)?.explain(None)?;
    fc_rep.verify_sources_with(&SliceSource(&fc_elf))?;
    let mut mutated = false;
    for t in fc_rep.traces.values_mut() {
        for s in &mut t.steps {
            if let (Op::FloatConst64 { bits: r, .. }, Op::FloatConst64 { bits: v, .. }) =
                (&mut s.raw, &mut s.ssa)
            {
                *r ^= 1;
                *v ^= 1;
                mutated = true;
            }
        }
        assert!(t.valid());
    }
    assert!(mutated, "expected FloatConst64 step to tamper");
    assert!(fc_rep.verify_sources_with(&SliceSource(&fc_elf)).is_err());

    // 4. Forged FloatBinConst64 bits/span.
    let mut add_const = vec![0xf2, 0x0f, 0x58, 0x05, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut add_const, 4, ELF_TEXT_VA + 8, ELF_RODATA_VA);
    let fbc_elf = build_elf64(&rodata, &add_const, &[]);
    let mut fbc_rep = Image::parse(&fbc_elf)?.explain(None)?;
    fbc_rep.verify_sources_with(&SliceSource(&fbc_elf))?;
    let saved = fbc_rep
        .traces
        .iter()
        .next()
        .map(|(k, v)| (*k, serde_json::to_vec(v).unwrap()))
        .unwrap();
    let mut mutated = false;
    for t in fbc_rep.traces.values_mut() {
        for s in &mut t.steps {
            if let (Op::FloatBinConst64 { bits: r, .. }, Op::FloatBinConst64 { bits: v, .. }) =
                (&mut s.raw, &mut s.ssa)
            {
                *r ^= 1;
                *v ^= 1;
                mutated = true;
            }
        }
        assert!(t.valid());
    }
    assert!(mutated, "expected FloatBinConst64 step to tamper");
    assert!(fbc_rep.verify_sources_with(&SliceSource(&fbc_elf)).is_err());
    // Restore and forge span.file.
    fbc_rep
        .traces
        .insert(saved.0, serde_json::from_slice(&saved.1).unwrap());
    for t in fbc_rep.traces.values_mut() {
        for s in &mut t.steps {
            if let (Op::FloatBinConst64 { span: rs, .. }, Op::FloatBinConst64 { span: vs, .. }) =
                (&mut s.raw, &mut s.ssa)
            {
                rs.file += 1;
                vs.file += 1;
            }
        }
    }
    assert!(fbc_rep.verify_sources_with(&SliceSource(&fbc_elf)).is_err());
    Ok(())
}

#[test]
fn trace_valid_rejects_mismatched_zf_kinds_and_bad_span_lengths() {
    let sp = |va, file, len| Span { va, file, len };

    // 1. Branch consuming BitTestImm32 (`ZfKind::BitTest`) must be rejected.
    let bt_branch = Trace {
        skipped: 0,
        steps: vec![
            Step {
                source: sp(0x2000, 0x100, 4),
                destination: Some(ZF),
                raw: Op::BitTestImm32(Slot(7), 5),
                ssa: Op::BitTestImm32(Value::Input(Slot(7)), 5),
                definition: Some(0),
            },
            Step {
                source: sp(0x2004, 0x104, 2),
                destination: None,
                raw: Op::Branch {
                    zero: ZF,
                    on_equal: true,
                    taken: 0x2010,
                    other: 0x2006,
                },
                ssa: Op::Branch {
                    zero: Value::Definition(0),
                    on_equal: true,
                    taken: 0x2010,
                    other: 0x2006,
                },
                definition: None,
            },
        ],
    };
    assert!(!bt_branch.valid(), "Branch must reject BitTestImm32 flags");

    let mut bt_carry = bt_branch;
    bt_carry.steps[1].raw = Op::CarryBranch {
        flag: ZF,
        on_carry: true,
        taken: 0x2010,
        other: 0x2006,
    };
    bt_carry.steps[1].ssa = Op::CarryBranch {
        flag: Value::Definition(0),
        on_carry: true,
        taken: 0x2010,
        other: 0x2006,
    };
    assert!(
        bt_carry.valid(),
        "CarryBranch must accept BitTestImm32 flags"
    );

    // 2. Branch consuming FloatCmp64 (`ZfKind::FloatCmp`) must be rejected.
    let fp_branch = Trace {
        skipped: 0,
        steps: vec![
            Step {
                source: sp(0x2000, 0x100, 4),
                destination: Some(ZF),
                raw: Op::FloatCmp64 {
                    pred: FloatPred::LtOrUnordered,
                    lhs: Slot(stack::XMM_BASE),
                    rhs: Slot(stack::XMM_BASE + 1),
                },
                ssa: Op::FloatCmp64 {
                    pred: FloatPred::LtOrUnordered,
                    lhs: Value::Input(Slot(stack::XMM_BASE)),
                    rhs: Value::Input(Slot(stack::XMM_BASE + 1)),
                },
                definition: Some(0),
            },
            Step {
                source: sp(0x2004, 0x104, 2),
                destination: None,
                raw: Op::Branch {
                    zero: ZF,
                    on_equal: true,
                    taken: 0x2010,
                    other: 0x2006,
                },
                ssa: Op::Branch {
                    zero: Value::Definition(0),
                    on_equal: true,
                    taken: 0x2010,
                    other: 0x2006,
                },
                definition: None,
            },
        ],
    };
    assert!(!fp_branch.valid(), "Branch must reject FloatCmp64 flags");

    let mut fp_ok = fp_branch;
    fp_ok.steps[1].raw = Op::FloatCmpBranch {
        cmp: ZF,
        pred: FloatPred::LtOrUnordered,
        on_true: true,
        taken: 0x2010,
        other: 0x2006,
    };
    fp_ok.steps[1].ssa = Op::FloatCmpBranch {
        cmp: Value::Definition(0),
        pred: FloatPred::LtOrUnordered,
        on_true: true,
        taken: 0x2010,
        other: 0x2006,
    };
    assert!(fp_ok.valid(), "FloatCmpBranch must accept FloatCmp64 flags");

    // 3. Forged TableByte16 / TableWord4 / FloatConst64 / FloatBinConst64 wrong span.len.
    let make_single = |dst, raw: Op<Slot>, ssa: Op<Value>| Trace {
        skipped: 0,
        steps: vec![Step {
            source: sp(0x2000, 0x100, 4),
            destination: Some(dst),
            raw,
            ssa,
            definition: Some(0),
        }],
    };
    let bad_t16 = Op::TableByte16 {
        base: Slot(0),
        index: Slot(7),
        span: sp(0x1000, 0x1000, 4),
        bytes: [0; 16],
    };
    let bad_t16_v = bad_t16.map(Value::Input);
    assert!(!make_single(Slot(0), bad_t16, bad_t16_v).valid());

    let bad_tw4 = Op::TableWord4 {
        base: Slot(0),
        index: Slot(7),
        span: sp(0x1000, 0x1000, 64),
        words: [0; 4],
        add: None,
    };
    let bad_tw4_v = bad_tw4.map(Value::Input);
    assert!(!make_single(Slot(0), bad_tw4, bad_tw4_v).valid());

    let bad_fc64 = Op::FloatConst64 {
        span: sp(0x1000, 0x1000, 4),
        bits: 1.5_f64.to_bits(),
    };
    let bad_fc64_v = bad_fc64.map(Value::Input);
    assert!(!make_single(Slot(stack::XMM_BASE), bad_fc64, bad_fc64_v).valid());

    let bad_fbc64 = Op::FloatBinConst64 {
        op: FloatBinOp::Add,
        lhs: Slot(stack::XMM_BASE),
        span: sp(0x1000, 0x1000, 4),
        bits: 1.5_f64.to_bits(),
    };
    let bad_fbc64_v = bad_fbc64.map(Value::Input);
    assert!(!make_single(Slot(stack::XMM_BASE), bad_fbc64, bad_fbc64_v).valid());
}

#[test]
fn program_validate_rejects_clobbered_xmm_read_and_indexed_load_on_address64() {
    // 1. Reading XMM6 after AbiCall with xmm_clobbered_mask bit 6 set must fail validate().
    let make_xmm_prog = |xmm_clobbered_mask: u16, fp_return: Option<FpType>| Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x2000,
            dominators: Set::from([0x2000]),
            phis: vec![],
            body: vec![
                Assign {
                    output: Binding {
                        id: 0,
                        slot: Slot(0),
                        ty: Type::Word32,
                    },
                    source: Span {
                        va: 0x2000,
                        file: 0x100,
                        len: 5,
                    },
                    expr: Op::AbiCall {
                        target: 0x3000,
                        args: [None; 6],
                        arg_count: 0,
                        wide_args: 0,
                        wide_return: false,
                        clobbered_mask: 0x0f07,
                        provenance: CallProvenance::ExternalAbiImport,
                        import_name: Some(CallSymbol::new("cb")),
                        tail: false,
                        noreturn: false,
                        fp_args: 0,
                        fp_return,
                        xmm_clobbered_mask,
                        is_void: false,
                        fp_single_mask: 0,
                        pointer_args: 0,
                        writes_memory: true,
                        unknown_mem_effects: true,
                    },
                },
                Assign {
                    output: Binding {
                        id: 1,
                        slot: Slot(stack::XMM_BASE),
                        ty: Type::Float64,
                    },
                    source: Span {
                        va: 0x2005,
                        file: 0x105,
                        len: 4,
                    },
                    expr: Op::FloatCopy64(Use::Input(Slot(stack::XMM_BASE + 6))),
                },
            ],
            exit: Exit::Return(Some(Use::Def(0))),
            end: Span {
                va: 0x2009,
                file: 0x109,
                len: 1,
            },
        }],
    };
    assert!(
        make_xmm_prog(0x003f, None).validate().is_ok(),
        "Win64 preserved xmm6 must pass validate()"
    );
    assert!(
        make_xmm_prog(0x007f, None).validate().is_err(),
        "reading clobbered xmm6 must fail validate()"
    );
    assert!(
        make_xmm_prog(0xffff, None).validate().is_err(),
        "SysV full xmm clobber must reject xmm6 read"
    );

    // 2. IndexedLoad on Type::Address64 base must fail validate().
    let make_idx_prog = |use_addr: bool| Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x2000,
            dominators: Set::from([0x2000]),
            phis: vec![],
            body: vec![
                Assign {
                    output: Binding {
                        id: 0,
                        slot: Slot(0),
                        ty: if use_addr {
                            Type::Address64
                        } else {
                            Type::Wide64
                        },
                    },
                    source: Span {
                        va: 0x2000,
                        file: 0x100,
                        len: 7,
                    },
                    expr: if use_addr {
                        Op::Address64(0x40_0000)
                    } else {
                        Op::Move64(Use::Input(Slot(7)))
                    },
                },
                Assign {
                    output: Binding {
                        id: 1,
                        slot: Slot(0),
                        ty: Type::Word32,
                    },
                    source: Span {
                        va: 0x2007,
                        file: 0x107,
                        len: 4,
                    },
                    expr: Op::IndexedLoad {
                        base: Use::Def(0),
                        index: Use::Input(Slot(6)),
                        scale: 1,
                        disp: 0,
                        bits: 8,
                        signed: false,
                    },
                },
            ],
            exit: Exit::Return(Some(Use::Def(1))),
            end: Span {
                va: 0x200b,
                file: 0x10b,
                len: 1,
            },
        }],
    };
    assert!(
        make_idx_prog(false).validate().is_ok(),
        "IndexedLoad on Wide64 base must pass validate()"
    );
    assert!(
        make_idx_prog(true).validate().is_err(),
        "IndexedLoad on Address64 base must fail validate()"
    );
}

#[test]
fn m1_xmm_branch_divergence_and_loop_writes_fail_closed() -> Result<()> {
    // Branch XMM divergence: addsd xmm0, xmm1; test edi, edi; je .join; mulsd xmm0, xmm1; .join: ret
    let diverge: &[u8] = &[
        0xf2, 0x0f, 0x58, 0xc1, // addsd xmm0, xmm1
        0x85, 0xff, // test edi, edi
        0x74, 0x04, // je +4 -> .join
        0xf2, 0x0f, 0x59, 0xc1, // mulsd xmm0, xmm1
        0xc3, // .join: ret
    ];
    explain_partial(&arithmetic(false, diverge))?;

    // Loop XMM write: xorpd xmm0, xmm0; .loop: addsd xmm0, xmm1; sub edi, 1; jne .loop; ret
    let loop_xmm: &[u8] = &[
        0x66, 0x0f, 0x57, 0xc0, // xorpd xmm0, xmm0
        0xf2, 0x0f, 0x58, 0xc1, // .loop: addsd xmm0, xmm1
        0x83, 0xef, 0x01, // sub edi, 1
        0x75, 0xf7, // jne -9 -> .loop
        0xc3, // ret
    ];
    explain_partial(&arithmetic(false, loop_xmm))?;
    Ok(())
}

#[test]
fn m2_movsx_64_from_word_mem_keeps_wide64_and_sign_extend_helper() -> Result<()> {
    // movsx rax, word ptr [rdi+4]; add rax, rsi; ret
    let code: &[u8] = &[
        0x48, 0x0f, 0xbf, 0x47, 0x04, // movsx rax, word ptr [rdi+4]
        0x48, 0x01, 0xf0, // add rax, rsi
        0xc3, // ret
    ];
    let (rep, rendered) = explain_ready(&arithmetic(false, code))?;
    let Flow::Ready(prog) = &rep.flow else {
        panic!("expected Ready");
    };
    let ext = prog.nodes[0]
        .body
        .iter()
        .find(|a| {
            matches!(
                a.expr,
                Op::FieldLoadExt64 {
                    bits: 16,
                    signed: true,
                    offset: 4,
                    ..
                }
            )
        })
        .expect("expected Op::FieldLoadExt64(16, signed=true)");
    assert_eq!(ext.output.ty, Type::Wide64);
    assert!(
        rendered.contains("sign_extend_i64_from_i16("),
        "expected sign_extend_i64_from_i16( in:\n{rendered}"
    );
    Ok(())
}

#[test]
fn m3_abi_call_preserves_gpr_and_fp_positional_args() -> Result<()> {
    // 1. SysV mixed (rdi, xmm0) call:
    //    sub rsp, 8; mov edi, 3; addsd xmm0, xmm0; call sink_double@plt; add rsp, 8; ret
    let mut sysv_code = vec![
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0xbf, 0x03, 0x00, 0x00, 0x00, // mov edi, 3
        0xf2, 0x0f, 0x58, 0xc0, // addsd xmm0, xmm0
        0xe8, 0, 0, 0, 0, // call sink_double@plt
        0x48, 0x83, 0xc4, 0x08, 0xc3, // add rsp, 8; ret
    ];
    patch_rel32(&mut sysv_code, 14, ELF_TEXT_VA + 18, ELF_PLT_VA);
    let (sysv_rep, _) = explain_ready(&build_elf64(&[0u8; 16], &sysv_code, &["sink_double"]))?;
    let Flow::Ready(sysv_prog) = &sysv_rep.flow else {
        panic!("expected Ready");
    };
    let body = &sysv_prog.nodes[0].body;
    let (args, arg_count, fp_args) = body
        .iter()
        .find_map(|a| match a.expr {
            Op::AbiCall {
                args,
                arg_count,
                fp_args,
                ..
            } => Some((args, arg_count, fp_args)),
            _ => None,
        })
        .expect("expected AbiCall in SysV mixed call");
    assert_eq!(arg_count, 2, "expected 2 positional args");
    assert_eq!(fp_args, 0x2, "expected fp_args == 0b10 (slot 1 is xmm0)");
    let slot_of = |u: Use| match u {
        Use::Input(s) => s,
        Use::Def(id) => {
            body.iter()
                .find(|a| a.output.id == id)
                .expect("missing arg def")
                .output
                .slot
        }
    };
    let a0_slot = slot_of(args[0].expect("missing args[0]"));
    let a1_slot = slot_of(args[1].expect("missing args[1]"));
    assert!(
        !stack::is_xmm(a0_slot) && a0_slot == Slot(7),
        "args[0] must be GPR rdi, got {a0_slot:?}"
    );
    assert!(
        stack::is_xmm(a1_slot) && a1_slot == Slot(stack::XMM_BASE),
        "args[1] must be xmm0, got {a1_slot:?}"
    );

    // 2. Win64 newer GPR after stale xmm0:
    //    sub rsp, 0x28; addsd xmm0, xmm0; cvttsd2si ecx, xmm0; call [rip + cb]; add rsp, 0x28; ret
    let mut win64_code = vec![
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0xf2, 0x0f, 0x58, 0xc0, // addsd xmm0, xmm0
        0xf2, 0x0f, 0x2c, 0xc8, // cvttsd2si ecx, xmm0
        0xff, 0x15, 0, 0, 0, 0, // call [rip + cb]
        0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp, 0x28; ret
    ];
    patch_rel32(&mut win64_code, 14, PE_TEXT_VA + 18, PE_DATA_VA);
    let (win_rep, _) = explain_ready(&build_pe32(&[0u8; 16], &win64_code, &["cb"]))?;
    let Flow::Ready(win_prog) = &win_rep.flow else {
        panic!("expected Ready");
    };
    let wbody = &win_prog.nodes[0].body;
    let (wargs, warg_count, wfp_args) = wbody
        .iter()
        .find_map(|a| match a.expr {
            Op::AbiCall {
                args,
                arg_count,
                fp_args,
                ..
            } => Some((args, arg_count, fp_args)),
            _ => None,
        })
        .expect("expected AbiCall in Win64 newer GPR call");
    assert!(warg_count >= 1, "expected at least 1 arg");
    assert_eq!(wfp_args & 1, 0, "args[0] must NOT be marked FP");
    let wa0_slot = match wargs[0].expect("missing Win64 args[0]") {
        Use::Input(s) => s,
        Use::Def(id) => {
            wbody
                .iter()
                .find(|a| a.output.id == id)
                .expect("missing Win64 arg def")
                .output
                .slot
        }
    };
    assert_eq!(
        wa0_slot,
        Slot(1),
        "Win64 args[0] must be ecx (not stale xmm0), got {wa0_slot:?}"
    );
    Ok(())
}

#[test]
fn m4_m6_win64_leaf_xmm6_and_redzone_fail_closed() -> Result<()> {
    // M4: Win64 zero-frame leaf clobbering callee-saved xmm6.
    let leaf_x6: &[u8] = &[
        0xf2, 0x0f, 0x10, 0xf0, // movsd xmm6, xmm0
        0xf2, 0x0f, 0x58, 0xc6, // addsd xmm0, xmm6
        0xc3, // ret
    ];
    explain_partial(&arithmetic(true, leaf_x6))?;

    // M6: Win64 has no red zone below RSP.
    let win64_redzone: &[u8] = &[
        0xf2, 0x0f, 0x11, 0x44, 0x24, 0xf8, // movsd [rsp-8], xmm0
        0xf2, 0x0f, 0x10, 0x44, 0x24, 0xf8, // movsd xmm0, [rsp-8]
        0xc3, // ret
    ];
    explain_partial(&arithmetic(true, win64_redzone))?;
    Ok(())
}

#[test]
fn m5_memory_test_not_reordered_past_aliasing_store() -> Result<()> {
    // test byte ptr [rdi], 1; mov byte ptr [rdi], 0; jne .nz; xor eax, eax; ret; .nz: mov eax, 1; ret
    let code: &[u8] = &[
        0xf6, 0x07, 0x01, // test byte ptr [rdi], 1
        0xc6, 0x07, 0x00, // mov byte ptr [rdi], 0
        0x75, 0x03, // jne +3 -> .nz
        0x31, 0xc0, 0xc3, // xor eax, eax; ret
        0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // .nz: mov eax, 1; ret
    ];
    let (_, rendered) = explain_ready(&arithmetic(false, code))?;
    let read_pos = rendered
        .find("read_le8(")
        .unwrap_or_else(|| panic!("missing read_le8( in:\n{rendered}"));
    let store_pos = rendered
        .find("store_le8(")
        .unwrap_or_else(|| panic!("missing store_le8( in:\n{rendered}"));
    assert!(
        read_pos < store_pos,
        "memory test read_le8 must appear BEFORE aliasing store_le8:\n{rendered}"
    );
    Ok(())
}

#[test]
fn m7_s5_fp_return_after_varargs_zero_or_consumed_gpr() -> Result<()> {
    // M7: sub rsp, 8; xor eax, eax; call exp@plt; add rsp, 8; ret
    let mut call_exp = vec![
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0x31, 0xc0, // xor eax, eax
        0xe8, 0, 0, 0, 0, // call exp@plt
        0x48, 0x83, 0xc4, 0x08, 0xc3, // add rsp, 8; ret
    ];
    patch_rel32(&mut call_exp, 7, ELF_TEXT_VA + 11, ELF_PLT_VA);
    let (_, exp_c) = explain_ready(&build_elf64(&[0u8; 16], &call_exp, &["exp"]))?;
    assert!(
        exp_c.starts_with("double "),
        "expected double return signature for exp@plt:\n{exp_c}"
    );

    // S5: mov eax, [rdi]; cvtsi2sd xmm0, eax; ret
    let cvt_ret: &[u8] = &[
        0x8b, 0x07, // mov eax, [rdi]
        0xf2, 0x0f, 0x2a, 0xc0, // cvtsi2sd xmm0, eax
        0xc3, // ret
    ];
    let (_, cvt_c) = explain_ready(&arithmetic(false, cvt_ret))?;
    assert!(
        cvt_c.starts_with("double "),
        "expected double return signature when eax is consumed by cvtsi2sd:\n{cvt_c}"
    );
    Ok(())
}

#[test]
fn m9_m10_wide_cvtsi2sd_signature_and_program_validate_tampers() -> Result<()> {
    // M9: cvtsi2sd xmm0, rdi; ret -> signature must type arg as uint64_t.
    let wide_cvt: &[u8] = &[0xf2, 0x48, 0x0f, 0x2a, 0xc7, 0xc3];
    let (_, wide_c) = explain_ready(&arithmetic(false, wide_cvt))?;
    let sig = wide_c.lines().next().unwrap_or("");
    assert!(
        sig.contains("uint64_t") && !sig.contains("uint32_t"),
        "cvtsi2sd xmm0, rdi must have uint64_t parameter:\n{sig}"
    );

    let sp = |va, file, len| Span { va, file, len };
    let one_block = |body: Vec<Assign>, exit: Exit, end_va: u64, end_file: u64| Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![Node {
            padding: vec![],
            frame: vec![],
            marker: None,
            start: 0x2000,
            dominators: Set::from([0x2000]),
            phis: vec![],
            body,
            exit,
            end: sp(end_va, end_file, 1),
        }],
    };

    // (a) FloatCmp64 feeding SetByte must fail validate().
    let make_setbyte_from = |pred_expr: Op<Use>| {
        one_block(
            vec![
                Assign {
                    output: Binding {
                        id: 0,
                        slot: ZF,
                        ty: Type::Bool,
                    },
                    source: sp(0x2000, 0x100, 4),
                    expr: pred_expr,
                },
                Assign {
                    output: Binding {
                        id: 1,
                        slot: Slot(0),
                        ty: Type::Wide64,
                    },
                    source: sp(0x2004, 0x104, 3),
                    expr: Op::SetByte {
                        dst: Use::Input(Slot(0)),
                        cond: Use::Def(0),
                        invert: false,
                        pred: None,
                    },
                },
            ],
            Exit::Return(Some(Use::Def(1))),
            0x2007,
            0x107,
        )
    };
    assert!(
        make_setbyte_from(Op::Equal32(Use::Input(Slot(7)), Use::Input(Slot(6))))
            .validate()
            .is_ok(),
        "SetByte from Equal32 positive control must pass"
    );
    // R4.18.17: `ucomisd; sete al` now validly consumes FloatCmp64 flags via SetByte.
    assert!(
        make_setbyte_from(Op::FloatCmp64 {
            pred: FloatPred::EqOrUnordered,
            lhs: Use::Input(Slot(stack::XMM_BASE)),
            rhs: Use::Input(Slot(stack::XMM_BASE + 1)),
        })
        .validate()
        .is_ok(),
        "SetByte from FloatCmp64 must pass validate() for IEEE-754 ucomisd; sete"
    );

    // (b) BitTestImm32 feeding Select32 must fail validate().
    let make_select_from = |pred_expr: Op<Use>| {
        one_block(
            vec![
                Assign {
                    output: Binding {
                        id: 0,
                        slot: ZF,
                        ty: Type::Bool,
                    },
                    source: sp(0x2000, 0x100, 4),
                    expr: pred_expr,
                },
                Assign {
                    output: Binding {
                        id: 1,
                        slot: Slot(0),
                        ty: Type::Word32,
                    },
                    source: sp(0x2004, 0x104, 3),
                    expr: Op::Select32(Use::Def(0), Use::Input(Slot(7)), Use::Input(Slot(6))),
                },
            ],
            Exit::Return(Some(Use::Def(1))),
            0x2007,
            0x107,
        )
    };
    assert!(
        make_select_from(Op::Equal32(Use::Input(Slot(7)), Use::Input(Slot(6))))
            .validate()
            .is_ok(),
        "Select32 from Equal32 positive control must pass"
    );
    assert!(
        make_select_from(Op::BitTestImm32(Use::Input(Slot(7)), 5))
            .validate()
            .is_err(),
        "Select32 from BitTestImm32 must fail validate()"
    );

    // (c) AbiCall with fp_args = 0x1 while args[0] is GPR Slot(7) must fail validate().
    let make_abi_fp_mismatch = |fp_args: u8| {
        one_block(
            vec![Assign {
                output: Binding {
                    id: 0,
                    slot: Slot(0),
                    ty: Type::Word32,
                },
                source: sp(0x2000, 0x100, 5),
                expr: Op::AbiCall {
                    target: 0x3000,
                    args: [Some(Use::Input(Slot(7))), None, None, None, None, None],
                    arg_count: 1,
                    wide_args: 0,
                    wide_return: false,
                    clobbered_mask: 0x0f07,
                    provenance: CallProvenance::ExternalAbiImport,
                    import_name: Some(CallSymbol::new("cb")),
                    tail: false,
                    noreturn: false,
                    fp_args,
                    fp_return: None,
                    xmm_clobbered_mask: 0x003f,
                    is_void: false,
                    fp_single_mask: 0,
                    pointer_args: 0,
                    writes_memory: true,
                    unknown_mem_effects: true,
                },
            }],
            Exit::Return(Some(Use::Def(0))),
            0x2005,
            0x105,
        )
    };
    assert!(
        make_abi_fp_mismatch(0).validate().is_ok(),
        "AbiCall GPR arg with fp_args=0 positive control must pass"
    );
    assert!(
        make_abi_fp_mismatch(1).validate().is_err(),
        "AbiCall GPR Slot(7) marked FP (fp_args=0x1) must fail validate()"
    );

    // (d) Exit::Return(Some(clobbered_rax)) after a call clobbering rax must fail validate().
    let make_clob_ret = |ret_id: usize| {
        one_block(
            vec![
                Assign {
                    output: Binding {
                        id: 0,
                        slot: Slot(0),
                        ty: Type::Word32,
                    },
                    source: sp(0x2000, 0x100, 5),
                    expr: Op::Constant32(1),
                },
                Assign {
                    output: Binding {
                        id: 1,
                        slot: Slot(stack::XMM_BASE),
                        ty: Type::Float64,
                    },
                    source: sp(0x2005, 0x105, 5),
                    expr: Op::AbiCall {
                        target: 0x3000,
                        args: [None; 6],
                        arg_count: 0,
                        wide_args: 0,
                        wide_return: false,
                        clobbered_mask: 0x0001,
                        provenance: CallProvenance::ExternalAbiImport,
                        import_name: Some(CallSymbol::new("exp")),
                        tail: false,
                        noreturn: false,
                        fp_args: 0,
                        fp_return: Some(FpType::Float64),
                        xmm_clobbered_mask: 0xffff,
                        is_void: false,
                        fp_single_mask: 0,
                        pointer_args: 0,
                        writes_memory: true,
                        unknown_mem_effects: true,
                    },
                },
            ],
            Exit::Return(Some(Use::Def(ret_id))),
            0x200a,
            0x10a,
        )
    };
    assert!(
        make_clob_ret(1).validate().is_ok(),
        "returning live xmm0 after FP AbiCall positive control must pass"
    );
    assert!(
        make_clob_ret(0).validate().is_err(),
        "returning clobbered rax after FP AbiCall must fail validate()"
    );

    // (e) FloatStoreStack inside a loop must fail validate().
    let make_loop_store = |with_float_store: bool| Program {
        call: None,
        extra_calls: vec![],
        ro_strings: Map::new(),
        nodes: vec![
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x1ff0,
                dominators: Set::from([0x1ff0]),
                phis: vec![],
                body: if with_float_store {
                    vec![Assign {
                        output: Binding {
                            id: 2,
                            slot: Slot(141),
                            ty: Type::Word32,
                        },
                        source: sp(0x1ff0, 0xf0, 4),
                        expr: Op::Store32 {
                            offset: -4,
                            source: Use::Input(Slot(7)),
                        },
                    }]
                } else {
                    vec![]
                },
                exit: Exit::Next(0x2000),
                end: sp(0x1ff0, 0xf0, 1),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x2000,
                dominators: Set::from([0x1ff0, 0x2000]),
                phis: vec![],
                body: vec![
                    Assign {
                        output: Binding {
                            id: 0,
                            slot: if with_float_store { Slot(137) } else { Slot(0) },
                            ty: if with_float_store {
                                Type::Wide64
                            } else {
                                Type::Word32
                            },
                        },
                        source: sp(0x2000, 0x100, 5),
                        expr: if with_float_store {
                            Op::FloatStoreStack {
                                offset: -8,
                                source: Use::Input(Slot(stack::XMM_BASE)),
                                double: true,
                            }
                        } else {
                            Op::Copy32(Use::Input(Slot(7)))
                        },
                    },
                    Assign {
                        output: Binding {
                            id: 1,
                            slot: ZF,
                            ty: Type::Bool,
                        },
                        source: sp(0x2005, 0x105, 2),
                        expr: Op::Test32(Use::Input(Slot(7)), Use::Input(Slot(7))),
                    },
                ],
                exit: Exit::If {
                    condition: Use::Def(1),
                    yes: 0x2000,
                    no: 0x2010,
                },
                end: sp(0x2007, 0x107, 2),
            },
            Node {
                padding: vec![],
                frame: vec![],
                marker: None,
                start: 0x2010,
                dominators: Set::from([0x1ff0, 0x2000, 0x2010]),
                phis: vec![],
                body: vec![],
                exit: Exit::Return(if with_float_store {
                    None
                } else {
                    Some(Use::Def(0))
                }),
                end: sp(0x2010, 0x110, 1),
            },
        ],
    };
    assert!(
        make_loop_store(false).validate().is_ok(),
        "benign loop positive control must pass"
    );
    assert!(
        make_loop_store(true).validate().is_err(),
        "FloatStoreStack inside loop must fail validate()"
    );
    Ok(())
}
