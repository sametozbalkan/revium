//! Comprehensive R4.18.8 unit, integration, and tamper-rejection tests.
//!
//! Covers:
//! 1. RO C-string provenance (`"1.3.1"` ELF64, `"revium-pe"` PE32+) and tamper rejection
//!    when `data_refs[0].string_value`, `data_refs[0].span`, or `Program.ro_strings` is mutated.
//! 2. Integer lookalike (`mov eax, <ro_str_va>`) emitting zero `data_refs`/`strings`/quoted text.
//! 3. Unterminated RO bytes, writable `.data` string, `.bss` `ZeroFill` global, and RO write `Partial`.
//! 4. Negative field offsets (`[rdi-0x10]`, `[rdi-0x8]`, `[rdi-0x6]`), `overlapping_field`,
//!    and `AnalystOverlay` parsing/rendering `field:rdi:-0x8` cleanly without `fffffff8`.
//! 5. Imported API signatures (`puts@plt`), `imported_vs_observed_mismatch` preserving observed args,
//!    and unknown import (`custom_ext_fn@plt`) emitting no guessed signature.
//! 6. `SummaryStore -> type_recovery_with_summaries` multi-call propagation (`iterations <= 3`,
//!    `converged == true`, `provenance == "summary"`, `via_call_sites`), `SummaryStore::invalidate`,
//!    and unverified callee barrier blocking propagation.

use revium_analysis::Image;
use revium_analysis::semantics::{
    ANALYSIS_VERSION, AnalystOverlay, AnalystTypeDecision, CallSummary, Flow, FlowBudget, Slot,
    Span, SummaryInput, SummaryMemory, SummaryMemoryEffect, SummaryStatus, SummaryStore,
};
use revium_core::{SliceSource, Va};

const ELF_BASE: u64 = 0x40_0000;
const ELF_RODATA_OFF: usize = 0x200;
const ELF_RODATA_VA: u64 = ELF_BASE + 0x200;
const ELF_TEXT_OFF: usize = 0x1000;
const ELF_TEXT_VA: u64 = ELF_BASE + 0x1000;
const ELF_PLT_OFF: usize = 0x1200;
const ELF_PLT_VA: u64 = ELF_BASE + 0x1200;
const ELF_DATA_OFF: usize = 0x2000;
const ELF_DATA_VA: u64 = ELF_BASE + 0x2000;
const ELF_BSS_VA: u64 = ELF_BASE + 0x2100;
const ELF_RW_OFF: usize = 0x3000;
const ELF_GOT_VA: u64 = ELF_BASE + 0x3000;

const PE_BASE: u64 = 0x1_4000_0000;
const PE_TEXT_RVA: u64 = 0x1000;
const PE_TEXT_OFF: usize = 0x200;
const PE_RDATA_RVA: u64 = 0x2000;
const PE_RDATA_OFF: usize = 0x400;
const PE_DATA_RVA: u64 = 0x3000;
const PE_DATA_OFF: usize = 0x600;

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn patch_rel32(buf: &mut [u8], at: usize, next_ip: u64, target: u64) {
    let disp = i32::try_from(target as i128 - next_ip as i128).expect("rel32 fits");
    buf[at..at + 4].copy_from_slice(&disp.to_le_bytes());
}

/// Self-contained ELF64 with strictly RO `.rodata`, RX `.text`,
/// and RW `.data` + `ZeroFill` `.bss` (`memsz > filesz`).
fn build_elf64(rodata: &[u8], data: &[u8], code: &[u8], _plt_names: &[&str]) -> Vec<u8> {
    assert!(rodata.len() <= 0x200);
    assert!(data.len() <= 0x100);
    assert!(code.len() <= 0x180);

    let shoff = 0x3600usize;
    let phnum: u16 = 3;
    let shnum: u16 = 6;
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
    let segs: [(u32, u64, u64, u64, u64); 3] = [
        // (flags, file_off, va, filesz, memsz)
        (4, ELF_RODATA_OFF as u64, ELF_RODATA_VA, ro_sz, ro_sz), // PF_R
        (5, ELF_TEXT_OFF as u64, ELF_TEXT_VA, 0x300, 0x300),     // PF_R | PF_X
        (6, ELF_DATA_OFF as u64, ELF_DATA_VA, 0x100, 0x200),     // PF_R | PF_W (.data + .bss)
    ];
    for (i, &(fl, off, va, filesz, memsz)) in segs.iter().enumerate() {
        let at = 64 + i * 56;
        put32(&mut b, at, 1); // PT_LOAD
        put32(&mut b, at + 4, fl);
        put64(&mut b, at + 8, off);
        put64(&mut b, at + 16, va);
        put64(&mut b, at + 24, va);
        put64(&mut b, at + 32, filesz);
        put64(&mut b, at + 40, memsz);
        put64(&mut b, at + 48, 0x1000);
    }

    b[ELF_RODATA_OFF..ELF_RODATA_OFF + rodata.len()].copy_from_slice(rodata);
    b[ELF_DATA_OFF..ELF_DATA_OFF + data.len()].copy_from_slice(data);
    b[ELF_TEXT_OFF..ELF_TEXT_OFF + code.len()].copy_from_slice(code);

    type ShdrSpec = (u32, u32, u64, u64, u64, u64, u32, u32, u64);
    let shstr = b"\0.rodata\0.text\0.data\0.bss\0.shstrtab\0";
    b[0x3480..0x3480 + shstr.len()].copy_from_slice(shstr);
    let secs: [ShdrSpec; 5] = [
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
        (15, 1, 3, ELF_DATA_VA, ELF_DATA_OFF as u64, 0x100, 0, 0, 0),
        (
            21,
            8,
            3,
            ELF_BSS_VA,
            ELF_DATA_OFF as u64 + 0x100,
            0x100,
            0,
            0,
            0,
        ), // SHT_NOBITS
        (26, 3, 0, 0, 0x3480, shstr.len() as u64, 0, 0, 0),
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
    b
}

/// Self-contained PE32+ image with RX `.text`, RO `.rdata`, and RW `.data`.
fn build_pe64(rdata: &[u8], data: &[u8], code: &[u8]) -> Vec<u8> {
    assert!(rdata.len() <= 0x200);
    assert!(data.len() <= 0x200);
    assert!(code.len() <= 0x200);
    let mut b = vec![0u8; 0x800];
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x84, 0x8664); // AMD64
    put16(&mut b, 0x86, 3); // 3 sections
    put16(&mut b, 0x94, 0xf0); // SizeOfOptionalHeader
    put16(&mut b, 0x96, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // Optional Header PE32+
    put16(&mut b, 0x98, 0x020b);
    put32(&mut b, 0xa8, PE_TEXT_RVA as u32); // AddressOfEntryPoint
    put32(&mut b, 0xac, PE_TEXT_RVA as u32); // BaseOfCode
    put64(&mut b, 0xb0, PE_BASE); // ImageBase
    put32(&mut b, 0xb8, 0x1000); // SectionAlignment
    put32(&mut b, 0xbc, 0x200); // FileAlignment
    put32(&mut b, 0xd0, 0x4000); // SizeOfImage
    put32(&mut b, 0xd4, 0x200); // SizeOfHeaders
    put16(&mut b, 0xdc, 3); // Subsystem: CUI
    put32(&mut b, 0x104, 16); // NumberOfRvaAndSizes

    // Section headers at 0x188
    type PeSecDef = (&'static [u8; 8], u32, u32, u32, u32, u32);
    let sec_defs: [PeSecDef; 3] = [
        (
            b".text\0\0\0",
            code.len() as u32,
            PE_TEXT_RVA as u32,
            0x200,
            PE_TEXT_OFF as u32,
            0x6000_0020,
        ),
        (
            b".rdata\0\0",
            rdata.len() as u32,
            PE_RDATA_RVA as u32,
            0x200,
            PE_RDATA_OFF as u32,
            0x4000_0040,
        ),
        (
            b".data\0\0\0",
            0x200,
            PE_DATA_RVA as u32,
            0x200,
            PE_DATA_OFF as u32,
            0xc000_0040,
        ),
    ];
    for (i, (name, vs, va, rs, rp, ch)) in sec_defs.into_iter().enumerate() {
        let at = 0x188 + i * 40;
        b[at..at + 8].copy_from_slice(name);
        put32(&mut b, at + 8, vs);
        put32(&mut b, at + 12, va);
        put32(&mut b, at + 16, rs);
        put32(&mut b, at + 20, rp);
        put32(&mut b, at + 36, ch);
    }

    b[PE_TEXT_OFF..PE_TEXT_OFF + code.len()].copy_from_slice(code);
    b[PE_RDATA_OFF..PE_RDATA_OFF + rdata.len()].copy_from_slice(rdata);
    b[PE_DATA_OFF..PE_DATA_OFF + data.len()].copy_from_slice(data);
    b
}

/// Build an ELF64 with PLT imports using the exact valid `.shstrtab` index.
fn build_elf64_plt(rodata: &[u8], code: &[u8], plt_names: &[&str]) -> Vec<u8> {
    assert!(!plt_names.is_empty() && plt_names.len() <= 4);
    let shoff = 0x3600usize;
    let shnum: u16 = 9;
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
        (56, 3u16),
        (58, 64),
        (60, shnum),
        (62, shnum - 1),
    ] {
        put16(&mut b, at, v);
    }

    let ro_sz = rodata.len().max(16) as u64;
    let segs: [(u32, u64, u64, u64); 3] = [
        (4, ELF_RODATA_OFF as u64, ELF_RODATA_VA, ro_sz),
        (5, ELF_TEXT_OFF as u64, ELF_TEXT_VA, 0x300),
        (6, ELF_RW_OFF as u64, ELF_GOT_VA, 0x500),
    ];
    for (i, &(fl, off, va, sz)) in segs.iter().enumerate() {
        let at = 64 + i * 56;
        put32(&mut b, at, 1);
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

    let mut dynstr = vec![0u8];
    let mut name_offs = Vec::new();
    for &name in plt_names {
        name_offs.push(dynstr.len() as u32);
        dynstr.extend_from_slice(name.as_bytes());
        dynstr.push(0);
    }
    let libc_off = dynstr.len() as u32;
    dynstr.extend_from_slice(b"libc.so.6\0");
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
        b[0x3100 + sym_idx * 24 + 4] = 0x12;
        put64(&mut b, 0x3300 + i * 24, slot_va);
        put64(&mut b, 0x3308 + i * 24, ((sym_idx as u64) << 32) | 7);
    }
    let entry_sym = plt_names.len() + 1;
    put32(&mut b, 0x3100 + entry_sym * 24, entry_off);
    b[0x3100 + entry_sym * 24 + 4] = 0x12;
    put16(&mut b, 0x3100 + entry_sym * 24 + 6, 2);
    put64(&mut b, 0x3100 + entry_sym * 24 + 8, ELF_TEXT_VA);
    put64(&mut b, 0x3100 + entry_sym * 24 + 16, code.len() as u64);

    let dyn_entries: &[(u64, u64)] = &[
        (1, libc_off as u64),
        (2, (plt_names.len() * 24) as u64),
        (3, ELF_GOT_VA),
        (5, ELF_BASE + 0x3200),
        (6, ELF_BASE + 0x3100),
        (10, dynstr.len() as u64),
        (11, 24),
        (20, 7),
        (23, ELF_BASE + 0x3300),
        (0, 0),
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
            0x42,
            ELF_BASE + 0x3300,
            0x3300,
            (plt_names.len() * 24) as u64,
            5,
            4,
            24,
        ),
        (59, 3, 0, 0, 0x3480, shstr.len() as u64, 0, 0, 0),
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
    b
}

#[test]
fn ro_string_return_and_tamper_rejection() {
    assert_eq!(ANALYSIS_VERSION, 25);

    // 1. ELF64: lea rax, [rip + disp]; ret -> "1.3.1\0"
    let rodata = b"1.3.1\0";
    let mut code = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut code, 3, ELF_TEXT_VA + 7, ELF_RODATA_VA);
    let elf = build_elf64(rodata, &[], &code, &[]);
    let image = Image::parse(&elf).expect("parse ELF64");
    let report = image.explain(Some(Va(ELF_TEXT_VA))).expect("explain ELF64");
    report
        .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
        .expect("untampered report must verify");

    assert!(!report.data_refs.is_empty(), "expected ro_string data_ref");
    let dref = &report.data_refs[0];
    assert_eq!(dref.kind, "ro_string");
    assert_eq!(dref.backing, "ro_file");
    assert!(dref.read_only);
    assert_eq!(dref.terminated, Some(true));
    assert_eq!(dref.string_value.as_deref(), Some("1.3.1"));
    assert_eq!(dref.byte_len, Some(5));
    let span = dref.span.expect("ro_string span");
    assert_eq!(span.len, 6);
    assert_eq!(
        &elf[span.file as usize..span.file as usize + usize::from(span.len)],
        b"1.3.1\0"
    );

    let types = report.type_recovery_with_context(&image, None);
    let sprop = types
        .strings
        .iter()
        .find(|s| s.value == "1.3.1")
        .expect("TypeReport.strings must contain 1.3.1");
    assert_eq!(sprop.proposed_type, "const char *");
    assert_eq!(sprop.provenance, "observed");
    assert_eq!(sprop.byte_len, 5);
    assert!(sprop.read_only && sprop.terminated);

    // Tamper 1: mutate data_refs[0].string_value
    let mut bad_val: serde_json::Value = serde_json::to_value(&report).unwrap();
    bad_val["data_refs"][0]["string_value"] = serde_json::json!("9.9.9");
    let tampered_report: revium_analysis::semantics::Report =
        serde_json::from_value(bad_val).unwrap();
    assert!(
        tampered_report
            .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "mutating data_refs[0].string_value must fail verification"
    );

    // Tamper 2: mutate data_refs[0].span
    let mut bad_span: serde_json::Value = serde_json::to_value(&report).unwrap();
    bad_span["data_refs"][0]["span"]["len"] = serde_json::json!(5);
    let tampered_span: revium_analysis::semantics::Report =
        serde_json::from_value(bad_span).unwrap();
    assert!(
        tampered_span
            .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
            .is_err(),
        "mutating data_refs[0].span must fail verification"
    );

    // Tamper 3: mutate Program.ro_strings
    let mut tampered_ro = serde_json::to_value(&report).unwrap();
    if let Flow::Ready(ref p) = report.flow
        && !p.ro_strings.is_empty()
    {
        let key = p.ro_strings.keys().next().unwrap().to_string();
        tampered_ro["flow"]["Ready"]["ro_strings"][&key] = serde_json::json!("tampered");
        let tampered_ro_report: revium_analysis::semantics::Report =
            serde_json::from_value(tampered_ro).unwrap();
        assert!(
            tampered_ro_report
                .verify_sources_with_budget(&SliceSource(&elf), FlowBudget::default())
                .is_err(),
            "mutating Program.ro_strings must fail verification"
        );
    }

    // 2. PE32+: lea rax, [rip + disp]; ret -> "revium-pe\0"
    let pe_ro = b"revium-pe\0";
    let mut pe_code = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    patch_rel32(
        &mut pe_code,
        3,
        PE_BASE + PE_TEXT_RVA + 7,
        PE_BASE + PE_RDATA_RVA,
    );
    let pe = build_pe64(pe_ro, &[], &pe_code);
    let pe_image = Image::parse(&pe).expect("parse PE32+");
    let pe_report = pe_image
        .explain(Some(Va(PE_BASE + PE_TEXT_RVA)))
        .expect("explain PE32+");
    pe_report
        .verify_sources_with_budget(&SliceSource(&pe), FlowBudget::default())
        .expect("PE32+ report must verify");
    let pe_types = pe_report.type_recovery_with_context(&pe_image, None);
    assert!(
        pe_types.strings.iter().any(|s| s.value == "revium-pe"),
        "PE32+ TypeReport.strings must contain revium-pe"
    );
}

#[test]
fn integer_lookalike_emits_no_string() {
    let rodata = b"1.3.1\0";
    let mut code = vec![0xb8]; // mov eax, imm32
    code.extend_from_slice(&(ELF_RODATA_VA as u32).to_le_bytes());
    code.push(0xc3); // ret
    let elf = build_elf64(rodata, &[], &code, &[]);
    let image = Image::parse(&elf).expect("parse ELF64");
    let report = image.explain(Some(Va(ELF_TEXT_VA))).expect("explain");
    assert!(
        report.data_refs.is_empty(),
        "integer lookalike must emit zero data_refs"
    );
    let types = report.type_recovery_with_context(&image, None);
    assert!(
        types.strings.is_empty(),
        "integer lookalike must emit zero strings"
    );
    if let Flow::Ready(p) = &report.flow {
        let rows = p.c_like(false).expect("c_like");
        assert!(
            rows.iter().all(|r| !r.text.contains("\"1.3.1\"")),
            "integer lookalike must not emit quoted string in C-like"
        );
    }
}

#[test]
fn unterminated_rw_data_bss_and_ro_write_negatives() {
    // 1. Unterminated RO bytes at exact end of `.rodata`
    let ro_unterm = b"NO_TERM_";
    let mut code_unterm = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut code_unterm, 3, ELF_TEXT_VA + 7, ELF_RODATA_VA);
    let elf_unterm = build_elf64(ro_unterm, &[], &code_unterm, &[]);
    let img_unterm = Image::parse(&elf_unterm).unwrap();
    let rep_unterm = img_unterm.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    assert!(
        rep_unterm.data_refs.iter().all(|d| d.kind != "ro_string"),
        "unterminated RO bytes must never emit ro_string"
    );
    assert!(
        rep_unterm
            .type_recovery_with_context(&img_unterm, None)
            .strings
            .is_empty()
    );

    // 2. Writable `.data` null-terminated string must NOT emit `ro_string`
    let mut code_data = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut code_data, 3, ELF_TEXT_VA + 7, ELF_DATA_VA);
    let elf_data = build_elf64(b"ok\0", b"mutable\0", &code_data, &[]);
    let img_data = Image::parse(&elf_data).unwrap();
    let rep_data = img_data.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    assert!(
        rep_data.data_refs.iter().all(|d| d.kind != "ro_string"),
        "writable .data string must never emit ro_string"
    );
    assert!(
        rep_data
            .type_recovery_with_context(&img_data, None)
            .strings
            .is_empty()
    );

    // 3. `.bss` ZeroFill global read/write must NOT emit `ro_string`
    let mut code_bss = vec![0x48, 0x8b, 0x05, 0, 0, 0, 0, 0xc3]; // mov rax, [rip+disp]
    patch_rel32(&mut code_bss, 3, ELF_TEXT_VA + 7, ELF_BSS_VA);
    let elf_bss = build_elf64(b"ok\0", b"x", &code_bss, &[]);
    let img_bss = Image::parse(&elf_bss).unwrap();
    let rep_bss = img_bss.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    assert!(
        rep_bss.data_refs.iter().all(|d| d.kind != "ro_string"),
        ".bss ZeroFill must never emit ro_string"
    );

    // 4. Write to `.rodata` stays `Flow::Partial`
    let mut code_ro_wr = vec![0xc7, 0x05, 0, 0, 0, 0, 0x01, 0, 0, 0, 0xc3]; // mov dword [rip+disp], 1; ret
    patch_rel32(&mut code_ro_wr, 2, ELF_TEXT_VA + 10, ELF_RODATA_VA);
    let elf_ro_wr = build_elf64(b"\x00\x00\x00\x00\x00\x00\x00\x00", &[], &code_ro_wr, &[]);
    let img_ro_wr = Image::parse(&elf_ro_wr).unwrap();
    let rep_ro_wr = img_ro_wr.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    assert!(
        matches!(rep_ro_wr.flow, Flow::Partial(_)),
        "write to .rodata must stay Flow::Partial"
    );
}

#[test]
fn negative_field_offsets_overlap_and_overlay() {
    // [rdi - 0x10] u64 read
    // [rdi - 0x8]  u32 read before store (avoids store-to-load alias barrier), then write + cmp
    // [rdi - 0x6]  u16 read (overlaps [-8, -4))
    let code = [
        0x48, 0x8b, 0x47, 0xf0, // mov rax, [rdi - 0x10]
        0x8b, 0x4f, 0xf8, // mov ecx, [rdi - 0x8]
        0x0f, 0xb7, 0x57, 0xfa, // movzx edx, word [rdi - 0x6]
        0xc7, 0x47, 0xf8, 0x01, 0x00, 0x00, 0x00, // mov dword [rdi - 0x8], 1
        0x83, 0x7f, 0xf8, 0x01, // cmp dword [rdi - 0x8], 1
        0x01, 0xd0, // add eax, edx
        0xc3, // ret
    ];
    let elf = build_elf64(b"ro\0", &[], &code, &[]);
    let image = Image::parse(&elf).expect("parse ELF64");
    let report = image.explain(Some(Va(ELF_TEXT_VA))).expect("explain");
    let types = report.type_recovery_with_context(&image, None);

    assert_eq!(types.layouts.len(), 1);
    let lay = &types.layouts[0];
    assert_eq!(lay.base_register, "rdi");
    let offsets: Vec<i64> = lay.fields.iter().map(|f| f.offset).collect();
    assert!(offsets.contains(&-16), "missing -0x10 in {offsets:?}");
    assert!(offsets.contains(&-8), "missing -0x8 in {offsets:?}");
    assert!(offsets.contains(&-6), "missing -0x6 in {offsets:?}");
    assert!(
        lay.conflicts.iter().any(|c| c.kind == "overlapping_field"),
        "expected overlapping_field conflict for [-8,-4) vs [-6,-4)"
    );

    if let Flow::Ready(p) = &report.flow {
        let overlay = AnalystOverlay {
            labels: Default::default(),
            type_decisions: vec![AnalystTypeDecision {
                target: "field:rdi:-0x8".into(),
                spec: "u32".into(),
            }],
        };
        let rows = p
            .c_like_with_overlay(false, &overlay)
            .expect("c_like_with_overlay must parse field:rdi:-0x8");
        for row in &rows {
            assert!(
                !row.text.contains("fffffff8") && !row.text.contains("+-0x"),
                "bad negative offset formatting in {:?}",
                row.text
            );
        }
    }
}

#[test]
fn imported_api_signature_mismatch_and_unknown_import() {
    // mov edi, 42; call puts@plt; ret
    let mut code = vec![0xbf, 42, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut code, 6, ELF_TEXT_VA + 10, ELF_PLT_VA);
    let elf_puts = build_elf64_plt(b"hello\0", &code, &["puts"]);
    let img_puts = Image::parse(&elf_puts).expect("parse puts ELF64");
    let rep_puts = img_puts.explain(Some(Va(ELF_TEXT_VA))).expect("explain");
    let types_puts = rep_puts.type_recovery_with_context(&img_puts, None);
    let puts_sig = types_puts
        .imported_signatures
        .iter()
        .find(|s| s.import_name == "puts")
        .expect("expected imported signature for puts");
    assert_eq!(puts_sig.provenance, "imported");
    assert!(
        puts_sig
            .conflicts
            .iter()
            .any(|c| c.kind == "imported_vs_observed_mismatch"),
        "expected imported_vs_observed_mismatch on integer arg 42 to puts"
    );
    assert!(
        !puts_sig.observed_args.is_empty(),
        "observed_args must be retained on mismatch"
    );
    assert_eq!(
        puts_sig.observed_args[0].provenance, "observed",
        "observed arg provenance must remain untouched"
    );

    // Unknown import: custom_ext_fn@plt must emit NO guessed signature
    let mut code_unk = vec![0xbf, 42, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut code_unk, 6, ELF_TEXT_VA + 10, ELF_PLT_VA);
    let elf_unk = build_elf64_plt(b"hello\0", &code_unk, &["custom_ext_fn"]);
    let img_unk = Image::parse(&elf_unk).expect("parse unknown import ELF64");
    let rep_unk = img_unk.explain(Some(Va(ELF_TEXT_VA))).expect("explain");
    let types_unk = rep_unk.type_recovery_with_context(&img_unk, None);
    assert!(
        types_unk.imported_signatures.is_empty(),
        "unknown import must not emit a guessed signature"
    );
}

fn synthetic_summary(
    callee: u64,
    status: SummaryStatus,
    offset: i64,
    barrier: bool,
) -> CallSummary {
    let span = Span {
        va: callee,
        file: 0,
        len: 4,
    };
    let memory = if barrier {
        SummaryMemory::unknown_barrier(vec![callee], "opaque barrier")
    } else {
        SummaryMemory {
            kind: "Proven".into(),
            effects: vec![SummaryMemoryEffect {
                direction: "read".into(),
                base_register: "rdi".into(),
                base_slot: 7,
                argument_position: Some(1),
                offset,
                width_bits: 32,
                site: callee,
                site_span: span,
                verified: true,
            }],
            barrier_sites: Vec::new(),
            reason: None,
        }
    };
    CallSummary {
        callee,
        abi: "sysv_amd64".into(),
        analysis_version: ANALYSIS_VERSION,
        status,
        reason: barrier.then(|| "unverified callee".into()),
        inputs: vec![SummaryInput {
            register: "rdi".into(),
            slot: 7,
            reg_class: revium_analysis::semantics::RegClass::Gpr,
            argument_position: Some(1),
            width_bits: 64,
            first_read: callee,
            first_read_span: span,
            pointer_read: true,
            pointer_written: false,
        }],
        return_value: None,
        clobbered_regs: Vec::new(),
        preserved_regs: vec!["rbx".into()],
        clobbered_gprs: 0,
        preserved_gprs: 1u16 << 3,
        clobbered_xmms: 0,
        preserved_xmms: 0,
        return_kind: revium_analysis::semantics::ReturnKind::Void,
        return_evidence: revium_analysis::semantics::ReturnEvidenceKind::NoExitWritesReturnReg,
        scratch_return_reg: None,
        clobbers_flags: false,
        memory,
        modref: revium_analysis::semantics::ModRefSummary::none(),
        rsp_delta: Some(0),
        nested_calls: Vec::new(),
        dependencies: Vec::new(),
        deps_digest: 0,
        opaque_barriers: usize::from(barrier),
        source_spans: vec![span],
    }
}

#[test]
fn summary_store_propagation_invalidation_and_unverified_barrier() {
    let leaf1_va = ELF_TEXT_VA + 0x40;
    let leaf2_va = ELF_TEXT_VA + 0x60;
    // Caller: push rbx; mov rbx, rdi; call leaf1; mov rdi, rbx; call leaf2; mov eax, [rbx+16]; pop rbx; ret
    let mut code = vec![
        0x53, // push rbx
        0x48, 0x89, 0xfb, // mov rbx, rdi
        0xe8, 0, 0, 0, 0, // call leaf1
        0x48, 0x89, 0xdf, // mov rdi, rbx
        0xe8, 0, 0, 0, 0, // call leaf2
        0x8b, 0x43, 0x10, // mov eax, [rbx + 16]
        0x5b, // pop rbx
        0xc3, // ret
    ];
    patch_rel32(&mut code, 5, ELF_TEXT_VA + 9, leaf1_va);
    patch_rel32(&mut code, 13, ELF_TEXT_VA + 17, leaf2_va);
    code.resize(0x40, 0x90);
    // leaf1: mov eax, [rdi + 0x0]; ret
    code.extend_from_slice(&[0x8b, 0x07, 0xc3]);
    code.resize(0x60, 0x90);
    // leaf2: mov eax, [rdi + 0x8]; ret
    code.extend_from_slice(&[0x8b, 0x47, 0x08, 0xc3]);

    let elf = build_elf64(b"ok\0", &[], &code, &[]);
    let image = Image::parse(&elf).expect("parse ELF64");
    let report = image.explain(Some(Va(ELF_TEXT_VA))).expect("explain");

    let mut store = SummaryStore::new("snap", false);
    store.insert(synthetic_summary(
        leaf1_va,
        SummaryStatus::Verified,
        0,
        false,
    ));
    store.insert(synthetic_summary(
        leaf2_va,
        SummaryStatus::Verified,
        8,
        false,
    ));

    let types = report.type_recovery_with_summaries(false, Some(&store));
    let stats = types
        .summary_propagation
        .as_ref()
        .expect("summary_propagation stats must be present");
    assert!(stats.converged, "propagation must converge");
    assert!(stats.iterations <= 3, "iterations must be <= 3");
    assert!(stats.propagated_fields >= 2);

    let lay = types
        .layouts
        .iter()
        .find(|l| l.base_register == "rdi")
        .expect("rdi layout");
    let f0 = lay
        .fields
        .iter()
        .find(|f| f.offset == 0)
        .expect("propagated +0");
    assert_eq!(f0.provenance, "summary");
    assert!(!f0.via_call_sites.is_empty());
    let f8 = lay
        .fields
        .iter()
        .find(|f| f.offset == 8)
        .expect("propagated +8");
    assert_eq!(f8.provenance, "summary");
    assert!(!f8.via_call_sites.is_empty());

    // Invalidating leaf1 removes its propagated field (and clears unverified callee barrier) on re-run.
    let evicted = store.invalidate(leaf1_va);
    assert!(evicted.contains(&leaf1_va));
    let after_inv = report.type_recovery_with_summaries(false, Some(&store));
    if let Some(lay_inv) = after_inv.layouts.iter().find(|l| l.base_register == "rdi") {
        assert!(
            !lay_inv
                .fields
                .iter()
                .any(|f| (f.offset == 0 || f.offset == 8) && f.provenance == "summary"),
            "invalidated callee fields must disappear on re-run"
        );
    }

    // Unverified callee summary must NOT propagate fields.
    let mut barrier_store = SummaryStore::new("snap", false);
    barrier_store.insert(synthetic_summary(leaf1_va, SummaryStatus::Partial, 0, true));
    let after_barrier = report.type_recovery_with_summaries(false, Some(&barrier_store));
    if let Some(lay_b) = after_barrier
        .layouts
        .iter()
        .find(|l| l.base_register == "rdi")
    {
        assert!(
            !lay_b
                .fields
                .iter()
                .any(|f| f.offset == 0 && f.provenance == "summary"),
            "unverified callee must not leak propagated fields"
        );
    }
    let _ = Slot(7);
}

#[test]
fn base_flow_alias_barriers_hold() {
    // 1. mov [rdi], edx; mov rsp, rdi; mov eax, [rsp]; ret
    //    `mov rsp, rdi` must prevent treating `[rsp]` as an unaliased stack frame read.
    let c1 = [0x89, 0x17, 0x48, 0x89, 0xfc, 0x8b, 0x04, 0x24, 0xc3];
    let elf1 = build_elf64(b"ok\0", &[], &c1, &[]);
    let img1 = Image::parse(&elf1).unwrap();
    let rep1 = img1.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let mem1 = rep1.memory_accesses();
    let bf1 = rep1.base_flow(&mem1);
    let load_rsp = mem1
        .iter()
        .find(|m| m.site == ELF_TEXT_VA + 5)
        .expect("[rsp] load");
    assert!(
        bf1[&load_rsp.site].origin.is_none(),
        "mov rsp, rdi must block proven origin for [rsp] load"
    );

    // 2. sub rsp, 16; pop rax; pop rcx; mov [rsp+8], rdx; mov eax, [rdi]; ret
    //    Popping back to depth 0 then storing at [rsp+8] exceeds the local frame and must alias [rdi].
    let c2 = [
        0x48, 0x83, 0xec, 0x10, // sub rsp, 16
        0x58, // pop rax
        0x59, // pop rcx
        0x48, 0x89, 0x54, 0x24, 0x08, // mov [rsp+8], rdx
        0x8b, 0x07, // mov eax, [rdi]
        0xc3, // ret
    ];
    let elf2 = build_elf64(b"ok\0", &[], &c2, &[]);
    let img2 = Image::parse(&elf2).unwrap();
    let rep2 = img2.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let mem2 = rep2.memory_accesses();
    let bf2 = rep2.base_flow(&mem2);
    assert!(
        bf2[&(ELF_TEXT_VA + 11)].origin.is_none(),
        "store at [rsp+8] after popping frame must alias [rdi]"
    );

    // 3. mov rsp, [rsp]; mov [rsp], edx; mov eax, [rdi]; ret
    //    Loading rsp from memory breaks frame tracking; subsequent [rsp] store must alias [rdi].
    let c3 = [
        0x48, 0x8b, 0x24, 0x24, // mov rsp, [rsp]
        0x89, 0x14, 0x24, // mov [rsp], edx
        0x8b, 0x07, // mov eax, [rdi]
        0xc3, // ret
    ];
    let elf3 = build_elf64(b"ok\0", &[], &c3, &[]);
    let img3 = Image::parse(&elf3).unwrap();
    let rep3 = img3.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let mem3 = rep3.memory_accesses();
    let bf3 = rep3.base_flow(&mem3);
    assert!(
        bf3[&(ELF_TEXT_VA + 7)].origin.is_none(),
        "mov rsp, [rsp] must invalidate stack-frame disjointness"
    );

    // 4. lea rcx, [rsp+8]; mov [rsp], edx; mov eax, [rdi]; ret
    //    Escaping rsp via `lea` must prevent treating later [rsp] stores as unaliased.
    let c4 = [
        0x48, 0x8d, 0x4c, 0x24, 0x08, // lea rcx, [rsp+8]
        0x89, 0x14, 0x24, // mov [rsp], edx
        0x8b, 0x07, // mov eax, [rdi]
        0xc3, // ret
    ];
    let elf4 = build_elf64(b"ok\0", &[], &c4, &[]);
    let img4 = Image::parse(&elf4).unwrap();
    let rep4 = img4.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let mem4 = rep4.memory_accesses();
    let bf4 = rep4.base_flow(&mem4);
    assert!(
        bf4[&(ELF_TEXT_VA + 8)].origin.is_none(),
        "lea rcx, [rsp+8] must escape stack frame and block bypass"
    );
}

#[test]
fn imported_null_args_and_truncated_pointer() {
    // 1. xor edi, edi; call free@plt; ret -> NULL is valid pointer, NO mismatch
    let mut c_free = vec![0x31, 0xff, 0xe8, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut c_free, 3, ELF_TEXT_VA + 7, ELF_PLT_VA);
    let elf_free = build_elf64_plt(b"ok\0", &c_free, &["free"]);
    let img_free = Image::parse(&elf_free).unwrap();
    let rep_free = img_free.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let t_free = rep_free.type_recovery_with_context(&img_free, None);
    let free_sig = t_free
        .imported_signatures
        .iter()
        .find(|s| s.import_name == "free")
        .expect("free imported signature");
    assert!(
        !free_sig
            .conflicts
            .iter()
            .any(|c| c.kind == "imported_vs_observed_mismatch"),
        "xor edi, edi (NULL) to free must not emit mismatch: {:?}",
        free_sig.conflicts
    );

    // 2. sub edi, edi; call puts@plt; ret -> NULL is valid pointer, NO mismatch
    let mut c_puts_null = vec![0x29, 0xff, 0xe8, 0, 0, 0, 0, 0xc3];
    patch_rel32(&mut c_puts_null, 3, ELF_TEXT_VA + 7, ELF_PLT_VA);
    let elf_puts_null = build_elf64_plt(b"ok\0", &c_puts_null, &["puts"]);
    let img_puts_null = Image::parse(&elf_puts_null).unwrap();
    let rep_puts_null = img_puts_null.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let t_puts_null = rep_puts_null.type_recovery_with_context(&img_puts_null, None);
    let puts_null_sig = t_puts_null
        .imported_signatures
        .iter()
        .find(|s| s.import_name == "puts")
        .expect("puts imported signature");
    assert!(
        !puts_null_sig
            .conflicts
            .iter()
            .any(|c| c.kind == "imported_vs_observed_mismatch"),
        "sub edi, edi (NULL) to puts must not emit mismatch: {:?}",
        puts_null_sig.conflicts
    );

    // 3. lea rax, [rip+str]; mov edi, eax; call puts@plt; ret -> truncated 32-bit pointer MUST mismatch
    let mut c_trunc = vec![
        0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip+str]
        0x89, 0xc7, // mov edi, eax
        0xe8, 0, 0, 0, 0,    // call puts@plt
        0xc3, // ret
    ];
    patch_rel32(&mut c_trunc, 3, ELF_TEXT_VA + 7, ELF_RODATA_VA);
    patch_rel32(&mut c_trunc, 10, ELF_TEXT_VA + 14, ELF_PLT_VA);
    let elf_trunc = build_elf64_plt(b"hello\0", &c_trunc, &["puts"]);
    let img_trunc = Image::parse(&elf_trunc).unwrap();
    let rep_trunc = img_trunc.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let t_trunc = rep_trunc.type_recovery_with_context(&img_trunc, None);
    let trunc_sig = t_trunc
        .imported_signatures
        .iter()
        .find(|s| s.import_name == "puts")
        .expect("puts imported signature");
    assert!(
        trunc_sig
            .conflicts
            .iter()
            .any(|c| c.kind == "imported_vs_observed_mismatch"),
        "truncated 32-bit pointer to puts must emit imported_vs_observed_mismatch"
    );
}

#[test]
fn rip_relative_global_emits_no_excluded_sites() {
    let mut code = vec![0x8b, 0x05, 0, 0, 0, 0, 0xc3]; // mov eax, [rip+ro_global]; ret
    patch_rel32(&mut code, 2, ELF_TEXT_VA + 6, ELF_RODATA_VA);
    let elf = build_elf64(b"\x2a\x00\x00\x00", &[], &code, &[]);
    let img = Image::parse(&elf).unwrap();
    let rep = img.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let types = rep.type_recovery_with_context(&img, None);
    assert!(
        types.excluded_sites.is_empty(),
        "RIP-relative global must yield zero excluded_sites: {:?}",
        types.excluded_sites
    );
    assert!(
        !types.globals.is_empty(),
        "RIP-relative global must be recorded in TypeReport.globals"
    );
}

#[test]
fn address_only_end_of_rodata_has_no_value_preview() {
    let mut code = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3]; // lea rax, [rip+rodata]; ret
    patch_rel32(&mut code, 3, ELF_TEXT_VA + 7, ELF_RODATA_VA);
    let elf = build_elf64(b"\x01\x02\x03\x04", &[], &code, &[]);
    let img = Image::parse(&elf).unwrap();
    let rep = img.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let types = rep.type_recovery_with_context(&img, None);
    assert!(
        types.strings.is_empty(),
        "non-string bytes must not emit ro_string"
    );
    for g in &types.globals {
        assert_eq!(
            g.value_preview, None,
            "address-only lea to 4-byte end-of-.rodata must not emit value_preview"
        );
    }
}

#[test]
fn analyst_overlay_rejects_double_sign_field_targets() {
    // Access BOTH [rdi - 8] and [rdi + 8] so a sign-flip bug to +8 would be caught too!
    let code = [
        0x8b, 0x47, 0xf8, // mov eax, [rdi - 8]
        0x03, 0x47, 0x08, // add eax, [rdi + 8]
        0xc3, // ret
    ];
    let elf = build_elf64(b"ro\0", &[], &code, &[]);
    let img = Image::parse(&elf).unwrap();
    let rep = img.explain(Some(Va(ELF_TEXT_VA))).unwrap();
    let Flow::Ready(p) = &rep.flow else {
        panic!("expected Flow::Ready");
    };
    for bad in ["field:rdi:--8", "field:rdi:-0x-8", "field:rdi--8"] {
        let overlay = AnalystOverlay {
            labels: Default::default(),
            type_decisions: vec![AnalystTypeDecision {
                target: bad.into(),
                spec: "int32_t bad_flipped_name".into(),
            }],
        };
        let rows = p.c_like_with_overlay(false, &overlay).unwrap();
        assert!(
            !rows.iter().any(|r| r.text.contains("bad_flipped_name")),
            "malformed target {bad:?} must not inject override into C-like output: {rows:?}"
        );
    }
    // Control check: valid negative target DOES apply cleanly.
    let good_overlay = AnalystOverlay {
        labels: Default::default(),
        type_decisions: vec![AnalystTypeDecision {
            target: "field:rdi:-0x8".into(),
            spec: "int32_t valid_neg_field".into(),
        }],
    };
    let good_rows = p.c_like_with_overlay(false, &good_overlay).unwrap();
    assert!(
        good_rows.iter().any(|r| r.text.contains("valid_neg_field")),
        "valid target field:rdi:-0x8 must apply: {good_rows:?}"
    );
}

#[test]
fn summary_store_cross_snapshot_and_write_barrier() {
    let leaf1_va = ELF_TEXT_VA + 0x40;
    let leaf2_va = ELF_TEXT_VA + 0x60;
    let mut code = vec![
        0x53, // push rbx
        0x48, 0x89, 0xfb, // mov rbx, rdi
        0xe8, 0, 0, 0, 0, // call leaf1
        0x48, 0x89, 0xdf, // mov rdi, rbx
        0xe8, 0, 0, 0, 0, // call leaf2
        0x8b, 0x43, 0x10, // mov eax, [rbx + 16]
        0x5b, // pop rbx
        0xc3, // ret
    ];
    patch_rel32(&mut code, 5, ELF_TEXT_VA + 9, leaf1_va);
    patch_rel32(&mut code, 13, ELF_TEXT_VA + 17, leaf2_va);
    code.resize(0x40, 0x90);
    code.extend_from_slice(&[0x8b, 0x07, 0xc3]);
    code.resize(0x60, 0x90);
    code.extend_from_slice(&[0x8b, 0x47, 0x08, 0xc3]);

    let elf = build_elf64(b"ok\0", &[], &code, &[]);
    let image = Image::parse(&elf).unwrap();
    let report = image.explain(Some(Va(ELF_TEXT_VA))).unwrap();

    // 1. Cross-snapshot SummaryStore (wrong digest) must be ignored by type_recovery_with_context.
    let mut wrong_store = SummaryStore::new("0000000000000000", false);
    wrong_store.insert(synthetic_summary(
        leaf1_va,
        SummaryStatus::Verified,
        0,
        false,
    ));
    wrong_store.insert(synthetic_summary(
        leaf2_va,
        SummaryStatus::Verified,
        8,
        false,
    ));
    let types_wrong = report.type_recovery_with_context(&image, Some(&wrong_store));
    assert!(
        types_wrong
            .layouts
            .iter()
            .flat_map(|l| &l.fields)
            .all(|f| f.provenance != "summary"),
        "cross-snapshot SummaryStore must not propagate summary fields"
    );

    // 2. A write effect in leaf1 acts as a memory write barrier, blocking downstream propagation from leaf2.
    let mut write_leaf1 = synthetic_summary(leaf1_va, SummaryStatus::Verified, 0, false);
    write_leaf1.memory.effects[0].direction = "write".into();
    let mut barrier_store = SummaryStore::new(image.sha256(), false);
    barrier_store.insert(write_leaf1);
    barrier_store.insert(synthetic_summary(
        leaf2_va,
        SummaryStatus::Verified,
        8,
        false,
    ));
    let types_barrier = report.type_recovery_with_context(&image, Some(&barrier_store));
    if let Some(lay) = types_barrier
        .layouts
        .iter()
        .find(|l| l.base_register == "rdi")
    {
        assert!(
            !lay.fields
                .iter()
                .any(|f| f.offset == 8 && f.provenance == "summary"),
            "write barrier in leaf1 must block downstream summary propagation from leaf2"
        );
    }
}
