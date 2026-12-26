//! Deterministic in-repo mutation fuzzer and minimized corpus replay for R4.18.13.
//!
//! Zero external dependencies (`std` only). Scales via `REVIUM_FUZZ_ITERS` (default: 256).

use revium_analysis::{
    Image, SparseBytes,
    structure::ExpansionBudget,
    symbols::{MAX_IMPORTS, MAX_RELOCATIONS},
};
use revium_core::{SliceSource, Va};
use std::{
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    time::{Duration, Instant},
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

fn fuzz_iters() -> usize {
    std::env::var("REVIUM_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(256)
}

fn put16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn put64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes.iter().take(256) {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    if bytes.len() > 256 {
        s.push_str("...");
    }
    s
}

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../evaluation/r41813/corpus")
}

/// Minimal valid ELF64 with `.text`, `.symtab`, `.strtab`, `.rela.text`, and `.shstrtab`.
fn minimal_elf64() -> Vec<u8> {
    const VA: u64 = 0x401000;
    const TEXT_OFF: usize = 0x100;
    const CODE: &[u8] = &[0x89, 0xf8, 0x01, 0xf0, 0xc3]; // mov eax, edi; add eax, esi; ret
    const STRTAB: &[u8] = b"\0add\0";
    const SHSTRTAB: &[u8] = b"\0.text\0.symtab\0.strtab\0.rela.text\0.shstrtab\0";

    const STRTAB_OFF: usize = TEXT_OFF + 16;
    const SYMTAB_OFF: usize = (STRTAB_OFF + STRTAB.len() + 7) & !7;
    const RELA_OFF: usize = SYMTAB_OFF + 48; // 2 entries
    const SHSTRTAB_OFF: usize = RELA_OFF + 24; // 1 entry
    const SHOFF: usize = (SHSTRTAB_OFF + SHSTRTAB.len() + 7) & !7;

    let mut buf = vec![0u8; SHOFF + 6 * 64];
    buf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut buf, 16, 2); // ET_EXEC
    put16(&mut buf, 18, 0x3e); // EM_X86_64
    put32(&mut buf, 20, 1); // EV_CURRENT
    put64(&mut buf, 24, VA); // e_entry
    put64(&mut buf, 32, 64); // e_phoff
    put64(&mut buf, 40, SHOFF as u64); // e_shoff
    put16(&mut buf, 52, 64); // e_ehsize
    put16(&mut buf, 54, 56); // e_phentsize
    put16(&mut buf, 56, 1); // e_phnum
    put16(&mut buf, 58, 64); // e_shentsize
    put16(&mut buf, 60, 6); // e_shnum
    put16(&mut buf, 62, 5); // e_shstrndx

    // PT_LOAD (RX)
    put32(&mut buf, 64, 1);
    put32(&mut buf, 68, 5);
    put64(&mut buf, 72, TEXT_OFF as u64);
    put64(&mut buf, 80, VA);
    put64(&mut buf, 88, VA);
    put64(&mut buf, 96, 16);
    put64(&mut buf, 104, 16);
    put64(&mut buf, 112, 0x100);

    buf[TEXT_OFF..TEXT_OFF + CODE.len()].copy_from_slice(CODE);
    buf[STRTAB_OFF..STRTAB_OFF + STRTAB.len()].copy_from_slice(STRTAB);
    buf[SHSTRTAB_OFF..SHSTRTAB_OFF + SHSTRTAB.len()].copy_from_slice(SHSTRTAB);

    // Sym #1: `add` (STT_FUNC, STB_GLOBAL, section 1)
    put32(&mut buf, SYMTAB_OFF + 24, 1);
    buf[SYMTAB_OFF + 28] = 0x12;
    put16(&mut buf, SYMTAB_OFF + 30, 1);
    put64(&mut buf, SYMTAB_OFF + 32, VA);
    put64(&mut buf, SYMTAB_OFF + 40, CODE.len() as u64);

    // Rela #0: R_X86_64_NONE against sym 0
    put64(&mut buf, RELA_OFF, VA);

    type Section = (u32, u32, u64, u64, usize, usize, u32, u32, u64, u64);
    let sections: [Section; 5] = [
        (1, 1, 6, VA, TEXT_OFF, 16, 0, 0, 16, 0),            // .text
        (7, 2, 0, 0, SYMTAB_OFF, 48, 3, 1, 8, 24),           // .symtab
        (15, 3, 0, 0, STRTAB_OFF, STRTAB.len(), 0, 0, 1, 0), // .strtab
        (23, 4, 0, 0, RELA_OFF, 24, 2, 1, 8, 24),            // .rela.text
        (34, 3, 0, 0, SHSTRTAB_OFF, SHSTRTAB.len(), 0, 0, 1, 0), // .shstrtab
    ];
    for (i, s) in sections.iter().enumerate() {
        let b = SHOFF + (i + 1) * 64;
        put32(&mut buf, b, s.0);
        put32(&mut buf, b + 4, s.1);
        put64(&mut buf, b + 8, s.2);
        put64(&mut buf, b + 16, s.3);
        put64(&mut buf, b + 24, s.4 as u64);
        put64(&mut buf, b + 32, s.5 as u64);
        put32(&mut buf, b + 40, s.6);
        put32(&mut buf, b + 44, s.7);
        put64(&mut buf, b + 48, s.8);
        put64(&mut buf, b + 56, s.9);
    }
    buf
}

/// Minimal valid DWARF v4-bearing ELF64 with one `DW_TAG_subprogram`.
fn minimal_dwarf_elf64() -> Vec<u8> {
    const VA: u64 = 0x401000;
    const TEXT_OFF: usize = 0x100;
    const CODE: &[u8] = &[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]; // mov eax, 42; ret
    const DEBUG_STR: &[u8] = b"\0dwarf_fn\0";
    // Abbrev 1: DW_TAG_compile_unit (0x11), children=1, end
    // Abbrev 2: DW_TAG_subprogram (0x2e), children=0, DW_AT_name (0x03)/DW_FORM_strp (0x0e), DW_AT_low_pc (0x11)/DW_FORM_addr (0x01)
    const DEBUG_ABBREV: &[u8] = &[
        0x01, 0x11, 0x01, 0x00, 0x00, // CU
        0x02, 0x2e, 0x00, 0x03, 0x0e, 0x11, 0x01, 0x00, 0x00, // subprogram
        0x00, // terminator
    ];
    const SHSTRTAB: &[u8] = b"\0.text\0.debug_info\0.debug_abbrev\0.debug_str\0.shstrtab\0";

    let mut debug_info = Vec::new();
    debug_info.extend_from_slice(&0u32.to_le_bytes()); // unit_length placeholder
    debug_info.extend_from_slice(&4u16.to_le_bytes()); // version 4
    debug_info.extend_from_slice(&0u32.to_le_bytes()); // abbrev_offset
    debug_info.push(8); // address_size
    debug_info.push(1); // CU abbrev
    debug_info.push(2); // subprogram abbrev
    debug_info.extend_from_slice(&1u32.to_le_bytes()); // DW_AT_name -> "dwarf_fn"
    debug_info.extend_from_slice(&VA.to_le_bytes()); // DW_AT_low_pc
    debug_info.push(0); // end children
    let unit_len = (debug_info.len() - 4) as u32;
    debug_info[0..4].copy_from_slice(&unit_len.to_le_bytes());

    let info_off = TEXT_OFF + 16;
    let abbrev_off = info_off + debug_info.len();
    let dstr_off = abbrev_off + DEBUG_ABBREV.len();
    let shstr_off = dstr_off + DEBUG_STR.len();
    let shoff = (shstr_off + SHSTRTAB.len() + 7) & !7;

    let mut buf = vec![0u8; shoff + 6 * 64];
    buf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut buf, 16, 2);
    put16(&mut buf, 18, 0x3e);
    put32(&mut buf, 20, 1);
    put64(&mut buf, 24, VA);
    put64(&mut buf, 32, 64);
    put64(&mut buf, 40, shoff as u64);
    put16(&mut buf, 52, 64);
    put16(&mut buf, 54, 56);
    put16(&mut buf, 56, 1);
    put16(&mut buf, 58, 64);
    put16(&mut buf, 60, 6);
    put16(&mut buf, 62, 5);

    put32(&mut buf, 64, 1);
    put32(&mut buf, 68, 5);
    put64(&mut buf, 72, TEXT_OFF as u64);
    put64(&mut buf, 80, VA);
    put64(&mut buf, 88, VA);
    put64(&mut buf, 96, 16);
    put64(&mut buf, 104, 16);
    put64(&mut buf, 112, 0x100);

    buf[TEXT_OFF..TEXT_OFF + CODE.len()].copy_from_slice(CODE);
    buf[info_off..info_off + debug_info.len()].copy_from_slice(&debug_info);
    buf[abbrev_off..abbrev_off + DEBUG_ABBREV.len()].copy_from_slice(DEBUG_ABBREV);
    buf[dstr_off..dstr_off + DEBUG_STR.len()].copy_from_slice(DEBUG_STR);
    buf[shstr_off..shstr_off + SHSTRTAB.len()].copy_from_slice(SHSTRTAB);

    type Section = (u32, u32, u64, u64, usize, usize, u64);
    let sections: [Section; 5] = [
        (1, 1, 6, VA, TEXT_OFF, 16, 16),
        (7, 1, 0, 0, info_off, debug_info.len(), 1),
        (19, 1, 0, 0, abbrev_off, DEBUG_ABBREV.len(), 1),
        (33, 1, 0, 0, dstr_off, DEBUG_STR.len(), 1),
        (44, 3, 0, 0, shstr_off, SHSTRTAB.len(), 1),
    ];
    for (i, s) in sections.iter().enumerate() {
        let b = shoff + (i + 1) * 64;
        put32(&mut buf, b, s.0);
        put32(&mut buf, b + 4, s.1);
        put64(&mut buf, b + 8, s.2);
        put64(&mut buf, b + 16, s.3);
        put64(&mut buf, b + 24, s.4 as u64);
        put64(&mut buf, b + 32, s.5 as u64);
        put64(&mut buf, b + 48, s.6);
    }
    buf
}

/// Minimal valid PE32+ image with `.text` and `.rdata` containing an import
/// descriptor, CodeView RSDS record, and base relocation block.
fn minimal_pe32plus() -> Vec<u8> {
    const BASE: u64 = 0x0001_4000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const TEXT_OFF: usize = 0x200;
    const RDATA_RVA: u32 = 0x2000;
    const RDATA_OFF: usize = 0x400;

    let mut b = vec![0u8; 0x600];
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x84, 0x8664); // AMD64
    put16(&mut b, 0x86, 2); // 2 sections
    put16(&mut b, 0x94, 0xf0);
    put16(&mut b, 0x96, 0x22);

    let opt = 0x98;
    put16(&mut b, opt, 0x20b); // PE32+
    put32(&mut b, opt + 16, TEXT_RVA);
    put64(&mut b, opt + 24, BASE);
    put32(&mut b, opt + 32, 0x1000);
    put32(&mut b, opt + 36, 0x200);
    put32(&mut b, opt + 56, 0x3000); // SizeOfImage
    put32(&mut b, opt + 60, 0x200); // SizeOfHeaders
    put32(&mut b, opt + 108, 16); // NumberOfRvaAndSizes

    // Data directories: Import (1), BaseReloc (5), Debug (6)
    let dd = opt + 112;
    put32(&mut b, dd + 8, RDATA_RVA); // Import dir
    put32(&mut b, dd + 12, 40);
    put32(&mut b, dd + 5 * 8, RDATA_RVA + 0x100); // BaseReloc dir
    put32(&mut b, dd + 5 * 8 + 4, 12);
    put32(&mut b, dd + 6 * 8, RDATA_RVA + 0x120); // Debug dir
    put32(&mut b, dd + 6 * 8 + 4, 28);

    // .text
    let s0 = opt + 0xf0;
    b[s0..s0 + 5].copy_from_slice(b".text");
    put32(&mut b, s0 + 8, 0x200);
    put32(&mut b, s0 + 12, TEXT_RVA);
    put32(&mut b, s0 + 16, 0x200);
    put32(&mut b, s0 + 20, TEXT_OFF as u32);
    put32(&mut b, s0 + 36, 0x6000_0020);

    // .rdata
    let s1 = s0 + 40;
    b[s1..s1 + 6].copy_from_slice(b".rdata");
    put32(&mut b, s1 + 8, 0x200);
    put32(&mut b, s1 + 12, RDATA_RVA);
    put32(&mut b, s1 + 16, 0x200);
    put32(&mut b, s1 + 20, RDATA_OFF as u32);
    put32(&mut b, s1 + 36, 0x4000_0040);

    // Code: mov eax, ecx; ret
    b[TEXT_OFF..TEXT_OFF + 3].copy_from_slice(&[0x89, 0xc8, 0xc3]);

    // Import descriptor at RDATA_RVA + 0
    put32(&mut b, RDATA_OFF, RDATA_RVA + 0x40); // ILT
    put32(&mut b, RDATA_OFF + 12, RDATA_RVA + 0x60); // DLL name
    put32(&mut b, RDATA_OFF + 16, RDATA_RVA + 0x50); // IAT
    // Thunk #0: ordinal 1
    put64(&mut b, RDATA_OFF + 0x40, (1u64 << 63) | 1);
    put64(&mut b, RDATA_OFF + 0x50, (1u64 << 63) | 1);
    b[RDATA_OFF + 0x60..RDATA_OFF + 0x6d].copy_from_slice(b"kernel32.dll\0");

    // Base relocation block at RDATA_RVA + 0x100
    put32(&mut b, RDATA_OFF + 0x100, TEXT_RVA);
    put32(&mut b, RDATA_OFF + 0x104, 12);
    put16(&mut b, RDATA_OFF + 0x108, 0xa000); // DIR64 at offset 0

    // Debug directory (RSDS) at RDATA_RVA + 0x120 -> data at RDATA_RVA + 0x140
    put32(&mut b, RDATA_OFF + 0x120 + 12, 2); // IMAGE_DEBUG_TYPE_CODEVIEW
    put32(&mut b, RDATA_OFF + 0x120 + 16, 32); // SizeOfData
    put32(&mut b, RDATA_OFF + 0x120 + 20, RDATA_RVA + 0x140);
    b[RDATA_OFF + 0x140..RDATA_OFF + 0x144].copy_from_slice(b"RSDS");
    b[RDATA_OFF + 0x144..RDATA_OFF + 0x154].copy_from_slice(&[0x11; 16]);
    put32(&mut b, RDATA_OFF + 0x154, 1); // age
    b[RDATA_OFF + 0x158..RDATA_OFF + 0x160].copy_from_slice(b"foo.pdb\0");
    b
}

/// Minimal valid MSF v7.00 PDB container (block_size = 512, 5 blocks).
fn minimal_msf7_pdb() -> Vec<u8> {
    const BS: usize = 512;
    let mut b = vec![0u8; BS * 5];
    b[0..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
    put32(&mut b, 32, BS as u32); // block_size
    put32(&mut b, 36, 1); // free_block_map_block
    put32(&mut b, 40, 5); // num_blocks
    put32(&mut b, 44, 32); // num_dir_bytes
    put32(&mut b, 48, 0); // unknown
    put32(&mut b, 52, 1); // block_map_addr = block 1

    // Block 1: directory block map -> [2]
    put32(&mut b, BS, 2);

    // Block 2: stream directory with 2 streams: stream 0 (empty), stream 1 (PDB Info -> block 3)
    let d = BS * 2;
    put32(&mut b, d, 2); // num_streams
    put32(&mut b, d + 4, 0); // stream 0 size
    put32(&mut b, d + 8, 28); // stream 1 size (PDB Info header)
    put32(&mut b, d + 12, 3); // stream 1 block 3

    // Block 3: PDB Info stream (version, signature, age, GUID)
    let p = BS * 3;
    put32(&mut b, p, 20000404);
    put32(&mut b, p + 4, 0x12345678);
    put32(&mut b, p + 8, 1);
    b[p + 12..p + 28].copy_from_slice(&[0x11; 16]);
    b
}

fn run_all_parsers(bytes: &[u8], elf_host: &Image<'_>, pe_host: &Image<'_>) {
    if let Ok(img) = Image::parse(bytes) {
        let _ = img.symbols_report();
        let _ = img.symbols_report_with_debug(Some(bytes));
        let _ = img.functions(None);
        let _ = img.structure_with_budget(None, ExpansionBudget::default(), &|| false);
        let _ = img.explain(None);
        if let Some(entry) = img.entry() {
            let _ = img.listing(entry, 4);
        }
    }
    if let Ok(sparse) = SparseBytes::from_source(&SliceSource(bytes))
        && let Ok(img) = Image::parse_sparse(&sparse)
    {
        let _ = img.symbols_report();
        let _ = img.functions(None);
        let _ = img.structure_with_budget(None, ExpansionBudget::default(), &|| false);
    }
    let _ = elf_host.symbols_report_with_debug(Some(bytes));
    let _ = pe_host.symbols_report_with_debug(Some(bytes));
}

fn mutate(rng: &mut XorShift64, seed: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(seed);
    if out.is_empty() {
        return;
    }
    let steps = 1 + rng.next_usize(3);
    for _ in 0..steps {
        if out.is_empty() {
            break;
        }
        match rng.next_usize(8) {
            // Single-byte flip
            0 => {
                let idx = rng.next_usize(out.len());
                out[idx] = rng.next_u8();
            }
            // Bit flip
            1 => {
                let idx = rng.next_usize(out.len());
                out[idx] ^= 1u8 << rng.next_usize(8);
            }
            // Random truncation
            2 => {
                let new_len = rng.next_usize(out.len());
                out.truncate(new_len);
            }
            // Random slice splice
            3 => {
                let start = rng.next_usize(out.len());
                let max_len = (out.len() - start).min(64);
                let len = 1 + rng.next_usize(max_len);
                let dst = rng.next_usize(out.len());
                let chunk: Vec<u8> = out[start..start + len].to_vec();
                let copy = chunk.len().min(out.len() - dst);
                out[dst..dst + copy].copy_from_slice(&chunk[..copy]);
            }
            // Zero-fill or 0xFF-fill range
            4 => {
                let start = rng.next_usize(out.len());
                let len = 1 + rng.next_usize((out.len() - start).min(32));
                let fill = if rng.next_u8() & 1 == 0 { 0x00 } else { 0xff };
                out[start..start + len].fill(fill);
            }
            // Integer-boundary injection at aligned/unaligned offset
            5 => {
                const BOUNDS: [u64; 7] = [
                    0,
                    1,
                    u16::MAX as u64,
                    i32::MAX as u64,
                    u32::MAX as u64,
                    i64::MAX as u64,
                    u64::MAX,
                ];
                let val = BOUNDS[rng.next_usize(BOUNDS.len())];
                let width = match rng.next_usize(3) {
                    0 => 2,
                    1 => 4,
                    _ => 8,
                };
                if out.len() >= width {
                    let off = rng.next_usize(out.len() - width + 1);
                    let raw = val.to_le_bytes();
                    out[off..off + width].copy_from_slice(&raw[..width]);
                }
            }
            // LEB128 continuation-byte bomb (0x80..0x80)
            6 => {
                let start = rng.next_usize(out.len());
                let len = 8 + rng.next_usize(32);
                let end = (start + len).min(out.len());
                out[start..end].fill(0x80);
            }
            // Header count corruption (first 96 bytes)
            _ => {
                let hdr_len = out.len().min(96);
                let off = rng.next_usize(hdr_len);
                let fill = if rng.next_u8() & 1 == 0 { 0xff } else { 0x7f };
                out[off] = fill;
                if off + 1 < hdr_len {
                    out[off + 1] = fill;
                }
            }
        }
    }
}

#[test]
fn corpus_replay_all_malformed_binaries_without_panic() {
    let dir = corpus_dir();
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("read corpus dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("bin"))
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "expected .bin corpus files in {dir:?}");

    let elf_bytes = minimal_elf64();
    let pe_bytes = minimal_pe32plus();
    let elf_host = Image::parse(&elf_bytes).expect("minimal ELF64");
    let pe_host = Image::parse(&pe_bytes).expect("minimal PE32+");

    for path in entries {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = fs::read(&path).expect("read corpus file");
        let start = Instant::now();
        let res = catch_unwind(AssertUnwindSafe(|| {
            run_all_parsers(&bytes, &elf_host, &pe_host);
        }));
        let elapsed = start.elapsed();
        assert!(
            res.is_ok(),
            "panic replaying corpus {name} ({} bytes): hex={}",
            bytes.len(),
            hex_encode(&bytes)
        );
        if name == "pe_import_amplification.bin" {
            assert!(
                elapsed < Duration::from_millis(200),
                "pe_import_amplification.bin took {elapsed:?} (budget < 200ms)"
            );
        }
        if name == "pdb_corrupt_msf7.bin"
            && let Ok(rep) = pe_host.symbols_report_with_debug(Some(&bytes))
        {
            assert!(
                matches!(
                    rep.debug_status.as_str(),
                    "rejected_invalid" | "rejected_mismatch"
                ),
                "expected corrupt PDB rejection, got debug_status={}",
                rep.debug_status
            );
            assert!(
                rep.symbols.iter().all(|s| s.source != "pdb_public"),
                "corrupt PDB must not merge pdb_public symbols"
            );
        }
    }
}

#[test]
fn pe_import_amplification_is_bounded() {
    const BASE: u64 = 0x0001_4000_0000;
    const TEXT_RVA: u32 = 0x1000;
    const IDATA_RVA: u32 = 0x2000;
    const IDATA_OFF: usize = 0x400;
    const THUNK_COUNT: usize = MAX_IMPORTS - 1; // 16_383 non-zero thunks per DLL
    const DLL_COUNT: usize = 256;
    const DESCS_SIZE: usize = (DLL_COUNT + 1) * 20;
    const DLL_NAME_REL: usize = 0x1500;
    const THUNKS_REL: usize = 0x2000;
    const IDATA_RAW: usize = (THUNKS_REL + (THUNK_COUNT + 1) * 8).next_multiple_of(0x200);
    const SIZE_OF_IMAGE: u32 = IDATA_RVA + IDATA_RAW as u32;

    let mut b = vec![0u8; IDATA_OFF + IDATA_RAW];
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut b, 0x84, 0x8664);
    put16(&mut b, 0x86, 2);
    put16(&mut b, 0x94, 0xf0);
    put16(&mut b, 0x96, 0x22);

    let opt = 0x98;
    put16(&mut b, opt, 0x20b);
    put32(&mut b, opt + 16, TEXT_RVA);
    put64(&mut b, opt + 24, BASE);
    put32(&mut b, opt + 32, 0x1000);
    put32(&mut b, opt + 36, 0x200);
    put32(&mut b, opt + 56, SIZE_OF_IMAGE);
    put32(&mut b, opt + 60, 0x200);
    put32(&mut b, opt + 108, 16);

    let dd = opt + 112;
    put32(&mut b, dd + 8, IDATA_RVA);
    put32(&mut b, dd + 12, DESCS_SIZE as u32);

    let s0 = opt + 0xf0;
    b[s0..s0 + 5].copy_from_slice(b".text");
    put32(&mut b, s0 + 8, 0x200);
    put32(&mut b, s0 + 12, TEXT_RVA);
    put32(&mut b, s0 + 16, 0x200);
    put32(&mut b, s0 + 20, 0x200);
    put32(&mut b, s0 + 36, 0x6000_0020);
    b[0x200] = 0xc3;

    let s1 = s0 + 40;
    b[s1..s1 + 6].copy_from_slice(b".idata");
    put32(&mut b, s1 + 8, IDATA_RAW as u32);
    put32(&mut b, s1 + 12, IDATA_RVA);
    put32(&mut b, s1 + 16, IDATA_RAW as u32);
    put32(&mut b, s1 + 20, IDATA_OFF as u32);
    put32(&mut b, s1 + 36, 0x4000_0040);

    let dll_name_rva = IDATA_RVA + DLL_NAME_REL as u32;
    let thunks_rva = IDATA_RVA + THUNKS_REL as u32;
    b[IDATA_OFF + DLL_NAME_REL..IDATA_OFF + DLL_NAME_REL + 6].copy_from_slice(b"a.dll\0");
    for i in 0..THUNK_COUNT {
        put64(&mut b, IDATA_OFF + THUNKS_REL + i * 8, (1u64 << 63) | 1);
    }
    for i in 0..DLL_COUNT {
        let d = IDATA_OFF + i * 20;
        put32(&mut b, d, thunks_rva);
        put32(&mut b, d + 12, dll_name_rva);
        put32(&mut b, d + 16, thunks_rva);
    }

    let img = Image::parse(&b).expect("parse amplified PE");
    let start = Instant::now();
    let report = img.symbols_report().expect("symbols_report");
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(200),
        "PE import amplification took {elapsed:?} (budget < 200ms)"
    );
    assert!(
        report.truncated,
        "expected truncated flag when thunk cap hit"
    );
    assert_eq!(report.imports.len(), MAX_IMPORTS);
}

#[test]
fn elf_rela_overflow_is_bounded() {
    const VA: u64 = 0x401000;
    const TEXT_OFF: usize = 0x100;
    const STRTAB: &[u8] = b"\0";
    const SHSTRTAB: &[u8] = b"\0.text\0.symtab\0.strtab\0.rela.text\0.shstrtab\0";
    const RELA_COUNT: usize = MAX_RELOCATIONS + 1000;

    const STRTAB_OFF: usize = TEXT_OFF + 16;
    const SYMTAB_OFF: usize = (STRTAB_OFF + STRTAB.len() + 7) & !7;
    const RELA_OFF: usize = SYMTAB_OFF + 24;
    const RELA_SIZE: usize = RELA_COUNT * 24;
    const SHSTRTAB_OFF: usize = RELA_OFF + RELA_SIZE;
    const SHOFF: usize = (SHSTRTAB_OFF + SHSTRTAB.len() + 7) & !7;

    let mut buf = vec![0u8; SHOFF + 6 * 64];
    buf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut buf, 16, 2);
    put16(&mut buf, 18, 0x3e);
    put32(&mut buf, 20, 1);
    put64(&mut buf, 24, VA);
    put64(&mut buf, 32, 64);
    put64(&mut buf, 40, SHOFF as u64);
    put16(&mut buf, 52, 64);
    put16(&mut buf, 54, 56);
    put16(&mut buf, 56, 1);
    put16(&mut buf, 58, 64);
    put16(&mut buf, 60, 6);
    put16(&mut buf, 62, 5);

    put32(&mut buf, 64, 1);
    put32(&mut buf, 68, 5);
    put64(&mut buf, 72, TEXT_OFF as u64);
    put64(&mut buf, 80, VA);
    put64(&mut buf, 88, VA);
    put64(&mut buf, 96, 16);
    put64(&mut buf, 104, 16);
    put64(&mut buf, 112, 0x100);
    buf[TEXT_OFF] = 0xc3;

    buf[SHSTRTAB_OFF..SHSTRTAB_OFF + SHSTRTAB.len()].copy_from_slice(SHSTRTAB);

    // First MAX_RELOCATIONS entries are valid (r_sym = 0).
    // Trailing entries past the cap carry invalid r_sym = u32::MAX; if the
    // loop kept scanning past MAX_RELOCATIONS it would fail the whole section.
    for i in MAX_RELOCATIONS..RELA_COUNT {
        let off = RELA_OFF + i * 24;
        put64(&mut buf, off + 8, (u64::from(u32::MAX)) << 32);
    }

    type Section = (u32, u32, u64, u64, usize, usize, u32, u32, u64, u64);
    let sections: [Section; 5] = [
        (1, 1, 6, VA, TEXT_OFF, 16, 0, 0, 16, 0),
        (7, 2, 0, 0, SYMTAB_OFF, 24, 3, 1, 8, 24),
        (15, 3, 0, 0, STRTAB_OFF, STRTAB.len(), 0, 0, 1, 0),
        (23, 4, 0, 0, RELA_OFF, RELA_SIZE, 2, 1, 8, 24),
        (34, 3, 0, 0, SHSTRTAB_OFF, SHSTRTAB.len(), 0, 0, 1, 0),
    ];
    for (i, s) in sections.iter().enumerate() {
        let b = SHOFF + (i + 1) * 64;
        put32(&mut buf, b, s.0);
        put32(&mut buf, b + 4, s.1);
        put64(&mut buf, b + 8, s.2);
        put64(&mut buf, b + 16, s.3);
        put64(&mut buf, b + 24, s.4 as u64);
        put64(&mut buf, b + 32, s.5 as u64);
        put32(&mut buf, b + 40, s.6);
        put32(&mut buf, b + 44, s.7);
        put64(&mut buf, b + 48, s.8);
        put64(&mut buf, b + 56, s.9);
    }

    let img = Image::parse(&buf).expect("parse ELF with overflowed rela");
    let start = Instant::now();
    let report = img.symbols_report().expect("symbols_report");
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(500),
        "ELF rela overflow took {elapsed:?} (budget < 500ms)"
    );
    assert!(report.truncated, "expected truncated flag");
    assert_eq!(report.relocations.len(), MAX_RELOCATIONS);
}

#[test]
fn elf_multi_section_rela_amplification_is_bounded() {
    const VA: u64 = 0x401000;
    const TEXT_OFF: usize = 0x100;
    const STRTAB: &[u8] = b"\0";
    const SHSTRTAB: &[u8] = b"\0.text\0.symtab\0.strtab\0.rela.dup\0.shstrtab\0";
    const RELA_COUNT: usize = MAX_RELOCATIONS;
    const DUP_RELA_SECTIONS: usize = 256;

    const STRTAB_OFF: usize = TEXT_OFF + 16;
    const SYMTAB_OFF: usize = (STRTAB_OFF + STRTAB.len() + 7) & !7;
    const RELA_OFF: usize = SYMTAB_OFF + 24;
    const RELA_SIZE: usize = RELA_COUNT * 24;
    const SHSTRTAB_OFF: usize = RELA_OFF + RELA_SIZE;
    const SHOFF: usize = (SHSTRTAB_OFF + SHSTRTAB.len() + 7) & !7;
    const SHNUM: usize = 1 + 3 + DUP_RELA_SECTIONS + 1;

    let mut buf = vec![0u8; SHOFF + SHNUM * 64];
    buf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut buf, 16, 2);
    put16(&mut buf, 18, 0x3e);
    put32(&mut buf, 20, 1);
    put64(&mut buf, 24, VA);
    put64(&mut buf, 32, 64);
    put64(&mut buf, 40, SHOFF as u64);
    put16(&mut buf, 52, 64);
    put16(&mut buf, 54, 56);
    put16(&mut buf, 56, 1);
    put16(&mut buf, 58, 64);
    put16(&mut buf, 60, SHNUM as u16);
    put16(&mut buf, 62, (SHNUM - 1) as u16);

    put32(&mut buf, 64, 1);
    put32(&mut buf, 68, 5);
    put64(&mut buf, 72, TEXT_OFF as u64);
    put64(&mut buf, 80, VA);
    put64(&mut buf, 88, VA);
    put64(&mut buf, 96, 16);
    put64(&mut buf, 104, 16);
    put64(&mut buf, 112, 0x100);
    buf[TEXT_OFF] = 0xc3;

    buf[SHSTRTAB_OFF..SHSTRTAB_OFF + SHSTRTAB.len()].copy_from_slice(SHSTRTAB);

    type Section = (u32, u32, u64, u64, usize, usize, u32, u32, u64, u64);
    let write_shdr = |buf: &mut [u8], idx: usize, s: Section| {
        let b = SHOFF + idx * 64;
        put32(buf, b, s.0);
        put32(buf, b + 4, s.1);
        put64(buf, b + 8, s.2);
        put64(buf, b + 16, s.3);
        put64(buf, b + 24, s.4 as u64);
        put64(buf, b + 32, s.5 as u64);
        put32(buf, b + 40, s.6);
        put32(buf, b + 44, s.7);
        put64(buf, b + 48, s.8);
        put64(buf, b + 56, s.9);
    };
    write_shdr(&mut buf, 1, (1, 1, 6, VA, TEXT_OFF, 16, 0, 0, 16, 0));
    write_shdr(&mut buf, 2, (7, 2, 0, 0, SYMTAB_OFF, 24, 3, 1, 8, 24));
    write_shdr(
        &mut buf,
        3,
        (15, 3, 0, 0, STRTAB_OFF, STRTAB.len(), 0, 0, 1, 0),
    );
    for i in 0..DUP_RELA_SECTIONS {
        write_shdr(
            &mut buf,
            4 + i,
            (23, 4, 0, 0, RELA_OFF, RELA_SIZE, 2, 1, 8, 24),
        );
    }
    write_shdr(
        &mut buf,
        SHNUM - 1,
        (33, 3, 0, 0, SHSTRTAB_OFF, SHSTRTAB.len(), 0, 0, 1, 0),
    );

    let img = Image::parse(&buf).expect("parse ELF with 256 overlapping rela sections");
    let start = Instant::now();
    let report = img.symbols_report().expect("symbols_report");
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(200),
        "ELF multi-section rela amplification took {elapsed:?} (budget < 200ms)"
    );
    assert!(report.truncated, "expected truncated flag");
    assert!(report.relocations.len() <= MAX_RELOCATIONS);
}

#[test]
fn deterministic_mutation_fuzz_parsers() {
    let iters = fuzz_iters();
    let mut rng = XorShift64(0x5245_5649_554d_4131);

    let elf_seed = minimal_elf64();
    let dwarf_seed = minimal_dwarf_elf64();
    let pe_seed = minimal_pe32plus();
    let pdb_seed = minimal_msf7_pdb();

    // Sanity check our synthetic seeds actually parse.
    let elf_host = Image::parse(&elf_seed).expect("valid ELF64 seed");
    assert!(Image::parse(&dwarf_seed).is_ok(), "valid DWARF ELF64 seed");
    let pe_host = Image::parse(&pe_seed).expect("valid PE32+ seed");
    assert!(!pe_host.symbols_report().unwrap().imports.is_empty());
    assert!(
        pe_host
            .symbols_report()
            .unwrap()
            .debug_identity
            .pe_pdb_guid
            .is_some()
    );
    // Sanity check PDB seed matches PE seed RSDS GUID+age without error.
    let pdb_report = pe_host
        .symbols_report_with_debug(Some(&pdb_seed))
        .expect("symbols_report_with_debug on minimal MSF7 PDB seed");
    assert_eq!(
        pdb_report.debug_status, "matched_pdb_guid_age",
        "unexpected debug_status for synthetic PDB seed: {}",
        pdb_report.debug_status
    );
    // Sanity check corrupt PDB corpus file is always rejected and never merges symbols.
    let corrupt_pdb =
        fs::read(corpus_dir().join("pdb_corrupt_msf7.bin")).expect("read pdb_corrupt_msf7.bin");
    if let Ok(corrupt_rep) = pe_host.symbols_report_with_debug(Some(&corrupt_pdb)) {
        assert!(
            matches!(
                corrupt_rep.debug_status.as_str(),
                "rejected_invalid" | "rejected_mismatch"
            ),
            "corrupt PDB was not rejected: debug_status={}",
            corrupt_rep.debug_status
        );
        assert!(
            corrupt_rep.symbols.iter().all(|s| s.source != "pdb_public"),
            "corrupt PDB must not merge pdb_public symbols"
        );
    }
    let _ = elf_host.functions(Some(Va(0x401000)));

    let mut seeds: Vec<(String, Vec<u8>)> = vec![
        ("minimal_elf64".into(), elf_seed.clone()),
        ("minimal_dwarf_elf64".into(), dwarf_seed),
        ("minimal_pe32plus".into(), pe_seed.clone()),
        ("minimal_msf7_pdb".into(), pdb_seed),
    ];

    let mut corpus_files: Vec<PathBuf> = fs::read_dir(corpus_dir())
        .expect("read corpus dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("bin"))
        .collect();
    corpus_files.sort();
    for path in corpus_files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        seeds.push((name, fs::read(&path).expect("read corpus seed")));
    }

    let mut mutated = Vec::new();
    for (seed_name, seed_bytes) in &seeds {
        for iter in 0..iters {
            mutate(&mut rng, seed_bytes, &mut mutated);
            let res = catch_unwind(AssertUnwindSafe(|| {
                run_all_parsers(&mutated, &elf_host, &pe_host);
            }));
            if res.is_err() {
                panic!(
                    "FUZZ PANIC seed={seed_name} target=run_all_parsers iter={iter} hex={}",
                    hex_encode(&mutated)
                );
            }
        }
    }
}
